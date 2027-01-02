// Decides what the agent may decrypt without asking the user.
//
// A request only carries a cipherstring, and nothing in a cipherstring says
// which entry or field it belongs to. The agent therefore keeps its own
// record of every encrypted value it has seen in a sync, with the entry it
// belonged to and whether it was a secret. The record is sticky: a value
// first seen as a password stays a secret of that entry, even if a later
// sync (from a server the config was pointed at, or after someone rewrote
// the vault with the access token from the cache file) shows it as the name
// of something else.
//
// Whether an entry asks for the master password is different: the server is
// the source of truth for that mark, so a sync that shows the entry without
// it lifts it. Only leaving the entry out of a sync does not.
//
// The record is kept on disk between runs, authenticated with a key derived
// from the user's key, so the cache file, which anyone running as the user
// can edit, is never trusted for this. A missing or invalid record is only
// replaced right after a login, which needs the master password.

use anyhow::Context as _;
use hmac::Mac as _;

const GRANT_TTL: std::time::Duration = std::time::Duration::from_secs(10);
// how often an unknown value may make the agent sync before asking
// how long what a process said it wants is shown in its prompts
const PURPOSE_TTL: std::time::Duration = std::time::Duration::from_secs(600);
const RESYNC_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(60);

#[derive(
    serde::Serialize,
    serde::Deserialize,
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
)]
pub enum Class {
    Silent,
    // records written by earlier builds have a separate class for notes
    #[serde(alias = "Notes")]
    Secret,
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq,
)]
struct Item {
    entry: String,
    class: Class,
}

// what is needed to show the name of an entry when asking about it
#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq,
)]
pub struct Name {
    pub name: String,
    pub key: Option<String>,
    pub org_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Silent,
    // a secret of an entry with master password reprompt, or a value the
    // agent has never seen in a sync, which has no entry
    Ask { entry: Option<String> },
}

// what the agent does with a value after decrypting it
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Use {
    // the value itself goes to the process that asked
    Release,
    // only a signature made with the value leaves the agent
    Sign,
}

impl Verdict {
    // Master password reprompt protects a secret from being read. Signing
    // does not reveal the key, so there an unlocked agent is enough, like
    // with ssh-agent. A value that is not known from a sync still asks.
    pub fn for_use(self, usage: Use) -> Self {
        match (usage, self) {
            (Use::Sign, Self::Ask { entry: Some(_) }) => Self::Silent,
            (_, verdict) => verdict,
        }
    }
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Default, PartialEq, Eq,
)]
pub struct Index {
    // keyed by the base64 digest of the encrypted value
    items: std::collections::BTreeMap<String, Item>,
    names: std::collections::BTreeMap<String, Name>,
    // entries with master password reprompt enabled
    reprompt: std::collections::BTreeSet<String>,
    // set by the user, not from a sync. here because nothing else running as
    // the user can change this record
    #[serde(default)]
    ssh_limits: rbw::protocol::SshLimits,
}

fn digest(cipherstring: &str) -> Option<String> {
    rbw::cipherstring::CipherString::new(cipherstring)
        .ok()
        .map(|c| rbw::base64::encode(c.digest()))
}

impl Index {
    pub fn from_entries(entries: &[rbw::db::Entry]) -> Self {
        let mut index = Self::default();
        for entry in entries {
            index.add_entry(entry);
        }
        index
    }

    fn add(&mut self, entry: &str, class: Class, cipherstring: Option<&str>) {
        let Some(digest) = cipherstring.and_then(digest) else {
            return;
        };
        self.items
            .entry(digest)
            .and_modify(|item| item.class = item.class.max(class))
            .or_insert_with(|| Item {
                entry: entry.to_string(),
                class,
            });
    }

    // names, usernames, uris, folders and public keys are needed to find an
    // entry, so they never ask; everything else in an entry is a secret
    fn add_entry(&mut self, entry: &rbw::db::Entry) {
        use Class::{Secret, Silent};

        let id = entry.id.as_str();
        self.add(id, Silent, Some(&entry.name));
        self.add(id, Silent, entry.folder.as_deref());
        self.add(id, Secret, entry.notes.as_deref());
        match &entry.data {
            rbw::db::EntryData::Login {
                username,
                password,
                totp,
                uris,
            } => {
                self.add(id, Silent, username.as_deref());
                self.add(id, Secret, password.as_deref());
                self.add(id, Secret, totp.as_deref());
                for uri in uris {
                    self.add(id, Silent, Some(&uri.uri));
                }
            }
            rbw::db::EntryData::Card {
                cardholder_name,
                number,
                brand,
                exp_month,
                exp_year,
                code,
            } => {
                for value in [
                    cardholder_name,
                    number,
                    brand,
                    exp_month,
                    exp_year,
                    code,
                ] {
                    self.add(id, Secret, value.as_deref());
                }
            }
            rbw::db::EntryData::Identity {
                title,
                first_name,
                middle_name,
                last_name,
                address1,
                address2,
                address3,
                city,
                state,
                postal_code,
                country,
                phone,
                email,
                ssn,
                license_number,
                passport_number,
                username,
            } => {
                for value in [
                    title,
                    first_name,
                    middle_name,
                    last_name,
                    address1,
                    address2,
                    address3,
                    city,
                    state,
                    postal_code,
                    country,
                    phone,
                    email,
                    ssn,
                    license_number,
                    passport_number,
                    username,
                ] {
                    self.add(id, Secret, value.as_deref());
                }
            }
            rbw::db::EntryData::SecureNote => {}
            rbw::db::EntryData::SshKey {
                private_key,
                public_key,
                fingerprint,
            } => {
                self.add(id, Secret, private_key.as_deref());
                self.add(id, Silent, public_key.as_deref());
                self.add(id, Silent, fingerprint.as_deref());
            }
        }
        for field in &entry.fields {
            self.add(id, Secret, field.name.as_deref());
            self.add(id, Secret, field.value.as_deref());
        }
        for history in &entry.history {
            self.add(id, Secret, Some(&history.password));
        }

        self.names.insert(
            entry.id.clone(),
            Name {
                name: entry.name.clone(),
                key: entry.key.clone(),
                org_id: entry.org_id.clone(),
            },
        );
        if entry.master_password_reprompt() {
            self.reprompt.insert(entry.id.clone());
        }
    }

    // takes in what a sync showed. a value already known keeps the entry it
    // was first seen in and can only become more restricted. returns
    // whether anything changed
    pub fn merge(&mut self, seen: Self) -> bool {
        let before = self.clone();
        for (digest, item) in seen.items {
            self.items
                .entry(digest)
                .and_modify(|known| {
                    known.class = known.class.max(item.class);
                })
                .or_insert(item);
        }
        // an entry that is missing from a sync keeps its mark: the server
        // could otherwise lift it by leaving the entry out
        self.reprompt.retain(|id| !seen.names.contains_key(id));
        self.reprompt.extend(seen.reprompt);
        self.names.extend(seen.names);
        *self != before
    }

    pub fn classify(
        &self,
        cipherstring: &rbw::cipherstring::CipherString,
    ) -> Verdict {
        match self.items.get(&rbw::base64::encode(cipherstring.digest())) {
            Some(Item {
                entry,
                class: Class::Secret,
            }) if self.reprompt.contains(entry) => Verdict::Ask {
                entry: Some(entry.clone()),
            },
            Some(_) => Verdict::Silent,
            None => Verdict::Ask { entry: None },
        }
    }

    pub fn name(&self, entry: &str) -> Option<&Name> {
        self.names.get(entry)
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Stored {
    payload: String,
    mac: String,
}

// a key that nothing else uses: the agent encrypts chosen plaintexts on
// request, which must not be a way to obtain a valid mac for a record
fn mac(
    keys: &rbw::locked::Keys,
    payload: &[u8],
) -> anyhow::Result<hmac::Hmac<sha2::Sha256>> {
    let mut key = zeroize::Zeroizing::new([0_u8; 32]);
    hkdf::Hkdf::<sha2::Sha256>::from_prk(keys.mac_key())
        .map_err(|_| anyhow::anyhow!("failed to derive the index key"))?
        .expand(b"rbw-agent gate index v1", key.as_mut_slice())
        .map_err(|_| anyhow::anyhow!("failed to derive the index key"))?;
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(key.as_slice())
        .map_err(|_| anyhow::anyhow!("failed to derive the index key"))?;
    mac.update(payload);
    Ok(mac)
}

fn load(
    file: &std::path::Path,
    keys: &rbw::locked::Keys,
) -> anyhow::Result<Option<Index>> {
    let data = match std::fs::read(file) {
        Ok(data) => data,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(None)
        }
        Err(e) => return Err(e).context("failed to read the gate index"),
    };
    let stored: Stored = serde_json::from_slice(&data)
        .context("failed to parse the gate index")?;
    let expected = rbw::base64::decode(&stored.mac)
        .context("failed to parse the gate index")?;
    mac(keys, stored.payload.as_bytes())?
        .verify_slice(&expected)
        .map_err(|_| anyhow::anyhow!("the gate index was modified"))?;
    Ok(Some(
        serde_json::from_str(&stored.payload)
            .context("failed to parse the gate index")?,
    ))
}

// what the record says before the vault key is there to check it. only to show
// to the user, never to decide anything
pub fn unverified_ssh_limits(
    file: &std::path::Path,
) -> Option<rbw::protocol::SshLimits> {
    let stored: Stored =
        serde_json::from_slice(&std::fs::read(file).ok()?).ok()?;
    let index: Index = serde_json::from_str(&stored.payload).ok()?;
    Some(index.ssh_limits)
}

// fails unless the record of the vault was made with this key. unlike the
// vault itself, the record never comes from the server
pub fn check_key(
    file: &std::path::Path,
    keys: &rbw::locked::Keys,
) -> anyhow::Result<()> {
    load(file, keys)?
        .map(|_| ())
        .context("the agent has no trusted record of the vault")
}

fn save(
    file: &std::path::Path,
    keys: &rbw::locked::Keys,
    index: &Index,
) -> anyhow::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let payload = serde_json::to_string(index)
        .context("failed to serialize the gate index")?;
    let mac = rbw::base64::encode(
        mac(keys, payload.as_bytes())?.finalize().into_bytes(),
    );
    let data = serde_json::to_vec(&Stored { payload, mac })
        .context("failed to serialize the gate index")?;
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir)
            .context("failed to save the gate index")?;
    }
    // replaced atomically, so that a crash can't leave half a record, which
    // would lock the user out until the next login
    let tmp = file.with_extension(format!("tmp{}", std::process::id()));
    let res = (|| {
        let mut fh = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        fh.write_all(&data)?;
        fh.sync_all()?;
        std::fs::rename(&tmp, file)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res.context("failed to save the gate index")
}

// why a login started a new record
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Replaced {
    Missing,
    Invalid,
}

fn key_check(
    keys: &rbw::locked::Keys,
) -> anyhow::Result<hmac::Hmac<sha2::Sha256>> {
    mac(keys, b"rbw-agent gate key check")
}

#[derive(Default)]
pub struct Gate {
    index: Option<Index>,
    // what the most recent sync showed, not yet merged because that needs
    // the user's key
    pending: Option<Index>,
    // a login happened in this run: its sync may start a new record
    logged_in: bool,
    // a mac of a constant under the keys that `index` was checked with
    key_check: Option<Vec<u8>>,
    replaced: Option<Replaced>,
    // an approval covers the other values of the same entry for the same
    // process for a moment, so that one `rbw get` asks once
    // a refusal is remembered the same way, or that `rbw get` would ask
    // again for every other value of the entry
    // None stands for the values that are in no entry the agent knows
    grants: std::collections::HashMap<
        (Option<String>, crate::sock::Peer),
        (std::time::Instant, bool),
    >,
    // processes whose request made the user type the master password to
    // unlock: that answer also covers the first entry they ask for
    unlocks: std::collections::HashMap<crate::sock::Peer, std::time::Instant>,
    // when an unknown value last made the agent sync
    resynced: Option<std::time::Instant>,
    // what each process said it is about to do when it asked to unlock, to
    // show in the prompts for its later requests
    purposes: std::collections::HashMap<
        crate::sock::Peer,
        (std::time::Instant, String),
    >,
}

impl Gate {
    pub fn saw(&mut self, entries: &[rbw::db::Entry]) {
        self.pending = Some(Index::from_entries(entries));
    }

    pub fn logged_in(&mut self) {
        self.logged_in = true;
    }

    // fails unless these are the keys that the record in memory was
    // checked with. the files that a fingerprint or a yubikey unlock, and
    // the local copy of the vault, can be written by anything running as
    // the user, so a later unlock may come up with a different key
    fn same_key(&self, keys: &rbw::locked::Keys) -> bool {
        self.key_check.as_ref().is_some_and(|expected| {
            key_check(keys)
                .is_ok_and(|mac| mac.verify_slice(expected).is_ok())
        })
    }

    pub fn ensure(
        &mut self,
        keys: &rbw::locked::Keys,
        file: &std::path::Path,
    ) -> anyhow::Result<&Index> {
        if self.index.is_some() && !self.same_key(keys) {
            if !self.logged_in {
                return Err(anyhow::anyhow!(
                    "this is not the key that the agent was unlocked with \
                     before. if the master password or the account \
                     changed, run `rbw login` again"
                ));
            }
            // a login with another account or a new key starts over
            self.index = None;
        }
        if self.index.is_none() {
            let index =
                match load(file, keys) {
                    Ok(Some(index)) => index,
                    Ok(None) if self.logged_in => {
                        self.replaced = Some(Replaced::Missing);
                        Index::default()
                    }
                    Err(e) if self.logged_in => {
                        log::warn!(
                        "starting a new record of the vault, the old one \
                         can't be used: {e:#}"
                    );
                        self.replaced = Some(Replaced::Invalid);
                        Index::default()
                    }
                    Ok(None) => {
                        return Err(anyhow::anyhow!(
                        "the agent has no trusted record of the vault. run \
                         `rbw purge` and `rbw login` to create one, and set \
                         the ssh settings again if you use them"
                    ))
                    }
                    Err(e) => return Err(e.context(
                        "the agent's record of the vault can't be trusted. \
                         if you didn't expect this, something changed it; \
                         run `rbw purge` and `rbw login` to start over, and \
                         set the ssh settings again if you use them",
                    )),
                };
            self.key_check =
                Some(key_check(keys)?.finalize().into_bytes().to_vec());
            self.index = Some(index);
        }
        self.logged_in = false;
        // unwrap is safe because we just set it
        let index = self.index.as_mut().unwrap();
        if let Some(seen) = self.pending.take() {
            if index.merge(seen) || !file.exists() {
                save(file, keys, index)?;
            }
        }
        Ok(index)
    }

    // set when a login started a new record, which also put the ssh limits
    // back to their defaults. the user has to hear about that
    pub fn take_replaced(&mut self) -> Option<Replaced> {
        self.replaced.take()
    }

    // None before the first unlock: only the vault key shows that the
    // record is genuine
    pub fn ssh_limits(&self) -> Option<&rbw::protocol::SshLimits> {
        self.index.as_ref().map(|index| &index.ssh_limits)
    }

    pub fn set_ssh_limits(
        &mut self,
        keys: &rbw::locked::Keys,
        file: &std::path::Path,
        limits: rbw::protocol::SshLimits,
    ) -> anyhow::Result<()> {
        let mut index = self.ensure(keys, file)?.clone();
        index.ssh_limits = limits;
        save(file, keys, &index)?;
        self.index = Some(index);
        Ok(())
    }

    // Some(true) or Some(false) when the user just answered for this entry
    // and process
    pub fn answer(
        &mut self,
        entry: Option<&str>,
        peer: crate::sock::Peer,
    ) -> Option<bool> {
        let now = std::time::Instant::now();
        self.grants
            .retain(|_, (at, _)| now.duration_since(*at) < GRANT_TTL);
        self.grants
            .get(&(entry.map(str::to_string), peer))
            .map(|(_, ok)| *ok)
    }

    pub fn unlocked_by(&mut self, peer: crate::sock::Peer) {
        self.unlocks.insert(peer, std::time::Instant::now());
    }

    // true once per unlock: the caller ties it to one entry
    pub fn take_unlock(&mut self, peer: crate::sock::Peer) -> bool {
        let now = std::time::Instant::now();
        self.unlocks
            .retain(|_, at| now.duration_since(*at) < GRANT_TTL);
        self.unlocks.remove(&peer).is_some()
    }

    // a value can be unknown only because the sync that showed it was never
    // merged, e.g. the agent stopped while locked. one sync from the server
    // settles that; limited, so that a value the server doesn't have (or
    // being offline) doesn't cause a sync for every request
    pub fn note_purpose(&mut self, peer: crate::sock::Peer, purpose: &str) {
        let now = std::time::Instant::now();
        self.purposes
            .retain(|_, (at, _)| now.duration_since(*at) < PURPOSE_TTL);
        self.purposes.insert(peer, (now, purpose.to_string()));
    }

    pub fn purpose(&self, peer: crate::sock::Peer) -> Option<&str> {
        self.purposes
            .get(&peer)
            .filter(|(at, _)| at.elapsed() < PURPOSE_TTL)
            .map(|(_, purpose)| purpose.as_str())
    }

    pub fn may_resync(&mut self) -> bool {
        let now = std::time::Instant::now();
        if self
            .resynced
            .is_some_and(|at| now.duration_since(at) < RESYNC_INTERVAL)
        {
            return false;
        }
        self.resynced = Some(now);
        true
    }

    pub fn remember(
        &mut self,
        entry: Option<&str>,
        peer: crate::sock::Peer,
        ok: bool,
    ) {
        self.grants.insert(
            (entry.map(str::to_string), peer),
            (std::time::Instant::now(), ok),
        );
    }
}

#[cfg(test)]
mod test {
    use super::*;

    fn keys(byte: u8) -> rbw::locked::Keys {
        let mut key = rbw::locked::Vec::new();
        key.extend(std::iter::repeat_n(byte, 64));
        rbw::locked::Keys::new(key)
    }

    fn encrypted(plaintext: &str) -> String {
        rbw::cipherstring::CipherString::encrypt_symmetric(
            &keys(1),
            plaintext.as_bytes(),
        )
        .unwrap()
        .to_string()
    }

    fn login(id: &str, name: &str, password: &str) -> rbw::db::Entry {
        rbw::db::Entry {
            id: id.to_string(),
            org_id: None,
            folder: None,
            folder_id: None,
            name: name.to_string(),
            data: rbw::db::EntryData::Login {
                username: Some(encrypted("user")),
                password: Some(password.to_string()),
                totp: None,
                uris: vec![],
            },
            fields: vec![],
            notes: Some(encrypted("notes")),
            history: vec![],
            key: None,
            master_password_reprompt: rbw::api::CipherRepromptType::None,
        }
    }

    fn marked(id: &str, name: &str, password: &str) -> rbw::db::Entry {
        rbw::db::Entry {
            master_password_reprompt: rbw::api::CipherRepromptType::Password,
            ..login(id, name, password)
        }
    }

    fn classify(index: &Index, cipherstring: &str) -> Verdict {
        index.classify(
            &rbw::cipherstring::CipherString::new(cipherstring).unwrap(),
        )
    }

    fn asks_for(entry: &str) -> Verdict {
        Verdict::Ask {
            entry: Some(entry.to_string()),
        }
    }

    #[test]
    fn asks_for_secrets_of_marked_entries() {
        let (name, password) = (encrypted("name"), encrypted("hunter2"));
        let mut entry = marked("a", &name, &password);
        let (shown, hidden) = (encrypted("shown"), encrypted("hidden"));
        entry.fields = [
            (rbw::api::FieldType::Text, &shown),
            (rbw::api::FieldType::Hidden, &hidden),
        ]
        .into_iter()
        .map(|(ty, value)| rbw::db::Field {
            ty: Some(ty),
            name: None,
            value: Some(value.clone()),
            linked_id: None,
        })
        .collect();
        let notes = entry.notes.clone().unwrap();

        let index = Index::from_entries(std::slice::from_ref(&entry));
        assert_eq!(classify(&index, &name), Verdict::Silent);
        for secret in [&password, &notes, &shown, &hidden] {
            assert_eq!(classify(&index, secret), asks_for("a"));
        }

        entry.master_password_reprompt = rbw::api::CipherRepromptType::None;
        let index = Index::from_entries(&[entry]);
        for value in [&name, &password, &notes, &shown, &hidden] {
            assert_eq!(classify(&index, value), Verdict::Silent);
        }
        assert_eq!(
            classify(&index, &encrypted("never synced")),
            Verdict::Ask { entry: None }
        );
    }

    #[test]
    fn signing_asks_only_for_unknown_keys() {
        let (public, private) = (encrypted("public"), encrypted("private"));
        let entry = rbw::db::Entry {
            data: rbw::db::EntryData::SshKey {
                private_key: Some(private.clone()),
                public_key: Some(public.clone()),
                fingerprint: None,
            },
            ..marked("a", &encrypted("name"), &private)
        };
        let index = Index::from_entries(&[entry]);

        let known = classify(&index, &private);
        assert_eq!(known.clone().for_use(Use::Release), asks_for("a"));
        assert_eq!(known.for_use(Use::Sign), Verdict::Silent);
        assert_eq!(classify(&index, &public), Verdict::Silent);

        let unknown = classify(&index, &encrypted("never synced"));
        for usage in [Use::Release, Use::Sign] {
            assert_eq!(
                unknown.clone().for_use(usage),
                Verdict::Ask { entry: None }
            );
        }
    }

    #[test]
    fn relabeled_secret_stays_a_secret_of_its_entry() {
        let (name, password) = (encrypted("name"), encrypted("hunter2"));
        let mut index = Index::from_entries(&[marked("a", &name, &password)]);

        // the password of a shows up as the name of b, and as the password
        // of c, which are not marked
        let other = encrypted("other");
        let seen = Index::from_entries(&[
            login("b", &password, &other),
            login("c", &encrypted("c"), &password),
        ]);
        assert!(index.merge(seen));
        assert_eq!(classify(&index, &password), asks_for("a"));

        // also when the first sync of a run is the hostile one
        let hostile =
            Index::from_entries(&[marked("b", &password, &password)]);
        assert_eq!(classify(&hostile, &password), asks_for("b"));
    }

    #[test]
    fn mark_follows_the_entry_but_outlives_its_absence() {
        let (name, password) = (encrypted("name"), encrypted("hunter2"));
        let mut index = Index::from_entries(&[marked("a", &name, &password)]);

        index.merge(Index::from_entries(&[]));
        assert_eq!(classify(&index, &password), asks_for("a"));

        index.merge(Index::from_entries(&[login("a", &name, &password)]));
        assert_eq!(classify(&index, &password), Verdict::Silent);

        index.merge(Index::from_entries(&[marked("a", &name, &password)]));
        assert_eq!(classify(&index, &password), asks_for("a"));
    }

    #[test]
    fn reads_the_notes_class_of_earlier_records() {
        assert_eq!(
            serde_json::from_str::<Class>("\"Notes\"").unwrap(),
            Class::Secret
        );
    }

    #[test]
    fn record_survives_restart_and_detects_changes() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("index.json");
        let (name, password) = (encrypted("name"), encrypted("hunter2"));
        let entries = [marked("a", &name, &password)];

        // no record and no login: nothing is trusted
        let mut gate = Gate::default();
        gate.saw(&entries);
        assert!(gate.ensure(&keys(1), &file).is_err());
        assert!(!file.exists());

        let mut gate = Gate::default();
        gate.logged_in();
        gate.saw(&entries);
        gate.ensure(&keys(1), &file).unwrap();
        assert!(file.exists());

        // a new run, offline: the record is enough
        let mut gate = Gate::default();
        let index = gate.ensure(&keys(1), &file).unwrap();
        assert_eq!(classify(index, &password), asks_for("a"));

        // a new run whose first sync relabels the password
        let mut gate = Gate::default();
        gate.saw(&[login("b", &password, &encrypted("x"))]);
        let index = gate.ensure(&keys(1), &file).unwrap();
        assert_eq!(classify(index, &password), asks_for("a"));

        // another key, or an edited file, is refused
        assert!(Gate::default().ensure(&keys(2), &file).is_err());
        assert!(check_key(&file, &keys(2)).is_err());
        check_key(&file, &keys(1)).unwrap();
        let mut stored: Stored =
            serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        stored.payload = stored.payload.replace("Secret", "Silent");
        std::fs::write(&file, serde_json::to_vec(&stored).unwrap()).unwrap();
        assert!(Gate::default().ensure(&keys(1), &file).is_err());

        // until the next login
        let mut gate = Gate::default();
        gate.logged_in();
        gate.saw(&entries);
        let index = gate.ensure(&keys(1), &file).unwrap();
        assert_eq!(classify(index, &password), asks_for("a"));
    }

    #[test]
    fn a_later_unlock_needs_the_same_key() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("index.json");
        let limits = rbw::protocol::SshLimits {
            ssh_confirm_logins: true,
            ..Default::default()
        };

        let mut gate = Gate::default();
        gate.logged_in();
        gate.saw(&[]);
        gate.ensure(&keys(1), &file).unwrap();
        assert_eq!(gate.take_replaced(), Some(Replaced::Missing));
        gate.set_ssh_limits(&keys(1), &file, limits.clone())
            .unwrap();

        // what a planted touch id or yubikey file could yield
        assert!(gate.ensure(&keys(2), &file).is_err());
        assert!(gate
            .set_ssh_limits(
                &keys(2),
                &file,
                rbw::protocol::SshLimits::default()
            )
            .is_err());
        gate.ensure(&keys(1), &file).unwrap();
        assert_eq!(gate.ssh_limits(), Some(&limits));
        assert_eq!(gate.take_replaced(), None);

        // a login with the same key keeps the record
        gate.logged_in();
        gate.ensure(&keys(1), &file).unwrap();
        assert_eq!(gate.ssh_limits(), Some(&limits));
        assert_eq!(gate.take_replaced(), None);

        // one with a new key starts over, and says so
        gate.logged_in();
        gate.saw(&[]);
        gate.ensure(&keys(2), &file).unwrap();
        assert_eq!(gate.take_replaced(), Some(Replaced::Invalid));
        assert_eq!(
            gate.ssh_limits(),
            Some(&rbw::protocol::SshLimits::default())
        );
        // the login is used up
        assert!(gate.ensure(&keys(1), &file).is_err());
    }

    #[test]
    fn grants_are_per_entry_and_process() {
        let peer = crate::sock::Peer::for_test;
        let mut gate = Gate::default();
        assert_eq!(gate.answer(Some("a"), peer(1, 1)), None);
        gate.remember(Some("a"), peer(1, 1), true);
        gate.remember(Some("b"), peer(1, 1), false);
        assert_eq!(gate.answer(Some("a"), peer(1, 1)), Some(true));
        assert_eq!(gate.answer(Some("b"), peer(1, 1)), Some(false));
        assert_eq!(gate.answer(Some("a"), peer(2, 1)), None);
        // the same pid, but another process
        assert_eq!(gate.answer(Some("a"), peer(1, 2)), None);
        // values without an entry have an answer of their own
        assert_eq!(gate.answer(None, peer(1, 1)), None);
        gate.remember(None, peer(1, 1), false);
        assert_eq!(gate.answer(None, peer(1, 1)), Some(false));
        assert_eq!(gate.answer(Some("a"), peer(1, 1)), Some(true));

        gate.unlocked_by(peer(1, 1));
        assert!(!gate.take_unlock(peer(1, 2)));
        assert!(gate.take_unlock(peer(1, 1)));
        assert!(!gate.take_unlock(peer(1, 1)));
    }

    #[test]
    fn remembers_the_purpose_per_process() {
        let mut gate = Gate::default();
        let peer = crate::sock::Peer::for_test;
        gate.note_purpose(peer(1, 1), "get \"a\"");
        assert_eq!(gate.purpose(peer(1, 1)), Some("get \"a\""));
        assert_eq!(gate.purpose(peer(1, 2)), None);
        gate.note_purpose(peer(1, 1), "get \"b\"");
        assert_eq!(gate.purpose(peer(1, 1)), Some("get \"b\""));
    }

    #[test]
    fn an_unknown_value_syncs_at_most_once_a_minute() {
        let mut gate = Gate::default();
        assert!(gate.may_resync());
        assert!(!gate.may_resync());
        gate.resynced = std::time::Instant::now()
            .checked_sub(RESYNC_INTERVAL + std::time::Duration::from_secs(1));
        assert!(gate.may_resync());
    }
}

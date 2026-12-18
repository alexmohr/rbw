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
// The record is kept on disk between runs, authenticated with a key derived
// from the user's key, so the cache file, which anyone running as the user
// can edit, is never trusted for this. A missing or invalid record is only
// replaced right after a login, which needs the master password.

use anyhow::Context as _;
use hmac::Mac as _;

const GRANT_TTL: std::time::Duration = std::time::Duration::from_secs(10);
// long enough for one `rbw search` to go through a large vault
const SEARCH_TTL: std::time::Duration = std::time::Duration::from_secs(30);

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
    // notes and the values of custom fields that are not hidden: secrets,
    // but one approval can cover them for a whole search
    Notes,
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
    // entry is None for a value the agent has never seen in a sync
    Secret {
        entry: Option<String>,
        reprompt: bool,
        notes: bool,
    },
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

    // names, usernames, uris, folders and public keys are released without
    // asking; everything else in an entry is a secret
    fn add_entry(&mut self, entry: &rbw::db::Entry) {
        use Class::{Notes, Secret, Silent};

        let id = entry.id.as_str();
        self.add(id, Silent, Some(&entry.name));
        self.add(id, Silent, entry.folder.as_deref());
        self.add(id, Notes, entry.notes.as_deref());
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
            let hidden = field.ty == Some(rbw::api::FieldType::Hidden);
            self.add(id, Secret, field.name.as_deref());
            self.add(
                id,
                if hidden { Secret } else { Notes },
                field.value.as_deref(),
            );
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
        self.names.extend(seen.names);
        self.reprompt = seen.reprompt;
        *self != before
    }

    pub fn classify(
        &self,
        cipherstring: &rbw::cipherstring::CipherString,
    ) -> Verdict {
        match self.items.get(&rbw::base64::encode(cipherstring.digest())) {
            Some(Item {
                class: Class::Silent,
                ..
            }) => Verdict::Silent,
            Some(Item { entry, class }) => Verdict::Secret {
                entry: Some(entry.clone()),
                reprompt: self.reprompt.contains(entry),
                notes: *class == Class::Notes,
            },
            None => Verdict::Secret {
                entry: None,
                reprompt: false,
                notes: false,
            },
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

#[derive(Default)]
pub struct Gate {
    index: Option<Index>,
    // what the most recent sync showed, not yet merged because that needs
    // the user's key
    pending: Option<Index>,
    // a login happened in this run: its sync may start a new record
    logged_in: bool,
    // an approval covers the other values of the same entry for the same
    // process for a moment, so that one `rbw get` asks once
    // a refusal is remembered the same way, or that `rbw get` would ask
    // again for every other value of the entry
    grants: std::collections::HashMap<
        (String, crate::sock::Peer),
        (std::time::Instant, bool),
    >,
    // processes that were just allowed to read the notes of every entry
    searches:
        std::collections::HashMap<crate::sock::Peer, std::time::Instant>,
    // processes whose request made the user type the master password to
    // unlock: that answer also covers the first entry they read
    unlocks: std::collections::HashMap<crate::sock::Peer, std::time::Instant>,
}

impl Gate {
    pub fn saw(&mut self, entries: &[rbw::db::Entry]) {
        self.pending = Some(Index::from_entries(entries));
    }

    pub fn logged_in(&mut self) {
        self.logged_in = true;
    }

    pub fn ensure(
        &mut self,
        keys: &rbw::locked::Keys,
        file: &std::path::Path,
    ) -> anyhow::Result<&Index> {
        if self.index.is_none() {
            let index =
                match load(file, keys) {
                    Ok(Some(index)) => index,
                    Ok(None) | Err(_) if self.logged_in => Index::default(),
                    Ok(None) => {
                        return Err(anyhow::anyhow!(
                        "the agent has no trusted record of the vault. run \
                         `rbw purge` and `rbw login` to create one"
                    ))
                    }
                    Err(e) => return Err(e.context(
                        "the agent's record of the vault can't be trusted. \
                         if you didn't expect this, something changed it; \
                         run `rbw purge` and `rbw login` to start over",
                    )),
                };
            self.index = Some(index);
            self.logged_in = false;
        }
        // unwrap is safe because we just set it
        let index = self.index.as_mut().unwrap();
        if let Some(seen) = self.pending.take() {
            if index.merge(seen) || !file.exists() {
                save(file, keys, index)?;
            }
        }
        Ok(index)
    }

    // Some(true) or Some(false) when the user just answered for this entry
    // and process
    pub fn answer(
        &mut self,
        entry: &str,
        peer: crate::sock::Peer,
    ) -> Option<bool> {
        let now = std::time::Instant::now();
        self.grants
            .retain(|_, (at, _)| now.duration_since(*at) < GRANT_TTL);
        self.grants
            .get(&(entry.to_string(), peer))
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

    pub fn allow_search(&mut self, peer: crate::sock::Peer) {
        self.searches.insert(peer, std::time::Instant::now());
    }

    pub fn may_search(&mut self, peer: crate::sock::Peer) -> bool {
        let now = std::time::Instant::now();
        self.searches
            .retain(|_, at| now.duration_since(*at) < SEARCH_TTL);
        self.searches.contains_key(&peer)
    }

    pub fn remember(
        &mut self,
        entry: &str,
        peer: crate::sock::Peer,
        ok: bool,
    ) {
        self.grants.insert(
            (entry.to_string(), peer),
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

    fn classify(index: &Index, cipherstring: &str) -> Verdict {
        index.classify(
            &rbw::cipherstring::CipherString::new(cipherstring).unwrap(),
        )
    }

    fn secret_of(entry: &str) -> Verdict {
        Verdict::Secret {
            entry: Some(entry.to_string()),
            reprompt: false,
            notes: false,
        }
    }

    fn notes_of(entry: &str) -> Verdict {
        Verdict::Secret {
            entry: Some(entry.to_string()),
            reprompt: false,
            notes: true,
        }
    }

    #[test]
    fn classifies_fields() {
        let (name, password) = (encrypted("name"), encrypted("hunter2"));
        let entry = login("a", &name, &password);
        let index = Index::from_entries(std::slice::from_ref(&entry));
        assert_eq!(classify(&index, &name), Verdict::Silent);
        assert_eq!(classify(&index, &password), secret_of("a"));
        assert_eq!(
            classify(&index, entry.notes.as_deref().unwrap()),
            notes_of("a")
        );
        assert_eq!(
            classify(&index, &encrypted("never synced")),
            Verdict::Secret {
                entry: None,
                reprompt: false,
                notes: false
            }
        );
    }

    #[test]
    fn relabeled_secret_stays_a_secret_of_its_entry() {
        let (name, password) = (encrypted("name"), encrypted("hunter2"));
        let mut index = Index::from_entries(&[login("a", &name, &password)]);

        // the password of a shows up as the name of b, and as the password
        // of c, which could be on the allowlist
        let other = encrypted("other");
        let seen = Index::from_entries(&[
            login("b", &password, &other),
            login("c", &encrypted("c"), &password),
        ]);
        assert!(index.merge(seen));
        assert_eq!(classify(&index, &password), secret_of("a"));

        // also when the first sync of a run is the hostile one
        let hostile =
            Index::from_entries(&[login("b", &password, &password)]);
        assert_eq!(classify(&hostile, &password), secret_of("b"));
    }

    #[test]
    fn hidden_fields_and_relabeled_passwords_are_not_notes() {
        let (name, password) = (encrypted("name"), encrypted("hunter2"));
        let (shown, hidden) = (encrypted("shown"), encrypted("hidden"));
        let mut entry = login("a", &name, &password);
        entry.fields = vec![
            rbw::db::Field {
                ty: Some(rbw::api::FieldType::Text),
                name: None,
                value: Some(shown.clone()),
                linked_id: None,
            },
            rbw::db::Field {
                ty: Some(rbw::api::FieldType::Hidden),
                name: None,
                value: Some(hidden.clone()),
                linked_id: None,
            },
        ];
        let mut index = Index::from_entries(&[entry]);
        assert_eq!(classify(&index, &shown), notes_of("a"));
        assert_eq!(classify(&index, &hidden), secret_of("a"));

        // a password that later shows up as the notes of another entry
        let mut other = login("b", &encrypted("b"), &encrypted("x"));
        other.notes = Some(password.clone());
        index.merge(Index::from_entries(&[other]));
        assert_eq!(classify(&index, &password), secret_of("a"));
    }

    #[test]
    fn reprompt_follows_the_latest_sync() {
        let (name, password) = (encrypted("name"), encrypted("hunter2"));
        let mut entry = login("a", &name, &password);
        entry.master_password_reprompt =
            rbw::api::CipherRepromptType::Password;
        let mut index = Index::from_entries(std::slice::from_ref(&entry));
        assert_eq!(
            classify(&index, &password),
            Verdict::Secret {
                entry: Some("a".to_string()),
                reprompt: true,
                notes: false
            }
        );
        entry.master_password_reprompt = rbw::api::CipherRepromptType::None;
        index.merge(Index::from_entries(&[entry]));
        assert_eq!(classify(&index, &password), secret_of("a"));
    }

    #[test]
    fn record_survives_restart_and_detects_changes() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("index.json");
        let (name, password) = (encrypted("name"), encrypted("hunter2"));
        let entries = [login("a", &name, &password)];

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
        assert_eq!(classify(index, &password), secret_of("a"));

        // a new run whose first sync relabels the password
        let mut gate = Gate::default();
        gate.saw(&[login("b", &password, &encrypted("x"))]);
        let index = gate.ensure(&keys(1), &file).unwrap();
        assert_eq!(classify(index, &password), secret_of("a"));

        // another key, or an edited file, is refused
        assert!(Gate::default().ensure(&keys(2), &file).is_err());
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
        assert_eq!(classify(index, &password), secret_of("a"));
    }

    #[test]
    fn grants_are_per_entry_and_process() {
        let peer = crate::sock::Peer::for_test;
        let mut gate = Gate::default();
        assert_eq!(gate.answer("a", peer(1, 1)), None);
        gate.remember("a", peer(1, 1), true);
        gate.remember("b", peer(1, 1), false);
        assert_eq!(gate.answer("a", peer(1, 1)), Some(true));
        assert_eq!(gate.answer("b", peer(1, 1)), Some(false));
        assert_eq!(gate.answer("a", peer(2, 1)), None);
        // the same pid, but another process
        assert_eq!(gate.answer("a", peer(1, 2)), None);

        gate.unlocked_by(peer(1, 1));
        assert!(!gate.take_unlock(peer(1, 2)));
        assert!(gate.take_unlock(peer(1, 1)));
        assert!(!gate.take_unlock(peer(1, 1)));

        assert!(!gate.may_search(peer(1, 1)));
        gate.allow_search(peer(1, 1));
        assert!(gate.may_search(peer(1, 1)));
        assert!(!gate.may_search(peer(1, 2)));
    }
}

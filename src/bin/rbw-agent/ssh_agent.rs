use rsa::signature::{SignatureEncoding as _, Signer as _};
use signature::Signer as _;

const SSH_AGENT_RSA_SHA2_256: u32 = 2;
const SSH_AGENT_RSA_SHA2_512: u32 = 4;

#[derive(Clone)]
pub struct SshAgent {
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
}

impl SshAgent {
    pub fn new(
        state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    ) -> Self {
        Self { state }
    }

    pub async fn run(self) -> anyhow::Result<()> {
        let socket = rbw::dirs::ssh_agent_socket_file();

        let _ = std::fs::remove_file(&socket); // Ignore error if it doesn't exist

        let listener = tokio::net::UnixListener::bind(socket)?;
        ssh_agent_lib::agent::listen(listener, self).await?;

        Ok(())
    }
}

impl ssh_agent_lib::agent::Agent<tokio::net::UnixListener> for SshAgent {
    fn new_session(
        &mut self,
        socket: &tokio::net::UnixStream,
    ) -> impl ssh_agent_lib::agent::Session {
        SshSession {
            state: self.state.clone(),
            peer: crate::sock::Peer::of(socket),
            bindings: Bindings::default(),
        }
    }
}

// one per connection, so that the prompt can say who is asking and an
// answer can be remembered for that process
struct SshSession {
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    peer: Option<crate::sock::Peer>,
    bindings: Bindings,
}

#[ssh_agent_lib::async_trait]
impl ssh_agent_lib::agent::Session for SshSession {
    async fn request_identities(
        &mut self,
    ) -> Result<
        Vec<ssh_agent_lib::proto::Identity>,
        ssh_agent_lib::error::AgentError,
    > {
        Ok(
            crate::actions::get_ssh_public_keys(
                self.state.clone(),
                self.peer,
            )
            .await
            .map_err(|e| ssh_agent_lib::error::AgentError::Other(e.into()))?
            .into_iter()
            .map(|key| ssh_agent_lib::proto::Identity {
                pubkey: key.key_data().clone(),
                comment: String::new(),
            })
            .collect(),
        )
    }

    async fn sign(
        &mut self,
        request: ssh_agent_lib::proto::SignRequest,
    ) -> Result<
        ssh_agent_lib::ssh_key::Signature,
        ssh_agent_lib::error::AgentError,
    > {
        let pubkey =
            ssh_agent_lib::ssh_key::PublicKey::new(request.pubkey, "");

        let login = login(
            &request.data,
            &pubkey.to_bytes().unwrap_or_default(),
            &self.bindings,
        );

        let private_key = crate::actions::find_ssh_private_key(
            self.state.clone(),
            self.peer,
            pubkey,
            &used_for(&request.data),
            login.as_ref(),
            self.peer.filter(|_| !self.bindings.forwarded),
        )
        .await
        .map_err(|e| ssh_agent_lib::error::AgentError::Other(e.into()))?;

        match private_key.key_data() {
            ssh_agent_lib::ssh_key::private::KeypairData::Ed25519(key) => key
                .try_sign(&request.data)
                .map_err(ssh_agent_lib::error::AgentError::other),

            ssh_agent_lib::ssh_key::private::KeypairData::Rsa(key) => {
                sign_rsa(key, &request.data, request.flags)
            }

            // TODO: Check which other key types are supported by bitwarden
            other => Err(ssh_agent_lib::error::AgentError::Other(
                format!("Unsupported key type: {other:?}").into(),
            )),
        }
    }

    async fn extension(
        &mut self,
        extension: ssh_agent_lib::proto::Extension,
    ) -> Result<
        Option<ssh_agent_lib::proto::Extension>,
        ssh_agent_lib::error::AgentError,
    > {
        const EXTENSION: u8 = 27;

        // kept in any case: while the agent is locked, it may not know yet
        // whether this will be needed
        if extension.name == "session-bind@openssh.com"
            && self.bindings.add(extension.details.as_ref())
            && self
                .state
                .lock()
                .await
                .gate
                .ssh_limits()
                .is_some_and(|limits| limits.ssh_confirm_logins)
        {
            return Ok(None);
        }
        // what an agent without extensions answers
        Err(ssh_agent_lib::proto::ProtoError::UnsupportedCommand {
            command: EXTENSION,
        }
        .into())
    }
}

fn sign_rsa(
    key: &ssh_agent_lib::ssh_key::private::RsaKeypair,
    data: &[u8],
    flags: u32,
) -> Result<ssh_agent_lib::ssh_key::Signature, ssh_agent_lib::error::AgentError>
{
    // the primes are secret, so size them by the public modulus
    let bits = u32::try_from(key.public.n.as_bytes().len() * 8)
        .map_err(ssh_agent_lib::error::AgentError::other)?;
    let uint = |n: &ssh_agent_lib::ssh_key::Mpint| {
        rsa::BoxedUint::from_be_slice(n.as_bytes(), bits)
            .map_err(ssh_agent_lib::error::AgentError::other)
    };
    let rsa_key = rsa::PrivateKey::from_p_q(
        uint(&key.private.p)?,
        uint(&key.private.q)?,
        uint(&key.public.e)?,
    )
    .map_err(ssh_agent_lib::error::AgentError::other)?;

    // try_sign blinds with the system's random numbers, as long as the
    // getrandom feature of rsa is on, which it is by default
    let (algorithm, signature) = if flags & SSH_AGENT_RSA_SHA2_512 != 0 {
        (
            "rsa-sha2-512",
            rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha512>::new(rsa_key)
                .try_sign(data),
        )
    } else if flags & SSH_AGENT_RSA_SHA2_256 != 0 {
        (
            "rsa-sha2-256",
            rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(rsa_key)
                .try_sign(data),
        )
    } else {
        (
            "ssh-rsa",
            rsa::pkcs1v15::SigningKey::<sha1::Sha1>::new_unprefixed(rsa_key)
                .try_sign(data),
        )
    };
    let signature =
        signature.map_err(ssh_agent_lib::error::AgentError::other)?;

    ssh_agent_lib::ssh_key::Signature::new(
        ssh_agent_lib::ssh_key::Algorithm::new(algorithm)
            .map_err(ssh_agent_lib::error::AgentError::other)?,
        signature.to_bytes(),
    )
    .map_err(ssh_agent_lib::error::AgentError::other)
}

// Says what a signature is for, from the data that is signed, so a client
// can't claim something else.
fn used_for(data: &[u8]) -> String {
    login_user(data).map_or_else(
        || {
            namespace(data).map_or_else(
                || "for an unknown purpose".to_string(),
                |namespace| format!("for a signature for \"{namespace}\""),
            )
        },
        |user| format!("to log in as \"{user}\""),
    )
}

// RFC 4252, section 7
fn login_user(data: &[u8]) -> Option<String> {
    const USERAUTH_REQUEST: u8 = 50;

    let (_session, rest) = ssh_string(data)?;
    let rest = rest.strip_prefix(&[USERAUTH_REQUEST])?;
    let (user, rest) = ssh_string(rest)?;
    let (service, rest) = ssh_string(rest)?;
    let (method, _) = ssh_string(rest)?;
    if service != b"ssh-connection" || !method.starts_with(b"publickey") {
        return None;
    }
    Some(String::from_utf8_lossy(user).to_string())
}

// What is known about a login from the data that is signed for it.
#[derive(Debug, PartialEq, Eq)]
pub struct Login {
    pub user: Option<String>,
    // the fingerprint of the server's key. None if nothing proves which
    // machine it is
    pub host_key: Option<String>,
}

// None only for what can't be a login: a server would have to use 1.4 GB of
// session id to accept data that starts with SSHSIG
fn login(data: &[u8], key: &[u8], bindings: &Bindings) -> Option<Login> {
    if namespace(data).is_some() {
        return None;
    }
    let host_key = complete_login(data, key).and_then(|(session, named)| {
        match (named, bindings.host_key(session)) {
            (Some(named), Some(bound)) if named != bound => None,
            (Some(named), _) => Some(named),
            (None, bound) => bound.filter(|_| bindings.is_direct()),
        }
    });
    Some(Login {
        user: login_user(data),
        host_key: host_key.and_then(host_fingerprint),
    })
}

// None for a certificate: ssh-keygen shows the fingerprint of the key in it,
// which would need a look at who signed it too
fn host_fingerprint(host_key: &[u8]) -> Option<String> {
    use sha2::Digest as _;

    let (key_type, _) = ssh_string(host_key)?;
    (!key_type.ends_with(b"-cert-v01@openssh.com")).then(|| {
        ssh_agent_lib::ssh_key::Fingerprint::Sha256(
            sha2::Sha256::digest(host_key).into(),
        )
        .to_string()
    })
}

// The session id and the host key, if the login names one. This is RFC 4252,
// section 7, or publickey-hostbound-v00@openssh.com from the PROTOCOL file of
// OpenSSH, which adds the host key. The server only accepts that signature if
// the host key is its own.
fn complete_login<'a>(
    data: &'a [u8],
    key: &[u8],
) -> Option<(&'a [u8], Option<&'a [u8]>)> {
    const USERAUTH_REQUEST: u8 = 50;

    let (session, rest) = ssh_string(data)?;
    let rest = rest.strip_prefix(&[USERAUTH_REQUEST])?;
    let (user, rest) = ssh_string(rest)?;
    let (service, rest) = ssh_string(rest)?;
    let (method, rest) = ssh_string(rest)?;
    let rest = rest.strip_prefix(&[1])?;
    let (algorithm, rest) = ssh_string(rest)?;
    let (signed_with, rest) = ssh_string(rest)?;
    let (host_key, rest) = match method {
        b"publickey" => (None, rest),
        b"publickey-hostbound-v00@openssh.com" => {
            let (host_key, rest) = ssh_string(rest)?;
            (Some(host_key), rest)
        }
        _ => return None,
    };

    let key_type = match algorithm {
        b"rsa-sha2-256" | b"rsa-sha2-512" => b"ssh-rsa",
        other => other,
    };
    (!session.is_empty()
        && std::str::from_utf8(user).is_ok()
        && service == b"ssh-connection"
        && key_type == ssh_string(key)?.0
        && signed_with == key
        && rest.is_empty())
    .then_some((session, host_key))
}

// What session-bind@openssh.com from the PROTOCOL.agent file of OpenSSH said
// on this connection. The server signs the session id, which is a hash over
// its host key among others, so another server's signature doesn't fit it.
#[derive(Default)]
struct Bindings {
    verified: Vec<Binding>,
    // one that was refused, or is for an agent that is forwarded to another
    // machine, whose requests then come over this connection
    doubtful: bool,
    // the requests may be from that other machine, and not from the process
    // that is connected
    forwarded: bool,
}

struct Binding {
    session: Vec<u8>,
    host_key: Vec<u8>,
}

impl Bindings {
    // the same rules as process_ext_session_bind in ssh-agent.c: a refusal
    // is final, and nothing can follow a binding that is not forwarded
    fn add(&mut self, details: &[u8]) -> bool {
        const MAX_BINDINGS: usize = 16;
        const MAX_SESSION: usize = 128;

        // also if it is refused
        self.forwarded |= details.last() != Some(&0);
        let Some((binding, forwarded)) = verified_binding(details) else {
            self.doubtful = true;
            return false;
        };
        let known = self.host_key(&binding.session);
        if known == Some(&binding.host_key) && !forwarded {
            return true;
        }
        let refused = known.is_some()
            || self.is_direct()
            || self.verified.len() == MAX_BINDINGS
            || binding.session.len() > MAX_SESSION;
        self.doubtful |= refused || forwarded;
        if !refused {
            self.verified.push(binding);
        }
        !refused
    }

    fn host_key(&self, session: &[u8]) -> Option<&[u8]> {
        self.verified
            .iter()
            .find(|binding| binding.session == session)
            .map(|binding| binding.host_key.as_slice())
    }

    // whether this is known to be the connection of an ssh that logs in with
    // it, and nothing else
    fn is_direct(&self) -> bool {
        self.verified.len() == 1 && !self.doubtful
    }
}

fn verified_binding(details: &[u8]) -> Option<(Binding, bool)> {
    use signature::Verifier as _;

    let (host_key, rest) = ssh_string(details)?;
    let (session, rest) = ssh_string(rest)?;
    let (signature, rest) = ssh_string(rest)?;
    let forwarded = match rest {
        [0] => false,
        [_] => true,
        _ => return None,
    };
    ssh_agent_lib::ssh_key::PublicKey::from_bytes(host_key)
        .ok()?
        .key_data()
        .verify(
            session,
            &ssh_agent_lib::ssh_key::Signature::try_from(signature).ok()?,
        )
        .ok()?;
    Some((
        Binding {
            session: session.to_vec(),
            host_key: host_key.to_vec(),
        },
        forwarded,
    ))
}

// what ssh-keygen -Y sign makes, for example for git
fn namespace(data: &[u8]) -> Option<String> {
    let (namespace, _) = ssh_string(data.strip_prefix(b"SSHSIG")?)?;
    Some(String::from_utf8_lossy(namespace).to_string())
}

fn ssh_string(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = data.split_first_chunk::<4>()?;
    rest.split_at_checked(usize::try_from(u32::from_be_bytes(*len)).ok()?)
}

#[cfg(test)]
mod test {
    use super::*;

    use std::os::unix::fs::PermissionsExt as _;

    const EMAIL: &str = "test@example.com";
    const PASSWORD: &str = "hunter2";
    const CANCEL: &str = "ERR 83886179 cancelled";

    fn keys() -> rbw::locked::Keys {
        repeated(1)
    }

    fn other_keys() -> rbw::locked::Keys {
        repeated(2)
    }

    fn repeated(byte: u8) -> rbw::locked::Keys {
        let mut key = rbw::locked::Vec::new();
        key.extend(std::iter::repeat_n(byte, 64));
        rbw::locked::Keys::new(key)
    }

    fn encrypted(plaintext: &str) -> String {
        encrypted_with(&keys(), plaintext.as_bytes())
    }

    fn encrypted_with(keys: &rbw::locked::Keys, plaintext: &[u8]) -> String {
        rbw::cipherstring::CipherString::encrypt_symmetric(keys, plaintext)
            .unwrap()
            .to_string()
    }

    fn keys_from(text: &str) -> rbw::locked::Keys {
        let mut typed = rbw::locked::Vec::new();
        typed.extend(text.bytes());
        rbw::identity::Identity::new(
            EMAIL,
            &rbw::locked::Password::new(typed),
            rbw::api::KdfType::Pbkdf2,
            5000,
            None,
            None,
        )
        .unwrap()
        .keys
    }

    fn string(s: &str) -> Vec<u8> {
        let len = u32::try_from(s.len()).unwrap();
        [&len.to_be_bytes(), s.as_bytes()].concat()
    }

    fn login(user: &str) -> Vec<u8> {
        [
            string("session"),
            vec![50],
            string(user),
            string("ssh-connection"),
            string("publickey-hostbound-v00@openssh.com"),
            vec![1],
        ]
        .concat()
    }

    #[test]
    fn says_what_a_signature_is_for() {
        assert_eq!(super::used_for(&login("root")), "to log in as \"root\"");
        assert_eq!(
            super::used_for(&[b"SSHSIG".to_vec(), string("git")].concat()),
            "for a signature for \"git\""
        );
        for unknown in [&b""[..], b"hello", b"SSHSIG\xff\xff\xff\xffgit"] {
            assert_eq!(super::used_for(unknown), "for an unknown purpose");
        }
    }

    #[test]
    fn openssh_signs_without_a_prompt_while_unlocked() {
        crate::test_home::run(
            "ssh_agent::test::openssh_signs_without_a_prompt_while_unlocked",
            sign_in,
        );
    }

    struct Setup {
        state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
        prompts: std::path::PathBuf,
        // what the user does with the next prompts
        answer: std::path::PathBuf,
        // encrypted, in the order of the names
        private_keys: Vec<String>,
    }

    impl Setup {
        fn asked(&self) -> usize {
            std::fs::read_to_string(&self.prompts)
                .map_or(0, |prompts| prompts.lines().count())
        }

        fn answers(&self, answer: &str) {
            std::fs::write(&self.answer, answer).unwrap();
        }

        async fn set(
            &self,
            list: rbw::protocol::SshList,
            keys: Option<Vec<String>>,
        ) -> anyhow::Result<()> {
            crate::actions::change_ssh_keys(
                &self.state,
                &rbw::protocol::Environment::default(),
                None,
                list,
                keys,
            )
            .await
        }

        async fn set_logins(
            &self,
            change: rbw::protocol::SshLogins,
        ) -> anyhow::Result<()> {
            crate::actions::change_ssh_logins(
                &self.state,
                &rbw::protocol::Environment::default(),
                None,
                change,
            )
            .await
        }

        // sets them with the master password, and then refuses every prompt
        async fn confirm_logins(&self, hosts: &[String]) {
            use rbw::protocol::SshLogins::{Confirm, Hosts};

            self.answers(&typed(PASSWORD));
            let hosts = hosts.iter().map(|h| h.parse().unwrap()).collect();
            self.set_logins(Hosts(hosts)).await.unwrap();
            self.set_logins(Confirm(true)).await.unwrap();
            self.answers(CANCEL);
        }

        fn last_prompt(&self) -> String {
            let prompts = std::fs::read_to_string(&self.prompts).unwrap();
            prompts.lines().last().unwrap().to_string()
        }
    }

    fn typed(text: &str) -> String {
        format!("D {text}\nOK")
    }

    fn fingerprint(key: &ssh_agent_lib::ssh_key::PublicKey) -> String {
        key.fingerprint(ssh_agent_lib::ssh_key::HashAlg::Sha256)
            .to_string()
    }

    // an unlocked agent with an ssh key for each name, whose public key is in
    // <name>.pub
    fn setup(dir: &std::path::Path, names: &[&str]) -> Setup {
        for file in [
            rbw::dirs::config_file(),
            rbw::dirs::db_file("default", EMAIL),
            rbw::dirs::ssh_agent_socket_file(),
        ] {
            assert!(file.starts_with(dir), "{}", file.display());
        }
        rbw::dirs::make_all().unwrap();

        // notes what it was asked, one line each
        let prompts = dir.join("prompts");
        let answer = dir.join("answer");
        std::fs::write(&answer, CANCEL).unwrap();
        let pinentry = dir.join("pinentry");
        std::fs::write(
            &pinentry,
            format!(
                "#!/bin/sh\necho OK\n\
                 while read -r line; do [ ${{#line}} -le 1000 ] || exit 1; case $line in\n\
                 GETPIN*) cat '{}'; echo;;\n\
                 SETDESC*) printf '%s\\n' \"$line\" >> '{}'; echo OK;;\n\
                 *) echo OK;;\nesac; done\n",
                answer.display(),
                prompts.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(
            &pinentry,
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();

        let mut config = rbw::config::Config::new();
        config.email = Some(EMAIL.to_string());
        config.pinentry = pinentry.to_str().unwrap().to_string();
        config.save().unwrap();
        crate::test_home::assert_pinentry(&pinentry);

        let mut private_keys = vec![];
        let mut entries = vec![];
        for name in names {
            let key = dir.join(name);
            run(std::process::Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-f"])
                .arg(&key));
            let public =
                std::fs::read_to_string(key.with_extension("pub")).unwrap();
            let private = encrypted(&std::fs::read_to_string(&key).unwrap());
            // only the agent can sign from here on
            std::fs::remove_file(&key).unwrap();
            private_keys.push(private.clone());
            entries.push(rbw::db::Entry {
                id: (*name).to_string(),
                org_id: None,
                folder: None,
                folder_id: None,
                name: encrypted(name),
                data: rbw::db::EntryData::SshKey {
                    private_key: Some(private),
                    public_key: Some(encrypted(public.trim())),
                    fingerprint: None,
                },
                fields: vec![],
                notes: None,
                history: vec![],
                key: None,
                master_password_reprompt:
                    rbw::api::CipherRepromptType::Password,
            });
        }

        let mut db = rbw::db::Db::new();
        db.kdf = Some(rbw::api::KdfType::Pbkdf2);
        db.iterations = Some(5000);
        db.protected_key =
            Some(encrypted_with(&keys_from(PASSWORD), &[1; 64]));
        db.protected_private_key = Some(encrypted("unused"));
        db.entries = entries;
        let server = rbw::config::Config::load().unwrap().server_name();
        assert!(rbw::dirs::db_file(&server, EMAIL).starts_with(dir));
        db.save(&server, EMAIL).unwrap();

        let mut gate = crate::gate::Gate::default();
        gate.logged_in();
        gate.saw(&db.entries);
        let hour = std::time::Duration::from_secs(3600);
        let state = std::sync::Arc::new(tokio::sync::Mutex::new(
            crate::state::State {
                priv_key: Some(keys()),
                org_keys: Some(std::collections::HashMap::new()),
                timeout: crate::timeout::Timeout::new().0,
                timeout_duration: hour,
                sync_timeout: crate::timeout::Timeout::new().0,
                sync_timeout_duration: hour,
                notifications_handler: crate::notifications::Handler::new(),
                gate,
                ssh_approvals: vec![],
                last_environment: rbw::protocol::Environment::default(),
                #[cfg(feature = "clipboard")]
                clipboard: None,
            },
        ));
        Setup {
            state,
            prompts,
            answer,
            private_keys,
        }
    }

    #[tokio::main]
    async fn sign_in(dir: &std::path::Path) {
        let setup = setup(dir, &["key"]);
        let state = setup.state.clone();
        tokio::spawn(super::SshAgent::new(state.clone()).run());
        let socket = rbw::dirs::ssh_agent_socket_file();
        for _ in 0..100 {
            if socket.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        let message = dir.join("message");
        std::fs::write(&message, "hello").unwrap();
        let sign = || {
            let (dir, socket) = (dir.to_path_buf(), socket.clone());
            let message = message.clone();
            tokio::task::spawn_blocking(move || {
                std::process::Command::new("ssh-keygen")
                    .args(["-q", "-Y", "sign", "-n", "test", "-f"])
                    .arg(dir.join("key.pub"))
                    .arg(message)
                    .env("SSH_AUTH_SOCK", socket)
                    .output()
                    .unwrap()
            })
        };

        let output = sign().await.unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(setup.asked(), 0);
        let signature = dir.join("message.sig");
        run(std::process::Command::new("ssh-keygen")
            .args(["-Y", "check-novalidate", "-n", "test", "-s"])
            .arg(&signature)
            .stdin(std::fs::File::open(&message).unwrap()));
        std::fs::remove_file(&signature).unwrap();

        // the signature must not have opened the key for reading
        let environment = rbw::protocol::Environment::default();
        crate::actions::decrypt_cipher(
            state.clone(),
            &environment,
            None,
            &setup.private_keys[0],
            None,
            None,
            crate::gate::Use::Release,
        )
        .await
        .unwrap_err();
        assert_eq!(setup.asked(), 1);

        state.lock().await.clear();
        assert!(!sign().await.unwrap().status.success());
        assert!(!signature.exists());
        assert!(setup.asked() > 1);
    }

    #[test]
    fn uses_only_the_configured_keys() {
        crate::test_home::run(
            "ssh_agent::test::uses_only_the_configured_keys",
            limit_keys,
        );
    }

    #[tokio::main]
    async fn limit_keys(dir: &std::path::Path) {
        use ssh_agent_lib::agent::Session as _;

        let setup = setup(dir, &["ours", "other"]);
        let [ours, other] = ["ours.pub", "other.pub"].map(|file| {
            std::fs::read_to_string(dir.join(file))
                .unwrap()
                .parse::<ssh_agent_lib::ssh_key::PublicKey>()
                .unwrap()
        });
        setup.answers(&typed(PASSWORD));
        let mut session = super::SshSession {
            state: setup.state.clone(),
            peer: None,
            bindings: super::Bindings::default(),
        };

        for (ssh_keys, allowed) in [
            (None, vec![&ours, &other]),
            (Some(vec![fingerprint(&ours)]), vec![&ours]),
            (Some(vec![]), vec![]),
        ] {
            setup
                .set(rbw::protocol::SshList::Allowed, ssh_keys)
                .await
                .unwrap();

            let listed: Vec<_> = session
                .request_identities()
                .await
                .unwrap()
                .into_iter()
                .map(|identity| identity.pubkey)
                .collect();
            let expected: Vec<_> =
                allowed.iter().map(|key| key.key_data().clone()).collect();
            assert_eq!(listed, expected);

            for key in [&ours, &other] {
                let signed = session
                    .sign(ssh_agent_lib::proto::SignRequest {
                        pubkey: key.key_data().clone(),
                        data: b"hello".to_vec(),
                        flags: 0,
                    })
                    .await;
                assert_eq!(signed.is_ok(), allowed.contains(&key));
            }
        }

        // a key that is refused anyway is not worth a prompt
        let asked = setup.asked();
        setup.state.lock().await.clear();
        assert_eq!(session.request_identities().await.unwrap().len(), 0);
        session
            .sign(ssh_agent_lib::proto::SignRequest {
                pubkey: other.key_data().clone(),
                data: b"hello".to_vec(),
                flags: 0,
            })
            .await
            .unwrap_err();
        assert_eq!(setup.asked(), asked);
    }

    #[test]
    fn a_key_it_cannot_read_does_not_hide_the_others() {
        crate::test_home::run(
            "ssh_agent::test::a_key_it_cannot_read_does_not_hide_the_others",
            skip_unreadable,
        );
    }

    #[tokio::main]
    async fn skip_unreadable(dir: &std::path::Path) {
        use ssh_agent_lib::agent::Session as _;

        let setup = setup(dir, &["future", "ours"]);
        let ours = public_key(&dir.join("ours.pub"));
        let server = rbw::config::Config::load().unwrap().server_name();
        let mut session = super::SshSession {
            state: setup.state.clone(),
            peer: None,
            bindings: super::Bindings::default(),
        };

        let kind = "ssh-from-the-future";
        let future = rbw::base64::encode(host_key(kind, 7));
        for text in [format!("{kind} {future}"), String::new()] {
            let mut db = rbw::db::Db::load(&server, EMAIL).unwrap();
            let rbw::db::EntryData::SshKey { public_key, .. } =
                &mut db.entries[0].data
            else {
                unreachable!()
            };
            *public_key = Some(encrypted(&text));
            db.save(&server, EMAIL).unwrap();
            setup.state.lock().await.gate.saw(&db.entries);

            let listed = session.request_identities().await.unwrap();
            assert_eq!(listed.len(), 1);
            assert_eq!(&listed[0].pubkey, ours.key_data());
            session
                .sign(ssh_agent_lib::proto::SignRequest {
                    pubkey: ours.key_data().clone(),
                    data: b"hello".to_vec(),
                    flags: 0,
                })
                .await
                .unwrap();
        }
    }

    #[test]
    fn only_the_master_password_changes_the_lists() {
        crate::test_home::run(
            "ssh_agent::test::only_the_master_password_changes_the_lists",
            change_lists,
        );
    }

    #[tokio::main]
    async fn change_lists(dir: &std::path::Path) {
        use rbw::protocol::SshList::{Allowed, Confirmed};

        let setup = setup(dir, &["ours"]);
        let ours = fingerprint(
            &std::fs::read_to_string(dir.join("ours.pub"))
                .unwrap()
                .parse()
                .unwrap(),
        );
        let limits = || async {
            setup.state.lock().await.gate.ssh_limits().cloned().unwrap()
        };
        let file = rbw::dirs::gate_index_file(
            &rbw::config::Config::load().unwrap().server_name(),
            EMAIL,
        );

        // a typo is an error, and not worth a prompt
        let missing = format!("SHA256:{}", "A".repeat(43));
        setup.set(Confirmed, Some(vec![missing])).await.unwrap_err();
        assert_eq!(setup.asked(), 0);

        for answer in [CANCEL.to_string(), typed("wrong")] {
            setup.answers(&answer);
            setup
                .set(Confirmed, Some(vec![ours.clone()]))
                .await
                .unwrap_err();
            assert_eq!(limits().await, rbw::protocol::SshLimits::default());
        }
        assert_eq!(setup.asked(), 4);

        setup.answers(&typed(PASSWORD));
        for (list, asked) in [(Confirmed, 5), (Allowed, 6), (Allowed, 6)] {
            setup.set(list, Some(vec![ours.clone()])).await.unwrap();
            assert_eq!(setup.asked(), asked);
        }
        let prompt = setup.last_prompt();
        assert!(prompt.contains(&format!("\"ours\" {ours}")), "{prompt}");
        let set = limits().await;
        assert!(set.allows(&ours) && set.confirms(&ours));

        // a local copy of the vault that was made to fit another password
        // doesn't help
        let server = rbw::config::Config::load().unwrap().server_name();
        let real = rbw::db::Db::load(&server, EMAIL).unwrap();
        let mut forged = rbw::db::Db::load(&server, EMAIL).unwrap();
        forged.protected_key =
            Some(encrypted_with(&keys_from("forged"), &[2; 64]));
        forged.protected_private_key =
            Some(encrypted_with(&other_keys(), b"unused"));
        forged.save(&server, EMAIL).unwrap();
        setup.answers(&typed("forged"));
        let err = setup.set(Confirmed, None).await.unwrap_err();
        assert!(err.to_string().contains("vault key"), "{err:#}");
        assert_eq!(limits().await, set);
        real.save(&server, EMAIL).unwrap();

        // kept over a restart and a login, but not when changed by hand
        for login in [false, true] {
            let mut gate = crate::gate::Gate::default();
            if login {
                gate.logged_in();
            }
            gate.ensure(&keys(), &file).unwrap();
            assert_eq!(gate.ssh_limits(), Some(&set));
        }
        let record = std::fs::read_to_string(&file).unwrap();
        let changed = record.replace(&ours, "");
        assert_ne!(record, changed);
        std::fs::write(&file, changed).unwrap();
        crate::gate::Gate::default()
            .ensure(&keys(), &file)
            .unwrap_err();
    }

    #[test]
    fn asks_for_every_signature_with_a_key_to_confirm() {
        crate::test_home::run(
            "ssh_agent::test::asks_for_every_signature_with_a_key_to_confirm",
            confirm_keys,
        );
    }

    #[tokio::main]
    async fn confirm_keys(dir: &std::path::Path) {
        use ssh_agent_lib::agent::Session as _;

        let setup = setup(dir, &["admin", "daily"]);
        let [admin, daily] = ["admin.pub", "daily.pub"].map(|file| {
            std::fs::read_to_string(dir.join(file))
                .unwrap()
                .parse::<ssh_agent_lib::ssh_key::PublicKey>()
                .unwrap()
        });
        setup.answers(&typed(PASSWORD));
        setup
            .set(
                rbw::protocol::SshList::Confirmed,
                Some(vec![fingerprint(&admin)]),
            )
            .await
            .unwrap();
        std::fs::remove_file(&setup.prompts).unwrap();
        setup.answers(CANCEL);
        let mut session = super::SshSession {
            state: setup.state.clone(),
            peer: None,
            bindings: super::Bindings::default(),
        };
        let request = |key: &ssh_agent_lib::ssh_key::PublicKey| {
            ssh_agent_lib::proto::SignRequest {
                pubkey: key.key_data().clone(),
                data: login("root"),
                flags: 0,
            }
        };

        assert_eq!(session.request_identities().await.unwrap().len(), 2);
        session.sign(request(&daily)).await.unwrap();
        assert_eq!(setup.asked(), 0);

        session.sign(request(&admin)).await.unwrap_err();
        assert_eq!(setup.asked(), 1);
        let prompt = setup.last_prompt();
        assert!(
            prompt.contains(
                "sign with the ssh key \"admin\" to log in as \"root\""
            ),
            "{prompt}"
        );

        setup.answers(&typed("wrong"));
        session.sign(request(&admin)).await.unwrap_err();
        assert_eq!(setup.asked(), 4);

        setup.answers(&typed(PASSWORD));
        for asked in [5, 6] {
            session.sign(request(&admin)).await.unwrap();
            assert_eq!(setup.asked(), asked);
        }

        // unlocking for a signature confirms that one, but not the next
        setup.state.lock().await.clear();
        for asked in [7, 8] {
            session.sign(request(&admin)).await.unwrap();
            assert_eq!(setup.asked(), asked);
        }

        // unlocking for something else confirms nothing
        setup.state.lock().await.clear();
        session.sign(request(&daily)).await.unwrap();
        assert_eq!(setup.asked(), 9);
        setup.answers(CANCEL);
        session.sign(request(&admin)).await.unwrap_err();
        assert_eq!(setup.asked(), 10);
    }

    fn public_key(
        file: &std::path::Path,
    ) -> ssh_agent_lib::ssh_key::PublicKey {
        std::fs::read_to_string(file).unwrap().parse().unwrap()
    }

    fn bytes(b: &[u8]) -> Vec<u8> {
        let len = u32::try_from(b.len()).unwrap();
        [&len.to_be_bytes(), b].concat()
    }

    fn host_key(kind: &str, n: u8) -> Vec<u8> {
        [string(kind), bytes(&[n; 32])].concat()
    }

    fn host_fingerprint(host_key: &[u8]) -> String {
        super::host_fingerprint(host_key).unwrap()
    }

    fn login_to(user: &str, key: &[u8], host_key: &[u8]) -> Vec<u8> {
        [
            login(user),
            string("ssh-ed25519"),
            bytes(key),
            bytes(host_key),
        ]
        .concat()
    }

    // publickey, without a host key
    fn unbound_login(user: &str, key: &[u8]) -> Vec<u8> {
        [
            string("session"),
            vec![50],
            string(user),
            string("ssh-connection"),
            string("publickey"),
            vec![1],
            string("ssh-ed25519"),
            bytes(key),
        ]
        .concat()
    }

    #[test]
    fn recognizes_a_machine_only_in_a_complete_login() {
        let key = host_key("ssh-ed25519", 1);
        let host = host_key("ssh-ed25519", 2);
        let good = login_to("root", &key, &host);
        let none = super::Bindings::default();
        let known = Some(super::Login {
            user: Some("root".to_string()),
            host_key: Some(host_fingerprint(&host)),
        });
        assert_eq!(super::login(&good, &key, &none), known);

        // with a binding, it doesn't have to name the host key
        let unbound = unbound_login("root", &key);
        let bound = |session: &[u8], host: &[u8]| super::Bindings {
            verified: vec![super::Binding {
                session: session.to_vec(),
                host_key: host.to_vec(),
            }],
            doubtful: false,
            forwarded: false,
        };
        let binding = bound(b"session", &host);
        for data in [&unbound, &good] {
            assert_eq!(super::login(data, &key, &binding), known);
        }
        let other_host = host_key("ssh-ed25519", 3);
        for (data, binding) in [
            (&unbound, &none),
            (&unbound, &bound(b"other", &host)),
            (&good, &bound(b"session", &other_host)),
        ] {
            let login = super::login(data, &key, binding).unwrap();
            assert_eq!(login.host_key, None);
        }

        let replaced = |from: &[u8], to: &[u8]| {
            let at = good.windows(from.len()).position(|w| w == from);
            let at = at.unwrap();
            [&good[..at], to, &good[at + from.len()..]].concat()
        };
        let mut unknown = vec![
            [unbound.clone(), vec![0]].concat(),
            [good.clone(), vec![0]].concat(),
            login_to("root", &host_key("ssh-ed25519", 3), &host),
            login_to(
                "root",
                &key,
                &host_key("ssh-ed25519-cert-v01@openssh.com", 2),
            ),
            login_to("root", &key, b""),
            replaced(&string("session"), &string("")),
            replaced(&string("root"), &bytes(b"\xff")),
            replaced(&string("ssh-connection"), &string("other")),
            replaced(
                &[string("ssh-ed25519"), bytes(&key)].concat(),
                &[string("ssh-rsa"), bytes(&key)].concat(),
            ),
            replaced(
                &[vec![1], string("ssh-ed25519")].concat(),
                &[vec![0], string("ssh-ed25519")].concat(),
            ),
            b"hello".to_vec(),
            b"SSHSIG\xff\xff\xff\xffgit".to_vec(),
        ];
        for complete in [&good, &unbound] {
            unknown.extend(
                (0..complete.len()).map(|len| complete[..len].to_vec()),
            );
        }
        for data in unknown {
            let login = super::login(&data, &key, &binding).unwrap();
            assert_eq!(login.host_key, None, "{data:?}");
        }

        let git = [b"SSHSIG".to_vec(), string("git")].concat();
        assert_eq!(super::login(&git, &key, &none), None);
    }

    // what ssh sends after the key exchange
    fn session_bind(
        host: &ssh_agent_lib::ssh_key::PrivateKey,
        signed: &str,
        session: &str,
        forwarded: u8,
    ) -> Vec<u8> {
        use signature::Signer as _;

        let signature: ssh_agent_lib::ssh_key::Signature =
            host.try_sign(signed.as_bytes()).unwrap();
        [
            bytes(&host.public_key().to_bytes().unwrap()),
            string(session),
            bytes(&Vec::try_from(signature).unwrap()),
            vec![forwarded],
        ]
        .concat()
    }

    fn private_key(algorithm: &str) -> ssh_agent_lib::ssh_key::PrivateKey {
        ssh_agent_lib::ssh_key::PrivateKey::random(
            &mut ssh_agent_lib::ssh_key::rand_core::OsRng,
            ssh_agent_lib::ssh_key::Algorithm::new(algorithm).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn follows_the_rules_of_ssh_agent_for_bindings() {
        let host = private_key("ssh-ed25519");
        let ecdsa = private_key("ecdsa-sha2-nistp256");
        let good = session_bind(&host, "a", "a", 0);
        let forwarded = session_bind(&host, "a", "a", 1);
        let next = session_bind(&ecdsa, "b", "b", 0);
        let wrong = session_bind(&host, "b", "a", 0);
        let host_key = host.public_key().to_bytes().unwrap();
        let ecdsa_key = ecdsa.public_key().to_bytes().unwrap();
        let trailing = [good.clone(), vec![0]].concat();
        let same_session = session_bind(&ecdsa, "a", "a", 0);

        // which are accepted, and whether the first session is known by its
        // binding alone
        for (details, accepted, direct) in [
            (&[&good][..], &[true][..], true),
            (&[&good, &good], &[true, true], true),
            (&[&next], &[true], true),
            (&[&good, &next], &[true, false], false),
            (&[&good, &same_session], &[true, false], false),
            (&[&good, &forwarded], &[true, false], false),
            (&[&forwarded], &[true], false),
            (&[&forwarded, &next], &[true, true], false),
            (&[&wrong], &[false], false),
            (&[&wrong, &good], &[false, true], false),
            (&[&trailing], &[false], false),
            (&[&b"".to_vec()], &[false], false),
        ] {
            let mut bindings = super::Bindings::default();
            let added: Vec<_> = details
                .iter()
                .map(|details| bindings.add(details))
                .collect();
            assert_eq!(added, accepted);
            assert_eq!(bindings.is_direct(), direct);
            assert_eq!(
                bindings.forwarded,
                details.iter().any(|details| details.last() != Some(&0))
            );
        }

        let mut bindings = super::Bindings::default();
        assert!(bindings.add(&forwarded) && bindings.add(&next));
        assert_eq!(bindings.host_key(b"a"), Some(host_key.as_slice()));
        assert_eq!(bindings.host_key(b"b"), Some(ecdsa_key.as_slice()));
    }

    #[test]
    fn asks_before_every_login_that_is_not_exempt() {
        crate::test_home::run(
            "ssh_agent::test::asks_before_every_login_that_is_not_exempt",
            confirm_logins,
        );
    }

    #[tokio::main]
    async fn confirm_logins(dir: &std::path::Path) {
        use rbw::protocol::SshLogins::{Confirm, Hosts};
        use ssh_agent_lib::agent::Session as _;

        let setup = setup(dir, &["laptop"]);
        let laptop = public_key(&dir.join("laptop.pub"));
        let key = laptop.to_bytes().unwrap();
        let [ed25519, rsa, known, unlisted] =
            [1, 2, 3, 4].map(|n| host_key("ssh-ed25519", n));
        let mut session = super::SshSession {
            state: setup.state.clone(),
            peer: None,
            bindings: super::Bindings::default(),
        };
        let request = |data: Vec<u8>| ssh_agent_lib::proto::SignRequest {
            pubkey: laptop.key_data().clone(),
            data,
            flags: 0,
        };
        let to = |user: &str, host: &[u8]| login_to(user, &key, host);
        let git = [b"SSHSIG".to_vec(), string("git")].concat();
        let record = rbw::dirs::gate_index_file(
            &rbw::config::Config::load().unwrap().server_name(),
            EMAIL,
        );

        let everything = [
            to("root", &unlisted),
            unbound_login("root", &key),
            b"hello".to_vec(),
            git.clone(),
        ];
        for data in everything.clone() {
            session.sign(request(data)).await.unwrap();
        }
        assert_eq!(setup.asked(), 0);
        let before = std::fs::read_to_string(&record).unwrap();
        assert!(!before.contains("ssh_confirm_logins"));
        assert!(!before.contains("ssh_hosts"));

        // only the master password turns it on
        setup.set_logins(Confirm(true)).await.unwrap_err();
        assert_eq!(setup.asked(), 1);
        session.sign(request(to("root", &rsa))).await.unwrap();

        // without a list, every login asks
        setup.confirm_logins(&[]).await;
        assert!(setup.last_prompt().contains("Known machines: none"));

        // more than pinentry could show in full
        let many: Vec<_> = (0..40)
            .map(|n| {
                let key = host_key("ssh-ed25519", 100 + n);
                format!("machine-{}={}", n / 2, host_fingerprint(&key))
            })
            .collect();
        setup.confirm_logins(&many).await;
        assert!(setup.last_prompt().contains("machine-19 (2 keys)"));
        setup.confirm_logins(&[]).await;

        for data in [
            to("root", &ed25519),
            unbound_login("root", &key),
            b"hello".to_vec(),
        ] {
            let asked = setup.asked();
            session.sign(request(data)).await.unwrap_err();
            assert_eq!(setup.asked(), asked + 1);
        }
        let asked = setup.asked();
        session.sign(request(git.clone())).await.unwrap();
        assert_eq!(setup.asked(), asked);

        let entry = |machine: &str, host: &[u8]| {
            format!("{machine}={}", host_fingerprint(host))
        };
        let hosts = [
            entry("exempt:backup@server", &ed25519),
            entry("exempt:lab", &rsa),
            entry("known", &known),
        ];
        setup.confirm_logins(&hosts).await;
        let prompt = setup.last_prompt();
        for host in &hosts {
            assert!(prompt.contains(host), "{prompt}");
        }

        let asked = setup.asked();
        for data in [
            to("backup", &ed25519),
            to("root", &rsa),
            to("backup", &rsa),
            git.clone(),
        ] {
            session.sign(request(data)).await.unwrap();
        }
        assert_eq!(setup.asked(), asked);

        let wrong_key = host_key("ssh-ed25519", 9);
        let unlisted_name =
            format!("the unlisted machine {}", host_fingerprint(&unlisted));
        for (data, prompt) in [
            (to("root", &ed25519), "log in to \"server\" as \"root\""),
            (to("backup:x", &ed25519), "\"server\" as \"backup:x\""),
            (to("root", &known), "log in to \"known\" as \"root\""),
            // such as the second host key of the same machine
            (to("backup", &unlisted), unlisted_name.as_str()),
            (
                unbound_login("root", &key),
                "an unknown machine as \"root\"",
            ),
            (
                login_to("root", &wrong_key, &rsa),
                "an unknown machine as \"root\"",
            ),
            (
                [to("root", &rsa), vec![0]].concat(),
                "an unknown machine as \"root\"",
            ),
            (b"hello".to_vec(), "log in to an unknown machine%0A"),
        ] {
            let asked = setup.asked();
            session.sign(request(data)).await.unwrap_err();
            assert_eq!(setup.asked(), asked + 1);
            let shown = setup.last_prompt();
            assert!(shown.contains(prompt), "{shown}");
            assert!(!shown.contains("laptop"), "{shown}");
        }

        setup.answers(&typed(PASSWORD));
        let asked = setup.asked();
        for n in 1..=2 {
            session.sign(request(to("root", &known))).await.unwrap();
            assert_eq!(setup.asked(), asked + n);
        }

        // a login that names no host key, on connections with a binding
        let bound = private_key("ssh-ed25519");
        let bound_key = bound.public_key().to_bytes().unwrap();
        setup
            .confirm_logins(&[
                entry("exempt:bound", &bound_key),
                entry("exempt:lab", &rsa),
                entry("known", &known),
            ])
            .await;
        let unbound = unbound_login("root", &key);
        for (bind, data, asks) in [
            (Some(("session", "session", 0)), &unbound, false),
            (Some(("other", "session", 0)), &unbound, true),
            (Some(("other", "other", 0)), &unbound, true),
            (Some(("session", "session", 1)), &unbound, true),
            // a connection without one, after those that had one
            (None, &unbound, true),
            (Some(("session", "session", 0)), &to("root", &rsa), true),
            (Some(("other", "other", 0)), &to("root", &rsa), false),
        ] {
            let mut session = super::SshSession {
                state: setup.state.clone(),
                peer: None,
                bindings: super::Bindings::default(),
            };
            if let Some((signed, id, forwarded)) = bind {
                let details = session_bind(&bound, signed, id, forwarded);
                let answer = session
                    .extension(ssh_agent_lib::proto::Extension {
                        name: "session-bind@openssh.com".to_string(),
                        details: details.into(),
                    })
                    .await;
                assert_eq!(answer.is_ok(), signed == id);
            }
            let asked = setup.asked();
            let signed = session.sign(request(data.clone())).await;
            assert_eq!(signed.is_err(), asks, "{bind:?}");
            assert_eq!(setup.asked(), asked + usize::from(asks));
        }
        setup.answers(&typed(PASSWORD));
        let asked = setup.asked();

        // a prompt to unlock that names the machine is enough
        setup.state.lock().await.clear();
        session.sign(request(to("root", &known))).await.unwrap();
        assert_eq!(setup.asked(), asked + 1);
        assert!(setup
            .last_prompt()
            .contains("to log in to \"known\" as \"root\""));
        // also the first one after a start
        let start_again = || async {
            let mut state = setup.state.lock().await;
            state.clear();
            state.gate = crate::gate::Gate::default();
        };
        start_again().await;
        session.sign(request(to("root", &known))).await.unwrap();
        assert_eq!(setup.asked(), asked + 2);
        assert!(setup
            .last_prompt()
            .contains("to log in to \"known\" as \"root\""));

        // a list that was changed to show another name, or to ask nothing
        let genuine = read(&record);
        for (from, to_name) in
            [("known=", "other="), ("known=", "exempt:known=")]
        {
            let forged = genuine.replace(from, to_name);
            assert_ne!(forged, genuine);
            start_again().await;
            std::fs::write(&record, &forged).unwrap();
            session.sign(request(to("root", &known))).await.unwrap_err();
        }
        // and one that is put back while the prompt is open
        let pinentry = dir.join("pinentry");
        let script = read(&pinentry);
        std::fs::write(dir.join("genuine"), &genuine).unwrap();
        std::fs::write(
            &pinentry,
            script.replace(
                "echo OK\n",
                &format!(
                    "echo OK\ncp '{}' '{}'\n",
                    dir.join("genuine").display(),
                    record.display()
                ),
            ),
        )
        .unwrap();
        start_again().await;
        std::fs::write(&record, genuine.replace("known=", "other=")).unwrap();
        let asked = setup.asked();
        session.sign(request(to("root", &known))).await.unwrap();
        assert_eq!(setup.asked(), asked + 2);
        assert!(setup.last_prompt().contains("\"known\""));
        std::fs::write(&pinentry, script).unwrap();

        // a key to confirm asks for an exempt machine too, and only once
        setup
            .set(
                rbw::protocol::SshList::Confirmed,
                Some(vec![fingerprint(&laptop)]),
            )
            .await
            .unwrap();
        for (host, prompt) in [
            (
                &rsa,
                "sign with the ssh key \"laptop\" to log in as \"root\"",
            ),
            (&known, "\"laptop\" to log in to \"known\" as \"root\""),
        ] {
            let asked = setup.asked();
            session.sign(request(to("root", host))).await.unwrap();
            assert_eq!(setup.asked(), asked + 1);
            let shown = setup.last_prompt();
            assert!(shown.contains(prompt), "{shown}");
        }
        setup
            .set(rbw::protocol::SshList::Confirmed, None)
            .await
            .unwrap();

        // one machine can't have two names
        let twice = [entry("a", &rsa), entry("b", &rsa)]
            .map(|host| host.parse().unwrap());
        let asked = setup.asked();
        setup.set_logins(Hosts(twice.to_vec())).await.unwrap_err();
        assert_eq!(setup.asked(), asked);

        // off again, also without clearing the list
        setup.set_logins(Confirm(false)).await.unwrap();
        session
            .extension(ssh_agent_lib::proto::Extension {
                name: "session-bind@openssh.com".to_string(),
                details: session_bind(&bound, "a", "a", 0).into(),
            })
            .await
            .unwrap_err();
        let asked = setup.asked();
        for data in everything {
            session.sign(request(data)).await.unwrap();
        }
        assert_eq!(setup.asked(), asked);
        setup.set_logins(Hosts(vec![])).await.unwrap();
        assert_eq!(limits_in(&before), limits_in(&read(&record)));
    }

    fn read(file: &std::path::Path) -> String {
        std::fs::read_to_string(file).unwrap()
    }

    // as they are stored, which is what other versions of the agent see
    fn limits_in(record: &str) -> String {
        let record: serde_json::Value = serde_json::from_str(record).unwrap();
        let payload = record["payload"].as_str().unwrap();
        let at = payload.find("\"ssh_limits\"").unwrap();
        payload[at..].to_string()
    }

    #[test]
    fn knows_the_machine_of_a_real_login() {
        crate::test_home::run(
            "ssh_agent::test::knows_the_machine_of_a_real_login",
            log_in,
        );
    }

    #[tokio::main]
    async fn log_in(dir: &std::path::Path) {
        const ED25519: &str = "HostKeyAlgorithms=ssh-ed25519";
        const RSA: &str = "HostKeyAlgorithms=rsa-sha2-512";
        const ECDSA: &str = "HostKeyAlgorithms=ecdsa-sha2-nistp256";
        // leaves the host key out of the data that is signed
        const UNBOUND: &str = "PubkeyAuthentication=unbound";
        // nothing vouches for the certificate, so ssh goes on with the plain
        // key, which newer versions only do if that is allowed too
        const CERTIFICATE: &str =
            "HostKeyAlgorithms=ssh-ed25519-cert-v01@openssh.com,ssh-ed25519";

        let Some(sshd) = crate::test_home::sshd() else {
            eprintln!("skipped: there is no usable sshd");
            return;
        };
        let setup = setup(dir, &["laptop"]);
        tokio::spawn(super::SshAgent::new(setup.state.clone()).run());

        let keys = ["ed25519", "rsa", "ecdsa"].map(|kind| {
            let key = dir.join(format!("host_{kind}"));
            run(std::process::Command::new("ssh-keygen")
                // the default size depends on the version of openssh
                .args(if kind == "ecdsa" {
                    &["-b", "256"][..]
                } else {
                    &[]
                })
                .args(["-q", "-t", kind, "-N", "", "-f"])
                .arg(&key));
            key
        });
        let [ed25519, rsa, ecdsa] = &keys;
        let config = dir.join("sshd_config");
        let server = format!(
            "AuthorizedKeysFile {}\nStrictModes no\nUsePAM no\n\
             PermitRootLogin yes\nPidFile none\n\
             HostKey {}\nHostKey {}\nHostKey {}\n",
            dir.join("laptop.pub").display(),
            ed25519.display(),
            rsa.display(),
            ecdsa.display()
        );
        std::fs::write(&config, &server).unwrap();
        // a second server, whose host key has a certificate
        run(std::process::Command::new("ssh-keygen")
            .args(["-q", "-h", "-I", "server", "-s"])
            .args([rsa, &ed25519.with_extension("pub")]));
        let config_with_certificate = dir.join("sshd_config_certificate");
        let server = format!(
            "{server}HostCertificate {}\n",
            dir.join("host_ed25519-cert.pub").display()
        );
        std::fs::write(&config_with_certificate, server).unwrap();

        let id = std::process::Command::new("id")
            .arg("-un")
            .output()
            .unwrap();
        let me = String::from_utf8(id.stdout).unwrap().trim().to_string();
        let key = dir.join("laptop.pub");
        let ssh = |user: &str, config: &std::path::Path, options: &[&str]| {
            let mut ssh = std::process::Command::new("ssh");
            ssh.args(["-F", "none", "-T", "-l", user, "-i"])
                .arg(&key)
                .arg("-o")
                .arg(format!(
                    "ProxyCommand={sshd} -i -f {}",
                    config.display()
                ))
                .args(["-o", "IdentitiesOnly=yes"])
                .args(["-o", "BatchMode=yes"])
                .args(["-o", "StrictHostKeyChecking=no"])
                .args(["-o", "UserKnownHostsFile=/dev/null"])
                .args(options.iter().flat_map(|option| ["-o", option]))
                .args(["server", "true"])
                .env("SSH_AUTH_SOCK", rbw::dirs::ssh_agent_socket_file());
            tokio::task::spawn_blocking(move || {
                let output = ssh.output().unwrap();
                let log = String::from_utf8_lossy(&output.stderr).to_string();
                (output.status.success(), log)
            })
        };
        let (ok, log) = ssh(&me, &config, &[]).await.unwrap();
        assert!(ok, "{log}");
        assert_eq!(setup.asked(), 0);

        let entries = keys.each_ref().map(|key| {
            let key = fingerprint(&public_key(&key.with_extension("pub")));
            format!("exempt:{me}@server={key}")
        });
        setup.confirm_logins(&entries).await;
        let asked = setup.asked();
        for kind in [ED25519, RSA, ECDSA] {
            for options in [&[kind][..], &[kind, UNBOUND]] {
                let (ok, log) = ssh(&me, &config, options).await.unwrap();
                assert!(ok, "{log}");
                assert_eq!(setup.asked(), asked, "{options:?}");
            }
        }

        setup.confirm_logins(&entries[..1]).await;
        // sshd ignores the part after the colon
        let styled = format!("{me}:x");
        let rsa = fingerprint(&public_key(&rsa.with_extension("pub")));
        for (user, config, options, prompt) in [
            (&styled, &config, &[ED25519][..], "log in to \"server\""),
            (&me, &config, &[RSA], rsa.as_str()),
            (&me, &config, &[RSA, UNBOUND], rsa.as_str()),
            (
                &me,
                &config_with_certificate,
                &[CERTIFICATE],
                "an unknown machine",
            ),
        ] {
            setup.answers(CANCEL);
            let asked = setup.asked();
            let (ok, _) = ssh(user, config, options).await.unwrap();
            assert!(!ok);
            assert_eq!(setup.asked(), asked + 1);
            let shown = setup.last_prompt();
            assert!(shown.contains(prompt), "{shown}");

            setup.answers(&typed(PASSWORD));
            let (ok, log) = ssh(user, config, options).await.unwrap();
            assert!(ok, "{log}");
            assert_eq!(setup.asked(), asked + 2);
        }
    }

    fn run(command: &mut std::process::Command) {
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    use signature::Verifier as _;

    // made with ssh-keygen
    const KEY: &str = "\
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABFwAAAAdz\
c2gtcnNhAAAAAwEAAQAAAQEAtlAGeZ9NsYk+AzeKCeLMZtXMJAyOCxVmrRJCE08N\
tj3D+F+xNzTHCBLUjnMHBPoAiOhkoZw3KKI/B2hz5jIDqLeX2idMzi6bwXe/pGYb\
iThaeKVSa3oj2UErT4jVeuf+FGruNQg1Hed7UenDXi4E0BaJUa92C38j8m438c02\
hgeutyJQUkmpuJOjZuGhZu0cUcR+llBDijGiyVm7fkmA1R+bz62WeAqKfVWln7GJ\
sH+M561fE+RD25nZtlK/Ud04+7Gp15YF9/LqY4ex6SLSqLF9HRBjrMX+DylAtYwR\
/+fL/nmC74m8G5KlPzFBsMTCCaqRwu+JBLv/cEr5KvjEYwAAA8AvrrN0L66zdAAA\
AAdzc2gtcnNhAAABAQC2UAZ5n02xiT4DN4oJ4sxm1cwkDI4LFWatEkITTw22PcP4\
X7E3NMcIEtSOcwcE+gCI6GShnDcooj8HaHPmMgOot5faJ0zOLpvBd7+kZhuJOFp4\
pVJreiPZQStPiNV65/4Uau41CDUd53tR6cNeLgTQFolRr3YLfyPybjfxzTaGB663\
IlBSSam4k6Nm4aFm7RxRxH6WUEOKMaLJWbt+SYDVH5vPrZZ4Cop9VaWfsYmwf4zn\
rV8T5EPbmdm2Ur9R3Tj7sanXlgX38upjh7HpItKosX0dEGOsxf4PKUC1jBH/58v+\
eYLvibwbkqU/MUGwxMIJqpHC74kEu/9wSvkq+MRjAAAAAwEAAQAAAQA62Gq2oApC\
VzOaczdNiJSETtb0/c5tWmuJSn7kX5xj6dzS0wRO9uyVOQq9rfgijZVVm3k7xsHx\
Dil8+SSLtTIEJ7pOcmfylw20LTRA2qphqLxe+7G2OjbO/Z9+rQKHCNG0gm0/1dXb\
QKfH4UWrpPvttJB/OrzF6jROoG/TTvMd4Fo7R8QrAfd506FTPsi4HMD8u0nJXyG8\
2oNj6gabQ+wHCeZpYdpp6rl8mUV+Ucp6HkZ957z0TRtXjh8z5PGFbdLUu5fxSnla\
BPqWZnA6QN9e634qY8Ib8CPvqyBYR0wx8fmdbNbgQ4VbTxEQM698mdZRQGS84oqv\
i4rRMY0pmI0RAAAAgHBjI7P5cGg12bPOSi9eBWyth5JEmKQmCVT3H7r1H0I/BDBX\
XwIYsdlQZA8UsxsxszwCwJTbQJJxwcZfmbVnP2eQuZPS/w92TE9CyK6w5b2JiRGZ\
tL/hTmTT/uMd7Jy57uS+Y0QrFBIzBLoUnSYOH2jBLYIrMBQDmj84Y7zWXrwcAAAA\
gQDlDMBh5QbdDOYHcyBv6TVzpjrCmaeky+ZHJddSb54N+eAuRJ8n2O9d5CCAH/t4\
H+iPUiz1ZoxJMbo6iaIRxYaG/c/eN9uCT9+M4B/GYUKst+iHncBZnmCkZ2G4HY7r\
PHKzYu5A61rWuGp3YW1nqddl3T8isl05fM7fwHXQgcjyMQAAAIEAy8N+h29xl5Zu\
iaY9a8N3vBy06gJMmFRWktY9+SV828BKmUIgXRzYLC1SMLEv1eQPdv0+TRqR1lAu\
C7eky3W6WJ+rMe4C7+QY/1rjWNJeSsT+2STKXdFmEmIEP80dcJ6CBTWSrDp66dSx\
ZLQL3+GHLXuc2kFF0B6wv5y0/lBsBtMAAAAEdGVzdAECAwQFBgc=";

    #[test]
    fn test_sign_rsa() {
        let key = ssh_agent_lib::ssh_key::PrivateKey::from_bytes(
            &rbw::base64::decode(KEY).unwrap(),
        )
        .unwrap();
        let keypair = key.key_data().rsa().unwrap();

        for (flags, algorithm) in [
            (SSH_AGENT_RSA_SHA2_256, "rsa-sha2-256"),
            (SSH_AGENT_RSA_SHA2_512, "rsa-sha2-512"),
        ] {
            let signature = sign_rsa(keypair, b"data", flags).unwrap();
            assert_eq!(signature.algorithm().as_str(), algorithm);
            let public_key = key.public_key().key_data();
            assert!(public_key.verify(b"data", &signature).is_ok());
            assert!(public_key.verify(b"other", &signature).is_err());
        }
    }
}

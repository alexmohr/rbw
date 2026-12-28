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
        }
    }
}

// one per connection, so that the prompt can say who is asking and an
// answer can be remembered for that process
struct SshSession {
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    peer: Option<crate::sock::Peer>,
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

        let private_key = crate::actions::find_ssh_private_key(
            self.state.clone(),
            self.peer,
            pubkey,
            &used_for(&request.data),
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
                 while read -r line; do case $line in\n\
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

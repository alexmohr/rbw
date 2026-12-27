use signature::{RandomizedSigner as _, SignatureEncoding as _, Signer as _};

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
        )
        .await
        .map_err(|e| ssh_agent_lib::error::AgentError::Other(e.into()))?;

        match private_key.key_data() {
            ssh_agent_lib::ssh_key::private::KeypairData::Ed25519(key) => key
                .try_sign(&request.data)
                .map_err(ssh_agent_lib::error::AgentError::other),

            ssh_agent_lib::ssh_key::private::KeypairData::Rsa(key) => {
                let p = rsa::BigUint::from_bytes_be(key.private.p.as_bytes());
                let q = rsa::BigUint::from_bytes_be(key.private.q.as_bytes());
                let e = rsa::BigUint::from_bytes_be(key.public.e.as_bytes());
                let rsa_key = rsa::RsaPrivateKey::from_p_q(p, q, e)
                    .map_err(ssh_agent_lib::error::AgentError::other)?;

                let mut rng = rand_8::rngs::OsRng;

                let (algorithm, sig_bytes) = if request.flags
                    & SSH_AGENT_RSA_SHA2_512
                    != 0
                {
                    let signing_key =
                        rsa::pkcs1v15::SigningKey::<sha2::Sha512>::new(
                            rsa_key,
                        );
                    let signature = signing_key
                        .try_sign_with_rng(&mut rng, &request.data)
                        .map_err(ssh_agent_lib::error::AgentError::other)?;

                    ("rsa-sha2-512", signature.to_bytes())
                } else if request.flags & SSH_AGENT_RSA_SHA2_256 != 0 {
                    let signing_key =
                        rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(
                            rsa_key,
                        );
                    let signature = signing_key
                        .try_sign_with_rng(&mut rng, &request.data)
                        .map_err(ssh_agent_lib::error::AgentError::other)?;

                    ("rsa-sha2-256", signature.to_bytes())
                } else {
                    let signing_key = rsa::pkcs1v15::SigningKey::<sha1::Sha1>::new_unprefixed(rsa_key);
                    let signature = signing_key
                        .try_sign_with_rng(&mut rng, &request.data)
                        .map_err(ssh_agent_lib::error::AgentError::other)?;

                    ("ssh-rsa", signature.to_bytes())
                };

                Ok(ssh_agent_lib::ssh_key::Signature::new(
                    ssh_agent_lib::ssh_key::Algorithm::new(algorithm)
                        .map_err(ssh_agent_lib::error::AgentError::other)?,
                    sig_bytes,
                )
                .map_err(ssh_agent_lib::error::AgentError::other)?)
            }

            // TODO: Check which other key types are supported by bitwarden
            other => Err(ssh_agent_lib::error::AgentError::Other(
                format!("Unsupported key type: {other:?}").into(),
            )),
        }
    }
}

#[cfg(test)]
mod test {
    use std::os::unix::fs::PermissionsExt as _;

    const EMAIL: &str = "test@example.com";

    fn keys() -> rbw::locked::Keys {
        let mut key = rbw::locked::Vec::new();
        key.extend(std::iter::repeat_n(1, 64));
        rbw::locked::Keys::new(key)
    }

    fn encrypted(plaintext: &str) -> String {
        rbw::cipherstring::CipherString::encrypt_symmetric(
            &keys(),
            plaintext.as_bytes(),
        )
        .unwrap()
        .to_string()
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
        // encrypted, in the order of the names
        private_keys: Vec<String>,
    }

    impl Setup {
        fn asked(&self) -> usize {
            std::fs::read_to_string(&self.prompts)
                .map_or(0, |prompts| prompts.lines().count())
        }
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

        // notes that it was started, then cancels
        let prompts = dir.join("prompts");
        let pinentry = dir.join("pinentry");
        std::fs::write(
            &pinentry,
            format!(
                "#!/bin/sh\necho asked >> '{}'\necho OK\n\
                 while read -r line; do case $line in\n\
                 GETPIN*) echo 'ERR 83886179 cancelled';;\n\
                 *) echo OK;;\nesac; done\n",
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
        db.iterations = Some(600_000);
        db.protected_key = Some(encrypted("unused"));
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
        let fingerprint = ours
            .fingerprint(ssh_agent_lib::ssh_key::HashAlg::Sha256)
            .to_string();
        let missing = format!("SHA256:{}", "A".repeat(43));
        let mut session = super::SshSession {
            state: setup.state.clone(),
            peer: None,
        };

        for (ssh_keys, allowed) in [
            (None, vec![&ours, &other]),
            (Some(vec![fingerprint.clone()]), vec![&ours]),
            (Some(vec![missing, fingerprint]), vec![&ours]),
            (Some(vec![]), vec![]),
        ] {
            let mut config = rbw::config::Config::load_unpinned().unwrap();
            config.ssh_keys = ssh_keys;
            config.save().unwrap();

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
        assert_eq!(setup.asked(), 0);
    }

    fn run(command: &mut std::process::Command) {
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

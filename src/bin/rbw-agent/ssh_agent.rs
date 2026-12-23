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
        crate::actions::get_ssh_public_keys(self.state.clone(), self.peer)
            .await
            .map_err(|e| ssh_agent_lib::error::AgentError::Other(e.into()))?
            .into_iter()
            .map(|p| {
                p.parse::<ssh_agent_lib::ssh_key::PublicKey>()
                    .map(|pk| ssh_agent_lib::proto::Identity {
                        pubkey: pk.key_data().clone(),
                        comment: String::new(),
                    })
                    .map_err(ssh_agent_lib::error::AgentError::other)
            })
            .collect()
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

#[cfg(test)]
mod test {
    use super::*;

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

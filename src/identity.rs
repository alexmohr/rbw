use crate::prelude::*;

use sha2::Digest as _;

pub struct Identity {
    pub email: String,
    pub keys: crate::locked::Keys,
    pub master_password_hash: crate::locked::PasswordHash,
}

impl Identity {
    pub fn new(
        email: &str,
        password: &crate::locked::Password,
        kdf: crate::api::KdfType,
        iterations: u32,
        memory: Option<u32>,
        parallelism: Option<u32>,
    ) -> Result<Self> {
        let email = email.trim().to_lowercase();

        let iterations = std::num::NonZeroU32::new(iterations)
            .ok_or(Error::Pbkdf2ZeroIterations)?;
        check_kdf(kdf, iterations.get(), memory, parallelism)?;

        let mut keys = crate::locked::Vec::new();
        keys.extend(std::iter::repeat_n(0, 64));

        let enc_key = &mut keys.data_mut()[0..32];

        match kdf {
            crate::api::KdfType::Pbkdf2 => {
                pbkdf2::pbkdf2::<hmac::Hmac<sha2::Sha256>>(
                    password.password(),
                    email.as_bytes(),
                    iterations.get(),
                    enc_key,
                )
                .map_err(|_| Error::Pbkdf2)?;
            }

            crate::api::KdfType::Argon2id => {
                let mut hasher = sha2::Sha256::new();
                hasher.update(email.as_bytes());
                let salt = hasher.finalize();

                let argon2_config = argon2::Argon2::new(
                    argon2::Algorithm::Argon2id,
                    argon2::Version::V0x13,
                    argon2::Params::new(
                        memory.unwrap_or(0).saturating_mul(1024),
                        iterations.get(),
                        parallelism.unwrap_or(0),
                        Some(32),
                    )
                    .map_err(|_| Error::Argon2)?,
                );
                argon2::Argon2::hash_password_into(
                    &argon2_config,
                    password.password(),
                    &salt,
                    enc_key,
                )
                .map_err(|_| Error::Argon2)?;
            }
        }

        let mut hash = crate::locked::Vec::new();
        hash.extend(std::iter::repeat_n(0, 32));
        pbkdf2::pbkdf2::<hmac::Hmac<sha2::Sha256>>(
            enc_key,
            password.password(),
            1,
            hash.data_mut(),
        )
        .map_err(|_| Error::Pbkdf2)?;

        let hkdf = hkdf::Hkdf::<sha2::Sha256>::from_prk(enc_key)
            .map_err(|_| Error::HkdfExpand)?;
        hkdf.expand(b"enc", enc_key)
            .map_err(|_| Error::HkdfExpand)?;
        let mac_key = &mut keys.data_mut()[32..64];
        hkdf.expand(b"mac", mac_key)
            .map_err(|_| Error::HkdfExpand)?;

        let keys = crate::locked::Keys::new(keys);
        let master_password_hash = crate::locked::PasswordHash::new(hash);

        Ok(Self {
            email: email.clone(),
            keys,
            master_password_hash,
        })
    }
}

// the lowest settings the official server has ever let an account choose
const MIN_PBKDF2_ITERATIONS: u32 = 5000;
const MIN_ARGON2_ITERATIONS: u32 = 2;
const MIN_ARGON2_MEMORY_MB: u32 = 16;

// the server chooses these before it has proven anything, and the hash of
// the master password is sent to it right after: with one iteration, that
// hash is as good as the password itself
fn check_kdf(
    kdf: crate::api::KdfType,
    iterations: u32,
    memory: Option<u32>,
    parallelism: Option<u32>,
) -> Result<()> {
    let weak = |reason: String| Err(Error::WeakKdf { reason });
    match kdf {
        crate::api::KdfType::Pbkdf2 => {
            if iterations < MIN_PBKDF2_ITERATIONS {
                return weak(format!("{iterations} pbkdf2 iterations"));
            }
        }
        crate::api::KdfType::Argon2id => {
            if iterations < MIN_ARGON2_ITERATIONS {
                return weak(format!("{iterations} argon2 iterations"));
            }
            let memory = memory.unwrap_or(0);
            if memory < MIN_ARGON2_MEMORY_MB {
                return weak(format!("{memory} MiB of argon2 memory"));
            }
            if parallelism.unwrap_or(0) == 0 {
                return weak("no argon2 parallelism".to_string());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod test {
    use super::*;

    fn identity(
        kdf: crate::api::KdfType,
        iterations: u32,
        memory: Option<u32>,
        parallelism: Option<u32>,
    ) -> Result<Identity> {
        let mut password = crate::locked::Vec::new();
        password.extend(b"hunter2".iter().copied());
        Identity::new(
            "user@example.com",
            &crate::locked::Password::new(password),
            kdf,
            iterations,
            memory,
            parallelism,
        )
    }

    #[test]
    fn test_weak_kdf_is_refused() {
        use crate::api::KdfType::{Argon2id, Pbkdf2};

        assert!(identity(Pbkdf2, 5000, None, None).is_ok());
        for (kdf, iterations, memory, parallelism) in [
            (Pbkdf2, 1, None, None),
            (Pbkdf2, 4999, None, None),
            (Argon2id, 1, Some(64), Some(4)),
            (Argon2id, 3, Some(1), Some(4)),
            (Argon2id, 3, None, Some(4)),
            (Argon2id, 3, Some(64), Some(0)),
            (Argon2id, 3, Some(64), None),
        ] {
            assert!(matches!(
                identity(kdf, iterations, memory, parallelism),
                Err(Error::WeakKdf { .. })
            ));
        }
        assert!(identity(Argon2id, 2, Some(16), Some(1)).is_ok());
    }
}

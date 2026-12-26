// Unlocking with an approval on another device, which the official clients
// call "log in with device".
//
// The server passes a fresh public key on to the user's other devices, and
// the one where the user approves the request encrypts the vault key to it.
// The server could pass on a key of its own instead. The device shows a
// phrase derived from the key it was given, so the user has to compare it
// with the phrase shown here.

use crate::prelude::*;

use rand::distr::SampleString as _;
use rsa::pkcs8::EncodePublicKey as _;

// the server forgets a request after this time
const LIFETIME: std::time::Duration = std::time::Duration::from_secs(15 * 60);
const PHRASE_WORDS: usize = 5;

pub struct AuthRequest {
    private_key: rsa::RsaPrivateKey,
    id: String,
    access_code: String,
    phrase: String,
}

impl AuthRequest {
    /// Asks the user's other devices for the vault key.
    pub async fn send(email: &str) -> Result<Self> {
        // takes long enough to not do it on the runtime
        let private_key = tokio::task::spawn_blocking(|| {
            rsa::RsaPrivateKey::new(&mut rand_8::rngs::OsRng, 2048)
        })
        .await
        .map_err(|_| Error::AuthRequestKey)?
        .map_err(|source| Error::Rsa { source })?;
        let public_key = private_key
            .to_public_key()
            .to_public_key_der()
            .map_err(|_| Error::AuthRequestKey)?
            .into_vec();
        let access_code =
            rand::distr::Alphanumeric.sample_string(&mut rand::rng(), 25);

        let (client, config) = crate::actions::api_client_async().await?;
        let id = client
            .send_auth_request(
                email,
                &crate::config::device_id(&config).await?,
                &crate::base64::encode(&public_key),
                &access_code,
            )
            .await?;
        Ok(Self {
            private_key,
            id,
            access_code,
            phrase: phrase(email, &public_key)?,
        })
    }

    /// What the other device has to show for this request.
    pub fn phrase(&self) -> &str {
        &self.phrase
    }

    /// Waits for the answer. The server chose the key that this returns, so
    /// it has to be checked against something the server can't change.
    pub async fn key(self) -> Result<crate::locked::Keys> {
        let (client, _) = crate::actions::api_client_async().await?;
        let key = tokio::time::timeout(
            LIFETIME,
            client.wait_for_auth_request(&self.id, &self.access_code),
        )
        .await
        .map_err(|_| Error::AuthRequestExpired)??;
        decrypt_key(&key, &self.private_key)
    }
}

fn decrypt_key(
    key: &str,
    private_key: &rsa::RsaPrivateKey,
) -> Result<crate::locked::Keys> {
    let key = crate::cipherstring::CipherString::new(key)?
        .decrypt_locked_rsa(private_key)?;
    // anything else is a kind of key that the rest of rbw can't use
    if key.data().len() != 64 {
        return Err(Error::AuthRequestKey);
    }
    Ok(crate::locked::Keys::new(key))
}

fn phrase(email: &str, public_key: &[u8]) -> Result<String> {
    let mut number = [0_u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::from_prk(public_key)
        .map_err(|_| Error::HkdfExpand)?
        .expand(email.trim().to_lowercase().as_bytes(), &mut number)
        .map_err(|_| Error::HkdfExpand)?;

    let words = crate::wordlist::EFF_LONG;
    let phrase: Vec<_> = (0..PHRASE_WORDS)
        .map(|_| words[div_rem(&mut number, words.len())])
        .collect();
    Ok(phrase.join("-"))
}

// divides a big endian number in place and returns the remainder
fn div_rem(number: &mut [u8], divisor: usize) -> usize {
    let mut rem = 0;
    for byte in number {
        let part = rem * 256 + usize::from(*byte);
        // the quotient fits because rem is less than the divisor
        *byte = u8::try_from(part / divisor).unwrap();
        rem = part % divisor;
    }
    rem
}

#[cfg(test)]
mod test {
    use super::*;

    // from the tests of bitwarden's own sdk
    #[test]
    fn phrase_matches_the_official_clients() {
        let public_key = crate::base64::decode("MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAvyLRDUwXB4BfQ507D4meFPmwn5zwy3IqTPJO4plrrhnclWahXa240BzyFW9gHgYu+Jrgms5xBfRTBMcEsqqNm7+JpB6C1B6yvnik0DpJgWQw1rwvy4SUYidpR/AWbQi47n/hvnmzI/sQxGddVfvWu1iTKOlf5blbKYAXnUE5DZBGnrWfacNXwRRdtP06tFB0LwDgw+91CeLSJ9py6dm1qX5JIxoO8StJOQl65goLCdrTWlox+0Jh4xFUfCkb+s3px+OhSCzJbvG/hlrSRcUz5GnwlCEyF3v5lfUtV96MJD+78d8pmH6CfFAp2wxKRAbGdk+JccJYO6y6oIXd3Fm7twIDAQAB").unwrap();
        for email in ["test@bitwarden.com", "Test@Bitwarden.com "] {
            assert_eq!(
                phrase(email, &public_key).unwrap(),
                "childless-unfair-prowler-dropbox-designate"
            );
        }
    }

    #[test]
    fn decrypts_only_keys_that_fit() {
        let mut rng = rand_8::rngs::OsRng;
        let private_key = rsa::RsaPrivateKey::new(&mut rng, 1024).unwrap();
        let mut encrypted = |len: usize| {
            let data = private_key
                .to_public_key()
                .encrypt(
                    &mut rng,
                    rsa::Oaep::new::<sha1::Sha1>(),
                    &vec![7; len],
                )
                .unwrap();
            format!("4.{}", crate::base64::encode(data))
        };
        let key = decrypt_key(&encrypted(64), &private_key).unwrap();
        assert_eq!(key.enc_key(), [7; 32]);
        assert_eq!(key.mac_key(), [7; 32]);
        assert!(decrypt_key(&encrypted(32), &private_key).is_err());
    }
}

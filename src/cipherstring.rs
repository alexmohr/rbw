use crate::prelude::*;

use aes::cipher::{
    BlockDecryptMut as _, BlockEncryptMut as _, KeyIvInit as _,
};
use hmac::Mac as _;
use rand::RngCore as _;
use rsa::pkcs8::DecodePrivateKey as _;
use zeroize::Zeroize as _;

pub enum CipherString {
    Symmetric {
        // ty: 2 (AES_256_CBC_HMAC_SHA256)
        iv: Vec<u8>,
        ciphertext: Vec<u8>,
        mac: Option<Vec<u8>>,
    },
    Asymmetric {
        // ty: 4 (RSA_2048_OAEP_SHA1)
        ciphertext: Vec<u8>,
    },
}

impl CipherString {
    pub fn new(s: &str) -> Result<Self> {
        let parts: Vec<&str> = s.split('.').collect();
        if parts.len() != 2 {
            return Err(Error::InvalidCipherString {
                reason: "couldn't find type".to_string(),
            });
        }

        let ty = parts[0].as_bytes();
        if ty.len() != 1 {
            return Err(Error::UnimplementedCipherStringType {
                ty: parts[0].to_string(),
            });
        }

        let ty = ty[0] - b'0';
        let contents = parts[1];

        match ty {
            2 => {
                let parts: Vec<&str> = contents.split('|').collect();
                // a type 2 cipherstring always carries a mac. without one
                // it would decrypt unauthenticated, and the same ciphertext
                // could be written in a second way, which anything that
                // recognizes cipherstrings must not have to deal with
                if parts.len() != 3 {
                    return Err(Error::InvalidCipherString {
                        reason: format!(
                            "type 2 cipherstring with {} parts",
                            parts.len()
                        ),
                    });
                }

                let iv = crate::base64::decode(parts[0])
                    .map_err(|source| Error::InvalidBase64 { source })?;
                let ciphertext = crate::base64::decode(parts[1])
                    .map_err(|source| Error::InvalidBase64 { source })?;
                let mac =
                    if parts.len() > 2 {
                        Some(crate::base64::decode(parts[2]).map_err(
                            |source| Error::InvalidBase64 { source },
                        )?)
                    } else {
                        None
                    };

                Ok(Self::Symmetric {
                    iv,
                    ciphertext,
                    mac,
                })
            }
            4 | 6 => {
                // the only difference between 4 and 6 is the HMAC256
                // signature appended at the end
                // https://github.com/bitwarden/jslib/blob/785b681f61f81690de6df55159ab07ae710bcfad/src/enums/encryptionType.ts#L8
                // format is: <cipher_text_b64>|<hmac_sig>
                let contents = contents.split('|').next().unwrap();
                let ciphertext = crate::base64::decode(contents)
                    .map_err(|source| Error::InvalidBase64 { source })?;
                Ok(Self::Asymmetric { ciphertext })
            }
            _ => {
                if ty < 6 {
                    Err(Error::TooOldCipherStringType { ty: ty.to_string() })
                } else {
                    Err(Error::UnimplementedCipherStringType {
                        ty: ty.to_string(),
                    })
                }
            }
        }
    }

    // identifies the encrypted value independently of how the cipherstring
    // was written
    pub fn digest(&self) -> [u8; 32] {
        use sha2::Digest as _;
        let mut sha256 = sha2::Sha256::new();
        match self {
            Self::Symmetric { iv, ciphertext, .. } => {
                sha256.update([2]);
                sha256.update(
                    u64::try_from(iv.len()).unwrap_or(u64::MAX).to_le_bytes(),
                );
                sha256.update(iv);
                sha256.update(ciphertext);
            }
            Self::Asymmetric { ciphertext } => {
                sha256.update([4]);
                sha256.update(ciphertext);
            }
        }
        sha256.finalize().into()
    }

    pub fn encrypt_symmetric(
        keys: &crate::locked::Keys,
        plaintext: &[u8],
    ) -> Result<Self> {
        let iv = random_iv();

        let cipher = cbc::Encryptor::<aes::Aes256>::new(
            keys.enc_key().into(),
            iv.as_slice().into(),
        );
        let ciphertext =
            cipher.encrypt_padded_vec_mut::<block_padding::Pkcs7>(plaintext);

        let mut digest =
            hmac::Hmac::<sha2::Sha256>::new_from_slice(keys.mac_key())
                .map_err(|source| Error::CreateHmac { source })?;
        digest.update(&iv);
        digest.update(&ciphertext);
        let mac = digest.finalize().into_bytes().as_slice().to_vec();

        Ok(Self::Symmetric {
            iv,
            ciphertext,
            mac: Some(mac),
        })
    }

    pub fn decrypt_symmetric(
        &self,
        keys: &crate::locked::Keys,
        entry_key: Option<&crate::locked::Keys>,
    ) -> Result<Vec<u8>> {
        if let Self::Symmetric {
            iv,
            ciphertext,
            mac,
        } = self
        {
            let cipher = decrypt_common_symmetric(
                entry_key.unwrap_or(keys),
                iv,
                ciphertext,
                mac.as_deref(),
            )?;
            cipher
                .decrypt_padded_vec_mut::<block_padding::Pkcs7>(ciphertext)
                .map_err(|source| Error::Decrypt { source })
        } else {
            Err(Error::InvalidCipherString {
                reason:
                    "found an asymmetric cipherstring, expecting symmetric"
                        .to_string(),
            })
        }
    }

    pub fn decrypt_locked_symmetric(
        &self,
        keys: &crate::locked::Keys,
    ) -> Result<crate::locked::Vec> {
        if let Self::Symmetric {
            iv,
            ciphertext,
            mac,
        } = self
        {
            let mut res = crate::locked::Vec::new();
            res.extend(ciphertext.iter().copied());
            let cipher = decrypt_common_symmetric(
                keys,
                iv,
                ciphertext,
                mac.as_deref(),
            )?;
            cipher
                .decrypt_padded_mut::<block_padding::Pkcs7>(res.data_mut())
                .map_err(|source| Error::Decrypt { source })?;
            Ok(res)
        } else {
            Err(Error::InvalidCipherString {
                reason:
                    "found an asymmetric cipherstring, expecting symmetric"
                        .to_string(),
            })
        }
    }

    pub fn decrypt_locked_asymmetric(
        &self,
        private_key: &crate::locked::PrivateKey,
    ) -> Result<crate::locked::Vec> {
        if matches!(self, Self::Asymmetric { .. }) {
            let privkey_data = private_key.private_key();
            let privkey_data =
                pkcs7_unpad(privkey_data).ok_or(Error::Padding)?;
            let pkey = rsa::PrivateKey::from_pkcs8_der(privkey_data)
                .map_err(|source| Error::RsaPkcs8 { source })?;
            self.decrypt_locked_rsa(&pkey)
        } else {
            Err(Error::InvalidCipherString {
                reason:
                    "found a symmetric cipherstring, expecting asymmetric"
                        .to_string(),
            })
        }
    }

    pub fn decrypt_locked_rsa(
        &self,
        private_key: &rsa::PrivateKey,
    ) -> Result<crate::locked::Vec> {
        if let Self::Asymmetric { ciphertext } = self {
            let mut bytes = private_key
                .oaep_decrypt::<sha1::Sha1>(ciphertext)
                .map_err(|source| Error::Rsa { source })?;

            // XXX it'd be great if the rsa crate would let us decrypt
            // into a preallocated buffer directly to avoid the
            // intermediate vec that needs to be manually zeroized, etc
            let mut res = crate::locked::Vec::new();
            res.extend(bytes.iter().copied());
            bytes.zeroize();

            Ok(res)
        } else {
            Err(Error::InvalidCipherString {
                reason:
                    "found a symmetric cipherstring, expecting asymmetric"
                        .to_string(),
            })
        }
    }
}

fn decrypt_common_symmetric(
    keys: &crate::locked::Keys,
    iv: &[u8],
    ciphertext: &[u8],
    mac: Option<&[u8]>,
) -> Result<cbc::Decryptor<aes::Aes256>> {
    if let Some(mac) = mac {
        let mut key =
            hmac::Hmac::<sha2::Sha256>::new_from_slice(keys.mac_key())
                .map_err(|source| Error::CreateHmac { source })?;
        key.update(iv);
        key.update(ciphertext);

        if key.verify(mac.into()).is_err() {
            return Err(Error::InvalidMac);
        }
    }

    cbc::Decryptor::<aes::Aes256>::new_from_slices(keys.enc_key(), iv)
        .map_err(|source| Error::CreateBlockMode { source })
}

impl std::fmt::Display for CipherString {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Self::Symmetric {
                iv,
                ciphertext,
                mac,
            } => {
                let iv = crate::base64::encode(iv);
                let ciphertext = crate::base64::encode(ciphertext);
                if let Some(mac) = &mac {
                    let mac = crate::base64::encode(mac);
                    write!(f, "2.{iv}|{ciphertext}|{mac}")
                } else {
                    write!(f, "2.{iv}|{ciphertext}")
                }
            }
            Self::Asymmetric { ciphertext } => {
                let ciphertext = crate::base64::encode(ciphertext);
                write!(f, "4.{ciphertext}")
            }
        }
    }
}

fn random_iv() -> Vec<u8> {
    let mut iv = vec![0_u8; 16];
    let mut rng = rand::rng();
    rng.fill_bytes(&mut iv);
    iv
}

// XXX this should ideally just be block_padding::Pkcs7::unpad, but i can't
// figure out how to get the generic types to work out
fn pkcs7_unpad(b: &[u8]) -> Option<&[u8]> {
    if b.is_empty() {
        return None;
    }

    let padding_val = b[b.len() - 1];
    if padding_val == 0 {
        return None;
    }

    let padding_len = usize::from(padding_val);
    if padding_len > b.len() {
        return None;
    }

    for c in b.iter().copied().skip(b.len() - padding_len) {
        if c != padding_val {
            return None;
        }
    }

    Some(&b[..b.len() - padding_len])
}

#[test]
fn test_type_2_requires_mac() {
    let iv = crate::base64::encode([0_u8; 16]);
    let ct = crate::base64::encode([0_u8; 16]);
    let mac = crate::base64::encode([0_u8; 32]);
    assert!(CipherString::new(&format!("2.{iv}|{ct}|{mac}")).is_ok());
    assert!(CipherString::new(&format!("2.{iv}|{ct}")).is_err());
    assert!(CipherString::new(&format!("2.{iv}|{ct}|{mac}|{mac}")).is_err());
}

#[test]
fn test_digest_ignores_nothing_but_the_mac() {
    let iv = crate::base64::encode([1_u8; 16]);
    let ct = crate::base64::encode([2_u8; 16]);
    let other = crate::base64::encode([3_u8; 16]);
    let mac = crate::base64::encode([0_u8; 32]);
    let digest = |s: &str| CipherString::new(s).unwrap().digest();
    let a = digest(&format!("2.{iv}|{ct}|{mac}"));
    assert_eq!(a, digest(&format!("2.{iv}|{ct}|{mac}")));
    assert_ne!(a, digest(&format!("2.{iv}|{other}|{mac}")));
    assert_ne!(a, digest(&format!("2.{other}|{ct}|{mac}")));
}

#[test]
fn test_pkcs7_unpad() {
    let tests = [
        (&[][..], None),
        (&[0x01][..], Some(&[][..])),
        (&[0x02, 0x02][..], Some(&[][..])),
        (&[0x03, 0x03, 0x03][..], Some(&[][..])),
        (&[0x69, 0x01][..], Some(&[0x69][..])),
        (&[0x69, 0x02, 0x02][..], Some(&[0x69][..])),
        (&[0x69, 0x03, 0x03, 0x03][..], Some(&[0x69][..])),
        (&[0x02][..], None),
        (&[0x03][..], None),
        (&[0x69, 0x69, 0x03, 0x03][..], None),
        (&[0x00][..], None),
        (&[0x02, 0x00][..], None),
    ];
    for (input, expected) in tests {
        let got = pkcs7_unpad(input);
        assert_eq!(got, expected);
    }
}

#[test]
fn test_decrypt_locked_asymmetric() {
    // both made with openssl
    const KEY: &str = "\
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDYCnPCQAXbzFe2\
aYt1lfyinYhZWAfH9V4PmJ3IWqb66qxzOcLsdLjASzErOhuTu0N1+mDgGqrH+b4i\
+m8xSmBz59kQdbk4zUP4QxNV//B8d+WfntU5FemEnLTMQmLRg4PoxtMZGnL6GZaV\
hHibaFsYXTAJMNMZ5Ou8ba1bYyTOgGBaIn9WChf+NKuBvDkgbwCQk5hiCWT4S8Wq\
EBD2TfsBU/AsiYel5ZWcAuMAwZts7BXqsAspKJTiqEGplBfVkaoTXuMaX6XdMwVp\
XittaYpO4j+Zwp78Tja02x0EEwBLjuNRwBFjQ+etHwkmjuf7FA6zKKeu2T1lqkXa\
RL+beW2JAgMBAAECggEAFFHHWXnUEzxA87MxnrmgrVrLvDt/X9tAIY9lJ7b/BZKU\
7bF9F+hSiCOKWFp6xYZTbgFCo1FexrhCnd+YHba1I7GmxNmNtj34Kp2EcA5GfC56\
tmyl+VyKPiLPDncf/Dy2Z2pr6GyIa+WEOEPhZByIlN4O6o5hDIpvcaWPLI1CpPlZ\
2C8hmfx3w5gVYVRMvXAZBOIjKKEnBfL8vYMvNOvxu4P/N2+tu78BMwsrzGLesgUk\
9dGRgeHmQo6AK9DWJbmJyNXroLKVz0j5pDg2FmiCg3IxnTu7DDAA3SBsl6v+5APO\
098bTo4qkIJbdatO5qa7eI50FafKJfRNQwD6zIuwQQKBgQDu4AXPYbbthwpwI3HX\
fczGzLa9eEvQUU1UaX/iFcWK+PPYujhCzbHv5l0qSmjWQLJKxleTsGHvw6zGBeqr\
q0V/L10rEjb8TyF9bU2H6YFN/aZ0Z3d6fMm9cBjuhu5XCWrb9T6CdBpsHcXqJ08k\
sJFR0rLw3g+ntR6nSMUapZ5s5QKBgQDnh1ySVmtY+mknNVqTZqCg43YwBU31X/mD\
VtPEOEheciAvju/e3fxJwcJX4RivCoJESnMTJ5Cl7sY1mqYvQbv9mxb2t/6HQV5o\
tA43lzxsVFxPdNqp5o4Qun0Ad82BOLnBmg73MTgOI1P49ADxjw2H6YROe+b/RfT5\
zODrVZtX1QKBgBayXHr26t2ozhoXlBKIlnNxMg/QpUt23iUeHROLRAjPXMQD9aKL\
TtPfjIyfI1TwMsCeFeYnhTa13e221DRZgrHx+yVDhsv0bNcxEoPOcQXLCwzWY+jU\
gIqqYwQO+Ah3EZsysyzMAVKyhYKZF5EB4dznay8tukkSEYaNiITepa3tAoGBAJDH\
7rV74Qj1HkhsbsV6CbxSQRfqWUO1znu5EhfD8k1NJJ9YzNsbCaa9yV/W3O6oraky\
vR8fQK7iz4O5v24RtxLxpryFdl7yG61x2uocYqaDYm41bn+MMw5277AZOqMx68cL\
JYyidKEyqlIlk2l6wUVaW2gQxvSetIB5A7VmBQw5AoGBAIm355yNCG8OAi5YcH45\
ua3sBiq6hM+uFGoibpSP+LuAhgp/plpw8vxGPV26itsGTpn3dwaew5OlUPl1xGaK\
2pUpwtJI+F9P+0tYTi2gXWLQCbFi4aLuSl4/Y9M2UQ6LFxv6bDrQ/+iXvU4LeF+C\
ZcEpYnlx7M6DA6IUlePKlEEJ";
    const CIPHERTEXT: &str = "\
ekqwQSG+ARbNMjtAA2gjOxbs49kbAd2i8WwFJkASSjsaRPYMDCw0bJXy+ZWoxCDl\
IBrLKkogtoiJT/U8vVp8XjgyFEgaWZTtRthexfv5zkX/iBb6Hl6JLbMBODWZ/0ku\
7Xx78plFogTrXLsNAixyC8esRl228M4Y+vE2efInGADajQYpEMTEpAzSoV2Eb2yt\
dxneIKLUqo6rFKJva55PYqqBJj4omYMX8CoJ0CWgLf3UgkXv59yFn5A+SalyvmqV\
UiBa3E1YPHWQPsm0OvDVlSY33ZTEQpk3JGrlOHVfnpPEThGdW2zXHZB/BvvRajan\
QpgJCjkY3xfB63m62rKfoQ==";

    let mut key = crate::locked::Vec::new();
    key.extend(crate::base64::decode(KEY).unwrap().into_iter());
    let padding = 16 - key.data().len() % 16;
    key.extend(std::iter::repeat_n(u8::try_from(padding).unwrap(), padding));
    let key = crate::locked::PrivateKey::new(key);

    let decrypt = |ciphertext| {
        CipherString::Asymmetric { ciphertext }
            .decrypt_locked_asymmetric(&key)
    };
    let mut ciphertext = crate::base64::decode(CIPHERTEXT).unwrap();
    assert_eq!(decrypt(ciphertext.clone()).unwrap().data(), b"org key");
    ciphertext[100] ^= 1;
    assert!(matches!(decrypt(ciphertext), Err(Error::Rsa { .. })));
}

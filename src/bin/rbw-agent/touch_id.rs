// Unlocking with Touch ID.
//
// The vault key is encrypted to a key that lives in the Secure Enclave and
// that only works after a fingerprint match, so the file alone is useless,
// also to root and on another machine. The keychain could do the same, but
// only for programs signed with an entitlement, which a cargo build is not.
//
// Nothing ties the enclave key to this program: anything running as the user
// can read the file and ask for a fingerprint itself.

use anyhow::Context as _;

#[derive(serde::Serialize, serde::Deserialize)]
struct Sealed {
    // the enclave key, wrapped by the enclave that made it
    key: String,
    data: String,
}

// a new enclave key every time, which also takes in changed fingerprints:
// they make the old one unusable
pub fn store(
    file: &std::path::Path,
    keys: &rbw::locked::Keys,
) -> anyhow::Result<()> {
    let mut plaintext = zeroize::Zeroizing::new([0_u8; 64]);
    plaintext[..32].copy_from_slice(keys.enc_key());
    plaintext[32..].copy_from_slice(keys.mac_key());
    let (key, data) = enclave::seal(plaintext.as_slice())?;
    write(
        file,
        &Sealed {
            key: rbw::base64::encode(key),
            data: rbw::base64::encode(data),
        },
    )
}

// blocks until the user answers. None when nothing was stored
pub fn load(
    file: &std::path::Path,
    reason: &str,
) -> anyhow::Result<Option<rbw::locked::Keys>> {
    let Some(sealed) = read(file)? else {
        return Ok(None);
    };
    let plaintext = zeroize::Zeroizing::new(enclave::unseal(
        &rbw::base64::decode(&sealed.key)
            .context("failed to parse the touch id file")?,
        &rbw::base64::decode(&sealed.data)
            .context("failed to parse the touch id file")?,
        reason,
    )?);
    if plaintext.len() != 64 {
        return Err(anyhow::anyhow!("the touch id file has no valid key"));
    }
    let mut keys = rbw::locked::Vec::new();
    keys.extend(plaintext.iter().copied());
    Ok(Some(rbw::locked::Keys::new(keys)))
}

fn read(file: &std::path::Path) -> anyhow::Result<Option<Sealed>> {
    let data = match std::fs::read(file) {
        Ok(data) => data,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(None)
        }
        Err(e) => return Err(e).context("failed to read the touch id file"),
    };
    serde_json::from_slice(&data)
        .context("failed to parse the touch id file")
        .map(Some)
}

fn write(file: &std::path::Path, sealed: &Sealed) -> anyhow::Result<()> {
    use std::io::Write as _;

    let dir = file
        .parent()
        .context("the touch id file has no directory")?;
    // created with mode 0600
    let mut tmp = tempfile::NamedTempFile::new_in(dir)
        .context("failed to save the touch id file")?;
    tmp.write_all(&serde_json::to_vec(sealed)?)
        .context("failed to save the touch id file")?;
    tmp.persist(file)
        .context("failed to save the touch id file")?;
    Ok(())
}

#[cfg(target_os = "macos")]
mod enclave {
    use core_foundation::base::{CFType, TCFType as _, ToVoid as _};
    use core_foundation::data::CFData;
    use core_foundation::dictionary::CFDictionary;
    use core_foundation::string::CFString;
    use security_framework::access_control::{
        ProtectionMode, SecAccessControl,
    };
    use security_framework::key::{
        Algorithm, GenerateKeyOptions, KeyType, SecKey, Token,
    };
    use security_framework_sys::access_control::{
        kSecAccessControlBiometryCurrentSet, kSecAccessControlPrivateKeyUsage,
    };
    use security_framework_sys::item::{
        kSecAttrKeyClass, kSecAttrKeyClassPrivate, kSecAttrKeyType,
        kSecAttrKeyTypeECSECPrimeRandom, kSecAttrTokenID,
        kSecAttrTokenIDSecureEnclave, kSecUseAuthenticationContext,
    };

    use anyhow::Context as _;

    const ALGORITHM: Algorithm =
        Algorithm::ECIESEncryptionCofactorVariableIVX963SHA256AESGCM;

    // kSecAttrTokenOID, which is not in the public headers. it is the only
    // way to keep an enclave key without the keychain (and its entitlement)
    // from the C api; CryptoKit has the same as dataRepresentation, but only
    // for swift
    const TOKEN_OID: &str = "toid";

    // LAErrorDomain and LAErrorUserCancel
    const LA_ERROR_DOMAIN: &str = "com.apple.LocalAuthentication";
    const LA_ERROR_USER_CANCEL: core_foundation::base::CFIndex = -2;

    pub fn seal(plaintext: &[u8]) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
        seal_with(
            plaintext,
            kSecAccessControlPrivateKeyUsage
                | kSecAccessControlBiometryCurrentSet,
        )
    }

    fn seal_with(
        plaintext: &[u8],
        flags: core_foundation::base::CFOptionFlags,
    ) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
        let access = SecAccessControl::create_with_protection(
            Some(ProtectionMode::AccessibleWhenUnlockedThisDeviceOnly),
            flags,
        )
        .context("failed to set up access to the enclave key")?;
        let mut options = GenerateKeyOptions::default();
        options
            .set_key_type(KeyType::ec_sec_prime_random())
            .set_size_in_bits(256)
            .set_token(Token::SecureEnclave)
            .set_access_control(access);
        let key = SecKey::new(&options).map_err(|e| {
            anyhow::anyhow!("failed to create an enclave key: {e}")
        })?;

        let attributes = key.attributes();
        let oid = attributes
            .find(CFString::from_static_string(TOKEN_OID).to_void())
            .context("the enclave key can't be stored")?;
        // safety: attributes keeps the value alive, and the type is checked
        // before it is used
        let oid = unsafe { CFType::wrap_under_get_rule(oid.cast()) }
            .downcast::<CFData>()
            .context("the enclave key can't be stored")?;
        let data = key
            .public_key()
            .context("the enclave key has no public key")?
            .encrypt_data(ALGORITHM, plaintext)
            .map_err(|e| {
                anyhow::anyhow!("failed to encrypt to the enclave key: {e}")
            })?;
        Ok((oid.to_vec(), data))
    }

    pub fn unseal(
        key: &[u8],
        data: &[u8],
        reason: &str,
    ) -> anyhow::Result<Vec<u8>> {
        // safety: plain setters of an object that only this thread has
        let context = unsafe {
            let context = objc2_local_authentication::LAContext::new();
            context.setLocalizedReason(
                &objc2_foundation::NSString::from_str(reason),
            );
            // without the button for a password: macos reports it as a cancel
            context.setLocalizedFallbackTitle(Some(
                &objc2_foundation::NSString::from_str(""),
            ));
            context
        };
        unseal_with(key, data, &context)
    }

    fn unseal_with(
        key: &[u8],
        data: &[u8],
        context: &objc2_local_authentication::LAContext,
    ) -> anyhow::Result<Vec<u8>> {
        // safety: the constants are valid for the life of the process, and
        // an objective-c object can be retained and released like a CFType
        let attributes = unsafe {
            let constant = |s| CFString::wrap_under_get_rule(s);
            CFDictionary::from_CFType_pairs(&[
                (
                    constant(kSecAttrKeyType),
                    constant(kSecAttrKeyTypeECSECPrimeRandom).as_CFType(),
                ),
                (
                    constant(kSecAttrKeyClass),
                    constant(kSecAttrKeyClassPrivate).as_CFType(),
                ),
                (
                    constant(kSecAttrTokenID),
                    constant(kSecAttrTokenIDSecureEnclave).as_CFType(),
                ),
                (
                    CFString::from_static_string(TOKEN_OID),
                    CFData::from_buffer(key).as_CFType(),
                ),
                (
                    constant(kSecUseAuthenticationContext),
                    CFType::wrap_under_get_rule(
                        std::ptr::from_ref(context).cast(),
                    ),
                ),
            ])
        };
        let mut error = std::ptr::null_mut();
        // safety: valid arguments, and the result is checked before it is
        // wrapped. both the key and the error are ours to release
        let key = unsafe {
            let key = security_framework_sys::key::SecKeyCreateWithData(
                CFData::from_buffer(&[]).as_concrete_TypeRef(),
                attributes.as_concrete_TypeRef(),
                &raw mut error,
            );
            if key.is_null() {
                if error.is_null() {
                    anyhow::bail!("failed to load the enclave key");
                }
                let error =
                    core_foundation::error::CFError::wrap_under_create_rule(
                        error,
                    );
                anyhow::bail!("failed to load the enclave key: {error}");
            }
            SecKey::wrap_under_create_rule(key)
        };
        key.decrypt_data(ALGORITHM, data).map_err(|e| {
            let domain = e.domain().to_string();
            let code = e.code();
            if domain == LA_ERROR_DOMAIN && code == LA_ERROR_USER_CANCEL {
                rbw::error::Error::RequestCancelled.into()
            } else {
                anyhow::anyhow!("{e} ({domain} {code})")
            }
        })
    }

    #[cfg(test)]
    mod test {
        use super::*;

        fn unseal_silently(
            key: &[u8],
            data: &[u8],
        ) -> anyhow::Result<Vec<u8>> {
            // safety: plain setter of an object that only this thread has
            let context = unsafe {
                let context = objc2_local_authentication::LAContext::new();
                context.setInteractionNotAllowed(true);
                context
            };
            unseal_with(key, data, &context)
        }

        // these need a secure enclave, which the ci runners don't have
        #[test]
        #[ignore = "needs a secure enclave"]
        fn unseals_with_a_stored_key() {
            let (key, data) =
                seal_with(&[7; 64], kSecAccessControlPrivateKeyUsage)
                    .unwrap();
            assert_eq!(unseal_silently(&key, &data).unwrap(), [7; 64]);
        }

        #[test]
        #[ignore = "needs a secure enclave and an enrolled fingerprint"]
        fn does_not_unseal_without_a_fingerprint() {
            let (key, data) = seal(&[7; 64]).unwrap();
            assert!(unseal_silently(&key, &data).is_err());
        }

        #[test]
        #[ignore = "needs someone to click Cancel"]
        fn cancel_button_cancels() {
            let (key, data) = seal(&[7; 64]).unwrap();
            let err = unseal(&key, &data, "test: click Cancel").unwrap_err();
            assert!(
                matches!(
                    err.downcast_ref(),
                    Some(rbw::error::Error::RequestCancelled)
                ),
                "{err:#}"
            );
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod enclave {
    pub fn seal(_plaintext: &[u8]) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
        Err(anyhow::anyhow!("touch id is only available on macos"))
    }

    pub fn unseal(
        _key: &[u8],
        _data: &[u8],
        _reason: &str,
    ) -> anyhow::Result<Vec<u8>> {
        Err(anyhow::anyhow!("touch id is only available on macos"))
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn file_round_trips_and_is_private() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("touch-id.json");
        assert!(read(&file).unwrap().is_none());
        assert!(load(&file, "test").unwrap().is_none());

        for key in ["a", "b"] {
            write(
                &file,
                &Sealed {
                    key: key.to_string(),
                    data: "data".to_string(),
                },
            )
            .unwrap();
            let sealed = read(&file).unwrap().unwrap();
            assert_eq!(sealed.key, key);
            assert_eq!(sealed.data, "data");
        }
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        std::fs::write(&file, "{").unwrap();
        assert!(load(&file, "test").is_err());
    }
}

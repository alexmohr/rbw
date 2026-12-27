// Unlocking with a YubiKey.
//
// The vault key is encrypted with a secret that only the YubiKey can
// calculate, through the FIDO2 extension hmac-secret, and that it only gives
// out after its PIN and a touch. So the file alone is useless, also to root
// and on another machine.
//
// Like with Touch ID, nothing ties this to the program: anything running as
// the user can read the file and ask for the PIN and a touch itself.

use anyhow::Context as _;
use hmac::Mac as _;

#[cfg(test)]
use fake as key;
#[cfg(all(not(test), feature = "yubikey"))]
use fido as key;
#[cfg(all(not(test), not(feature = "yubikey")))]
use missing as key;

// looking for the key needs neither the PIN nor a touch. it can only take
// long while the key still waits for a touch that nobody wants any more
const FIND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

type Secret = zeroize::Zeroizing<[u8; 32]>;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Sealed {
    credential: String,
    salt: String,
    // the vault key, as a cipherstring
    data: String,
    // tells whether the file is for the current vault key without the
    // YubiKey
    vault: String,
}

/// A `YubiKey` that is plugged in.
#[derive(Clone)]
pub struct Key {
    path: String,
}

/// None when nothing was stored, or when that `YubiKey` is not plugged in.
pub async fn find(
    file: &std::path::Path,
) -> anyhow::Result<Option<(Key, Sealed)>> {
    let Some(sealed) = read(file)? else {
        return Ok(None);
    };
    let credential = decode(&sealed.credential)?;
    let path = in_time(run(move || key::find(&credential))).await?;
    Ok(path.map(|path| (Key { path }, sealed)))
}

/// The `YubiKey` to set up. None when none is plugged in.
pub async fn find_new() -> anyhow::Result<Option<Key>> {
    Ok(in_time(run(key::find_new)).await?.map(|path| Key { path }))
}

/// Whether the file has this vault key.
pub fn is_stored(
    file: &std::path::Path,
    keys: &rbw::locked::Keys,
) -> anyhow::Result<bool> {
    Ok(match read(file)? {
        Some(sealed) => sealed.vault == vault_id(keys)?,
        None => false,
    })
}

impl Key {
    /// Separate from what needs a touch, so that a wrong PIN is known before
    /// asking for one. Uses up a try when the PIN is wrong.
    pub async fn check_pin(
        &self,
        pin: &rbw::locked::Password,
    ) -> anyhow::Result<()> {
        let path = self.path.clone();
        let pin = pin.clone();
        run(move || key::check_pin(&path, utf8(&pin)?)).await
    }

    /// Waits for a touch.
    pub async fn create(
        &self,
        pin: &rbw::locked::Password,
    ) -> anyhow::Result<Vec<u8>> {
        let path = self.path.clone();
        let pin = pin.clone();
        run(move || key::create(&path, utf8(&pin)?)).await
    }

    /// Waits for a touch.
    pub async fn store(
        &self,
        file: &std::path::Path,
        credential: Vec<u8>,
        pin: &rbw::locked::Password,
        keys: &rbw::locked::Keys,
    ) -> anyhow::Result<()> {
        let salt: [u8; 32] = rand::random();
        let secret = self.secret(credential.clone(), salt, pin).await?;
        let data = rbw::cipherstring::CipherString::encrypt_symmetric(
            &wrapping_keys(&secret)?,
            vault_key(keys).as_slice(),
        )?;
        write(
            file,
            &Sealed {
                credential: rbw::base64::encode(credential),
                salt: rbw::base64::encode(salt),
                data: data.to_string(),
                vault: vault_id(keys)?,
            },
        )
    }

    /// Waits for a touch.
    pub async fn load(
        &self,
        sealed: &Sealed,
        pin: &rbw::locked::Password,
    ) -> anyhow::Result<rbw::locked::Keys> {
        let salt = decode(&sealed.salt)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("the yubikey file has no salt"))?;
        let secret =
            self.secret(decode(&sealed.credential)?, salt, pin).await?;
        let mut keys = rbw::cipherstring::CipherString::new(&sealed.data)?
            .decrypt_locked_symmetric(&wrapping_keys(&secret)?)
            .context("failed to decrypt the yubikey file")?;
        // this comes with the padding still on it
        keys.truncate(64);
        if keys.data().len() != 64 {
            return Err(anyhow::anyhow!("the yubikey file has no valid key"));
        }
        Ok(rbw::locked::Keys::new(keys))
    }

    async fn secret(
        &self,
        credential: Vec<u8>,
        salt: [u8; 32],
        pin: &rbw::locked::Password,
    ) -> anyhow::Result<Secret> {
        let path = self.path.clone();
        let pin = pin.clone();
        run(move || key::secret(&path, &credential, &salt, utf8(&pin)?)).await
    }
}

fn utf8(pin: &rbw::locked::Password) -> anyhow::Result<&str> {
    std::str::from_utf8(pin.password()).context("the PIN is not valid utf8")
}

fn decode(s: &str) -> anyhow::Result<Vec<u8>> {
    rbw::base64::decode(s).context("failed to parse the yubikey file")
}

fn vault_key(keys: &rbw::locked::Keys) -> zeroize::Zeroizing<[u8; 64]> {
    let mut key = zeroize::Zeroizing::new([0; 64]);
    key[..32].copy_from_slice(keys.enc_key());
    key[32..].copy_from_slice(keys.mac_key());
    key
}

fn vault_id(keys: &rbw::locked::Keys) -> anyhow::Result<String> {
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(keys.mac_key())?;
    mac.update(b"rbw yubikey file");
    Ok(rbw::base64::encode(mac.finalize().into_bytes()))
}

fn wrapping_keys(secret: &Secret) -> anyhow::Result<rbw::locked::Keys> {
    let mut keys = rbw::locked::Vec::new();
    keys.extend(std::iter::repeat_n(0, 64));
    hkdf::Hkdf::<sha2::Sha256>::new(None, secret.as_slice())
        .expand(b"rbw yubikey", keys.data_mut())
        .map_err(|_| anyhow::anyhow!("failed to expand with hkdf"))?;
    Ok(rbw::locked::Keys::new(keys))
}

fn read(file: &std::path::Path) -> anyhow::Result<Option<Sealed>> {
    let data = match std::fs::read(file) {
        Ok(data) => data,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(None)
        }
        Err(e) => return Err(e).context("failed to read the yubikey file"),
    };
    serde_json::from_slice(&data)
        .context("failed to parse the yubikey file")
        .map(Some)
}

fn write(file: &std::path::Path, sealed: &Sealed) -> anyhow::Result<()> {
    use std::io::Write as _;

    let dir = file.parent().context("the yubikey file has no directory")?;
    // created with mode 0600
    let mut tmp = tempfile::NamedTempFile::new_in(dir)
        .context("failed to save the yubikey file")?;
    tmp.write_all(&serde_json::to_vec(sealed)?)
        .context("failed to save the yubikey file")?;
    tmp.persist(file)
        .context("failed to save the yubikey file")?;
    Ok(())
}

async fn in_time<T>(
    f: impl std::future::Future<Output = anyhow::Result<T>> + Send,
) -> anyhow::Result<T> {
    tokio::time::timeout(FIND_TIMEOUT, f)
        .await
        .context("the YubiKey is busy")?
}

type Job = Box<dyn FnOnce() + Send>;

// everything runs on the same thread: on macos, hidapi only notices that a
// key was plugged in on the thread that used it first
async fn run<T: Send + 'static>(
    f: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> anyhow::Result<T> {
    static JOBS: std::sync::OnceLock<std::sync::mpsc::Sender<Job>> =
        std::sync::OnceLock::new();

    let jobs = JOBS.get_or_init(|| {
        let (jobs, queue) = std::sync::mpsc::channel::<Job>();
        std::thread::spawn(move || {
            for job in queue {
                // the library panics when it can't list the devices
                let _ = std::panic::catch_unwind(
                    std::panic::AssertUnwindSafe(job),
                );
            }
        });
        jobs
    });
    let (result_w, result_r) = tokio::sync::oneshot::channel();
    jobs.send(Box::new(move || {
        let _ = result_w.send(f());
    }))
    .map_err(|_| anyhow::anyhow!("failed to talk to the YubiKey"))?;
    result_r.await.context("failed to talk to the YubiKey")?
}

#[cfg(feature = "yubikey")]
mod fido {
    use anyhow::Context as _;
    use ctap_hid_fido2::fidokey::{
        AssertionExtension, CredentialExtension, GetAssertionArgsBuilder,
        MakeCredentialArgsBuilder,
    };

    // the credential only works with the name that it was made for
    const RP_ID: &str = "rbw";

    fn devices() -> Vec<String> {
        ctap_hid_fido2::get_fidokey_devices()
            .into_iter()
            .filter_map(|device| match device.param {
                ctap_hid_fido2::HidParam::Path(path) => Some(path),
                ctap_hid_fido2::HidParam::VidPid { .. } => None,
            })
            .collect()
    }

    fn open(path: &str) -> anyhow::Result<ctap_hid_fido2::FidoKeyHid> {
        let mut config = ctap_hid_fido2::Cfg::init();
        // goes to stdout, where nobody sees it
        config.enable_keep_alive_msg = false;
        ctap_hid_fido2::FidoKeyHid::new(
            &[ctap_hid_fido2::HidParam::Path(path.to_string())],
            &config,
        )
        .context("failed to open the YubiKey")
    }

    // some keys, such as the FIPS ones, only have the second version
    fn open_for_pin(
        path: &str,
    ) -> anyhow::Result<ctap_hid_fido2::FidoKeyHid> {
        let key = open(path)?;
        let protocols = key
            .get_info()
            .map_err(|e| explain(&e))?
            .pin_uv_auth_protocols;
        let version = if protocols.is_empty() || protocols.contains(&1) {
            1
        } else {
            2
        };
        Ok(key.with_pin_protocol_version(version))
    }

    pub fn find(credential: &[u8]) -> anyhow::Result<Option<String>> {
        let mut unusable = None;
        for path in devices() {
            let key = match open(&path) {
                Ok(key) => key,
                Err(e) => {
                    unusable = Some(e);
                    continue;
                }
            };
            let args = GetAssertionArgsBuilder::new(
                RP_ID,
                &rand::random::<[u8; 32]>(),
            )
            .credential_id(credential)
            .without_pin_and_uv()
            .without_up()
            .build();
            match key.get_assertion_with_args(&args) {
                Ok(_) => return Ok(Some(path)),
                // set to never answer without the PIN, so it can't be told
                // whether it is the right one
                Err(e) if has_status(&e, "CTAP2_ERR_PIN_REQUIRED") => {
                    return Ok(Some(path));
                }
                Err(e) => log::debug!("not the YubiKey to unlock with: {e}"),
            }
        }
        unusable.map_or(Ok(None), Err)
    }

    pub fn find_new() -> anyhow::Result<Option<String>> {
        let mut devices = devices();
        let Some(path) = devices.pop() else {
            return Ok(None);
        };
        if !devices.is_empty() {
            return Err(anyhow::anyhow!(
                "more than one security key is plugged in"
            ));
        }
        let info = open(&path)?.get_info().map_err(|e| explain(&e))?;
        if !info.extensions.iter().any(|e| e == "hmac-secret") {
            return Err(anyhow::anyhow!(
                "this security key doesn't support hmac-secret"
            ));
        }
        if !info.options.iter().any(|(k, v)| k == "clientPin" && *v) {
            return Err(anyhow::anyhow!("the YubiKey has no FIDO2 PIN yet"));
        }
        Ok(Some(path))
    }

    pub fn check_pin(path: &str, pin: &str) -> anyhow::Result<()> {
        let key = open_for_pin(path)?;
        match key.get_pin_token(pin) {
            Ok(_) => Ok(()),
            Err(e) if has_status(&e, "CTAP2_ERR_PIN_INVALID") => {
                Err(key.get_pin_retries().map_or_else(
                    |_| anyhow::anyhow!("wrong PIN"),
                    |left| anyhow::anyhow!("wrong PIN, {left} tries left"),
                ))
            }
            Err(e) => Err(explain(&e)),
        }
    }

    pub fn create(path: &str, pin: &str) -> anyhow::Result<Vec<u8>> {
        let args = MakeCredentialArgsBuilder::new(
            RP_ID,
            &rand::random::<[u8; 32]>(),
        )
        .pin(pin)
        .extensions(&[CredentialExtension::HmacSecret(Some(true))])
        .build();
        let attestation = open_for_pin(path)?
            .make_credential_with_args(&args)
            .map_err(|e| explain(&e))?;
        Ok(attestation.credential_descriptor.id)
    }

    pub fn secret(
        path: &str,
        credential: &[u8],
        salt: &[u8; 32],
        pin: &str,
    ) -> anyhow::Result<super::Secret> {
        let args =
            GetAssertionArgsBuilder::new(RP_ID, &rand::random::<[u8; 32]>())
                .credential_id(credential)
                .pin(pin)
                .extensions(&[AssertionExtension::HmacSecret(Some(*salt))])
                .build();
        let assertions = zeroize::Zeroizing::new(
            open_for_pin(path)?
                .get_assertion_with_args(&args)
                .map_err(|e| explain(&e))?,
        );
        assertions
            .iter()
            .flat_map(|assertion| &assertion.extensions)
            .find_map(|extension| match extension {
                AssertionExtension::HmacSecret(Some(secret)) => {
                    Some(zeroize::Zeroizing::new(*secret))
                }
                _ => None,
            })
            .context("the YubiKey returned no secret")
    }

    // the library only has the status in the text of its errors
    fn has_status(e: &anyhow::Error, status: &str) -> bool {
        e.to_string().split_whitespace().any(|word| word == status)
    }

    fn explain(e: &anyhow::Error) -> anyhow::Error {
        for (status, message) in [
            ("CTAP2_ERR_PIN_INVALID", "wrong PIN"),
            (
                "CTAP2_ERR_PIN_AUTH_BLOCKED",
                "too many wrong PINs, plug the YubiKey in again",
            ),
            (
                "CTAP2_ERR_PIN_BLOCKED",
                "the PIN is blocked, FIDO2 on the YubiKey has to be reset",
            ),
            (
                "CTAP2_ERR_USER_ACTION_TIMEOUT",
                "the YubiKey was not touched in time",
            ),
            (
                "CTAP2_ERR_ACTION_TIMEOUT",
                "the YubiKey was not touched in time",
            ),
        ] {
            if has_status(e, status) {
                return anyhow::anyhow!(message);
            }
        }
        anyhow::anyhow!("{e}")
    }

    #[cfg(test)]
    mod test {
        use super::*;

        #[test]
        fn explains_the_errors_of_the_library() {
            let e = anyhow::anyhow!(
                "response_status err = 0x34 CTAP2_ERR_PIN_AUTH_BLOCKED PIN \
                 authentication, pinAuth, blocked."
            );
            assert!(!has_status(&e, "CTAP2_ERR_PIN_BLOCKED"));
            assert_eq!(
                explain(&e).to_string(),
                "too many wrong PINs, plug the YubiKey in again"
            );
            let e = anyhow::anyhow!("write error");
            assert_eq!(explain(&e).to_string(), "write error");
        }

        // RBW_TEST_YUBIKEY_PIN=... cargo test --features yubikey -- \
        //     --ignored --nocapture same_secret_every_time
        #[test]
        #[ignore = "needs a YubiKey, its PIN and three touches"]
        fn same_secret_every_time() {
            let pin = std::env::var("RBW_TEST_YUBIKEY_PIN").unwrap();
            let path = find_new().unwrap().unwrap();
            check_pin(&path, &pin).unwrap();
            eprintln!("touch the YubiKey three times");
            let credential = create(&path, &pin).unwrap();
            assert_eq!(find(&credential).unwrap(), Some(path.clone()));
            assert_eq!(find(&[7; 64]).unwrap(), None);
            let salt = rand::random();
            let first = secret(&path, &credential, &salt, &pin).unwrap();
            let second = secret(&path, &credential, &salt, &pin).unwrap();
            assert_eq!(first, second);
        }
    }
}

#[cfg(all(not(test), not(feature = "yubikey")))]
mod missing {
    fn error() -> anyhow::Error {
        anyhow::anyhow!("rbw-agent was built without the yubikey feature")
    }

    pub fn find(_credential: &[u8]) -> anyhow::Result<Option<String>> {
        Err(error())
    }

    pub fn find_new() -> anyhow::Result<Option<String>> {
        Err(error())
    }

    pub fn check_pin(_path: &str, _pin: &str) -> anyhow::Result<()> {
        Err(error())
    }

    pub fn create(_path: &str, _pin: &str) -> anyhow::Result<Vec<u8>> {
        Err(error())
    }

    pub fn secret(
        _path: &str,
        _credential: &[u8],
        _salt: &[u8; 32],
        _pin: &str,
    ) -> anyhow::Result<super::Secret> {
        Err(error())
    }
}

// a YubiKey for the tests, the same for all of the process
#[cfg(test)]
// has to look like the real one
#[allow(clippy::unnecessary_wraps)]
pub mod fake {
    use sha2::Digest as _;

    pub const PIN: &str = "123456";
    const PATH: &str = "fake";

    #[derive(Default)]
    pub struct Fake {
        pub plugged_in: bool,
        pub ignores_touch: bool,
        pub pins: Vec<String>,
        pub touches: usize,
        credentials: Vec<Vec<u8>>,
    }

    static FAKE: std::sync::Mutex<Fake> = std::sync::Mutex::new(Fake {
        plugged_in: false,
        ignores_touch: false,
        pins: vec![],
        touches: 0,
        credentials: vec![],
    });

    pub fn get() -> std::sync::MutexGuard<'static, Fake> {
        FAKE.lock().unwrap()
    }

    fn touch() -> anyhow::Result<()> {
        // long enough for the dialog to come up
        std::thread::sleep(std::time::Duration::from_secs(1));
        let mut fake = get();
        if fake.ignores_touch {
            return Err(anyhow::anyhow!("not touched"));
        }
        fake.touches += 1;
        Ok(())
    }

    pub fn find(credential: &[u8]) -> anyhow::Result<Option<String>> {
        let fake = get();
        Ok((fake.plugged_in
            && fake.credentials.iter().any(|c| c == credential))
        .then(|| PATH.to_string()))
    }

    pub fn find_new() -> anyhow::Result<Option<String>> {
        Ok(get().plugged_in.then(|| PATH.to_string()))
    }

    pub fn check_pin(path: &str, pin: &str) -> anyhow::Result<()> {
        assert_eq!(path, PATH);
        get().pins.push(pin.to_string());
        if pin == PIN {
            Ok(())
        } else {
            Err(anyhow::anyhow!("wrong PIN, 7 tries left"))
        }
    }

    pub fn create(_path: &str, pin: &str) -> anyhow::Result<Vec<u8>> {
        assert_eq!(pin, PIN);
        touch()?;
        let credential = rand::random::<[u8; 32]>().to_vec();
        get().credentials.push(credential.clone());
        Ok(credential)
    }

    pub fn secret(
        _path: &str,
        credential: &[u8],
        salt: &[u8; 32],
        pin: &str,
    ) -> anyhow::Result<super::Secret> {
        assert_eq!(pin, PIN);
        touch()?;
        let mut sha256 = sha2::Sha256::new();
        sha256.update(credential);
        sha256.update(salt);
        Ok(zeroize::Zeroizing::new(sha256.finalize().into()))
    }
}

// Unlocks with a YubiKey that is only simulated.

use crate::test_vault::{keys, EMAIL};
use crate::yubikey::fake;

type State = std::sync::Arc<tokio::sync::Mutex<crate::state::State>>;

// a YubiKey that gets the right PIN, and the master password
const ANSWER: &str = "case $prompt in *PIN*) echo 'D 123456';; \
                      *) echo 'D hunter2';; esac; echo OK";
const WRONG_PIN: &str = "case $prompt in *PIN*) echo 'D 000000';; \
                         *) echo 'D hunter2';; esac; echo OK";
const CANCEL_PIN: &str = "case $prompt in \
                          *PIN*) echo 'ERR 83886179 cancelled';; \
                          *) echo 'D hunter2'; echo OK;; esac";
const NO_PASSWORD: &str =
    "case $prompt in *PIN*) echo 'D 123456'; echo OK;; \
                           *) echo 'ERR 83886179 cancelled';; esac";

fn vault(dir: &std::path::Path, getpin: &str) -> State {
    let _ = std::fs::remove_file(dir.join("shown"));
    let mut config = rbw::config::Config::new();
    config.yubikey = true;
    crate::test_vault::vault(dir, config, getpin)
}

fn file() -> std::path::PathBuf {
    rbw::dirs::yubikey_file(&rbw::config::Config::new().server_name(), EMAIL)
}

async fn unlock(state: &State) -> bool {
    let res = crate::actions::unlock_state(
        state.clone(),
        &rbw::protocol::Environment::default(),
        None,
        Some("get \"a\""),
        None,
    )
    .await;
    // a yubikey confirms the request, like the master password
    let unlocked = matches!(res, Ok(true));
    let state = state.lock().await;
    assert_eq!(
        state.priv_key.as_ref().map(|keys| keys.enc_key().to_vec()),
        unlocked.then(|| vec![1; 32])
    );
    unlocked
}

// unlocks with the master password, which sets up the YubiKey
async fn set_up(dir: &std::path::Path) {
    fake::get().plugged_in = true;
    assert!(unlock(&vault(dir, ANSWER)).await);
    assert!(file().exists());
    let mut fake = fake::get();
    assert_eq!(fake.pins, [fake::PIN]);
    assert_eq!(fake.touches, 2);
    fake.pins.clear();
    fake.touches = 0;
}

// async closures need a newer rust than the rest
fn run<F: std::future::Future<Output = ()>>(
    name: &str,
    f: impl FnOnce(std::path::PathBuf) -> F,
) {
    crate::test_home::run(&format!("yubikey_test::{name}"), |dir| {
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(f(dir.to_path_buf()));
    });
}

#[test]
fn unlocks_without_the_master_password() {
    run("unlocks_without_the_master_password", |dir| async move {
        set_up(&dir).await;
        assert!(unlock(&vault(&dir, NO_PASSWORD)).await);
        assert_eq!(fake::get().touches, 1);
        let shown = crate::test_vault::shown(&dir);
        assert!(shown.contains("to get \"a\""), "{shown}");
        assert!(shown.contains("Touch your YubiKey"), "{shown}");
        assert!(shown.contains("stopped"), "{shown}");
        assert!(!shown.contains("SETPROMPT Master Password"), "{shown}");
    });
}

#[test]
fn wrong_pin_is_not_retried() {
    run("wrong_pin_is_not_retried", |dir| async move {
        set_up(&dir).await;
        assert!(unlock(&vault(&dir, WRONG_PIN)).await);
        assert_eq!(fake::get().pins, ["000000"]);
        assert_eq!(fake::get().touches, 0);
        let shown = crate::test_vault::shown(&dir);
        assert!(
            shown.contains("SETERROR YubiKey: wrong PIN, 7 tries left"),
            "{shown}"
        );
    });
}

#[test]
fn password_works_when_the_pin_is_cancelled() {
    run(
        "password_works_when_the_pin_is_cancelled",
        |dir| async move {
            set_up(&dir).await;
            assert!(unlock(&vault(&dir, CANCEL_PIN)).await);
            assert_eq!(fake::get().pins, [""; 0]);
        },
    );
}

#[test]
fn password_works_when_the_key_is_not_touched() {
    run(
        "password_works_when_the_key_is_not_touched",
        |dir| async move {
            set_up(&dir).await;
            fake::get().ignores_touch = true;
            assert!(unlock(&vault(&dir, ANSWER)).await);
            let shown = crate::test_vault::shown(&dir);
            assert!(
                shown.contains("SETERROR YubiKey: not touched"),
                "{shown}"
            );
        },
    );
}

#[test]
fn does_not_ask_for_a_pin_without_the_key() {
    run("does_not_ask_for_a_pin_without_the_key", |dir| async move {
        set_up(&dir).await;
        fake::get().plugged_in = false;
        assert!(unlock(&vault(&dir, ANSWER)).await);
        let shown = crate::test_vault::shown(&dir);
        assert!(!shown.contains("PIN"), "{shown}");
        assert!(file().exists());
    });
}

#[test]
fn unlocks_when_setting_up_fails() {
    run("unlocks_when_setting_up_fails", |dir| async move {
        assert!(unlock(&vault(&dir, ANSWER)).await);
        assert!(!file().exists());
        fake::get().plugged_in = true;
        assert!(unlock(&vault(&dir, WRONG_PIN)).await);
        assert_eq!(fake::get().pins, ["000000"]);
        assert!(!file().exists());
    });
}

#[test]
fn stored_file_is_private_and_for_one_vault_key() {
    run(
        "stored_file_is_private_and_for_one_vault_key",
        |dir| async move {
            use std::os::unix::fs::PermissionsExt as _;

            set_up(&dir).await;
            let mode =
                std::fs::metadata(file()).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            assert!(crate::yubikey::is_stored(&file(), &keys(1)).unwrap());
            assert!(!crate::yubikey::is_stored(&file(), &keys(2)).unwrap());

            std::fs::write(file(), "{").unwrap();
            assert!(crate::yubikey::find(&file()).await.is_err());
        },
    );
}

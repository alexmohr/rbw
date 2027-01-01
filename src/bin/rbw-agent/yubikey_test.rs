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
fn cancelled_pin_unlocks_nothing() {
    run("cancelled_pin_unlocks_nothing", |dir| async move {
        set_up(&dir).await;
        assert!(!unlock(&vault(&dir, CANCEL_PIN)).await);
        assert_eq!(fake::get().pins, [""; 0]);
        let shown = crate::test_vault::shown(&dir);
        assert!(!shown.contains("SETPROMPT Master Password"), "{shown}");
    });
}

#[test]
fn cancelled_pin_confirms_nothing() {
    run("cancelled_pin_confirms_nothing", |dir| async move {
        set_up(&dir).await;
        let state = vault(&dir, NO_PASSWORD);
        assert!(unlock(&state).await);
        // only for its pinentry
        vault(&dir, CANCEL_PIN);
        assert!(!confirm(&state).await);
        let shown = crate::test_vault::shown(&dir);
        assert!(!shown.contains("SETPROMPT Master Password"), "{shown}");
    });
}

#[test]
fn needs_setup_only_while_plugged_in_and_not_stored() {
    run(
        "needs_setup_only_while_plugged_in_and_not_stored",
        |dir| async move {
            use crate::actions::yubikey_needs_setup;

            assert!(!yubikey_needs_setup(&file()).await);
            fake::get().plugged_in = true;
            assert!(yubikey_needs_setup(&file()).await);
            set_up(&dir).await;
            assert!(!yubikey_needs_setup(&file()).await);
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

async fn confirm(state: &State) -> bool {
    crate::actions::confirm_signature(
        state,
        &rbw::protocol::Environment::default(),
        None,
        "log in to \"a\"",
    )
    .await
    .is_ok()
}

#[test]
fn confirms_every_signature() {
    run("confirms_every_signature", |dir| async move {
        set_up(&dir).await;
        let state = vault(&dir, NO_PASSWORD);
        assert!(unlock(&state).await);
        for touches in [2, 3] {
            assert!(confirm(&state).await);
            assert_eq!(fake::get().touches, touches);
        }
        let shown = crate::test_vault::shown(&dir);
        assert!(shown.contains("Confirm to log in to \"a\""), "{shown}");
        assert!(!shown.contains("SETPROMPT Master Password"), "{shown}");

        fake::get().plugged_in = false;
        assert!(!confirm(&state).await);
    });
}

#[test]
fn password_confirms_after_a_wrong_pin() {
    run("password_confirms_after_a_wrong_pin", |dir| async move {
        set_up(&dir).await;
        let state = vault(&dir, NO_PASSWORD);
        assert!(unlock(&state).await);
        fake::get().pins.clear();
        // only for its pinentry
        vault(&dir, WRONG_PIN);
        assert!(confirm(&state).await);
        assert_eq!(fake::get().pins, ["000000"]);
        let shown = crate::test_vault::shown(&dir);
        assert!(
            shown.contains("SETERROR YubiKey: wrong PIN, 7 tries left"),
            "{shown}"
        );
    });
}

#[test]
fn file_with_another_vault_key_confirms_nothing() {
    run(
        "file_with_another_vault_key_confirms_nothing",
        |dir| async move {
            set_up(&dir).await;
            let state = vault(&dir, NO_PASSWORD);
            assert!(unlock(&state).await);

            let mut pin = rbw::locked::Vec::new();
            pin.extend(fake::PIN.bytes());
            let pin = rbw::locked::Password::new(pin);
            let key = crate::yubikey::find_new().await.unwrap().unwrap();
            let credential = key.create(&pin).await.unwrap();
            key.store(&file(), credential, &pin, &keys(2))
                .await
                .unwrap();
            assert!(!confirm(&state).await);
        },
    );
}

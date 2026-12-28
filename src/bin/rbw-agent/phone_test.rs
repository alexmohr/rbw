// Unlocks with a server that also plays the phone.

use std::os::unix::fs::PermissionsExt as _;

use axum::extract::{Path, Query, State};
use rsa::pkcs8::DecodePublicKey as _;

const EMAIL: &str = "test@example.com";
const PASSWORD: &str = "hunter2";

#[derive(Clone, Copy)]
enum Phone {
    Approves(u8),
    Denies,
}

struct Server {
    phone: Phone,
    request: Option<serde_json::Value>,
    polls: usize,
}

type Shared = std::sync::Arc<std::sync::Mutex<Server>>;

async fn create(
    State(server): State<Shared>,
    axum::Json(request): axum::Json<serde_json::Value>,
) -> axum::Json<serde_json::Value> {
    assert_eq!(request["email"], EMAIL);
    assert_eq!(request["type"], 0);
    let mut server = server.lock().unwrap();
    server.request = Some(request);
    axum::Json(serde_json::json!({ "id": "the-id", "key": null }))
}

async fn response(
    State(server): State<Shared>,
    Path(id): Path<String>,
    Query(query): Query<std::collections::HashMap<String, String>>,
) -> axum::Json<serde_json::Value> {
    assert_eq!(id, "the-id");
    let mut server = server.lock().unwrap();
    server.polls += 1;
    let request = server.request.as_ref().unwrap();
    assert_eq!(request["accessCode"], query["code"].as_str());
    let answer = match server.phone {
        // the user takes a moment
        _ if server.polls == 1 => serde_json::json!({ "id": id }),
        Phone::Approves(byte) => {
            let public_key = rsa::RsaPublicKey::from_public_key_der(
                &rbw::base64::decode(request["publicKey"].as_str().unwrap())
                    .unwrap(),
            )
            .unwrap();
            let key = public_key
                .encrypt(
                    &mut rand_8::rngs::OsRng,
                    rsa::Oaep::new::<sha1::Sha1>(),
                    &[byte; 64],
                )
                .unwrap();
            serde_json::json!({
                "id": id,
                "requestApproved": true,
                "key": format!("4.{}", rbw::base64::encode(key)),
            })
        }
        Phone::Denies => {
            serde_json::json!({ "id": id, "requestApproved": false })
        }
    };
    axum::Json(answer)
}

fn keys(byte: u8) -> rbw::locked::Keys {
    let mut key = rbw::locked::Vec::new();
    key.extend(std::iter::repeat_n(byte, 64));
    rbw::locked::Keys::new(key)
}

fn encrypted(keys: &rbw::locked::Keys, plaintext: &[u8]) -> String {
    rbw::cipherstring::CipherString::encrypt_symmetric(keys, plaintext)
        .unwrap()
        .to_string()
}

const HANG: &str = "while :; do sleep 0.1; done";
const NO_SCREEN: &str = "echo 'ERR 83918950 Inappropriate ioctl for device'";
const CANCEL: &str = "echo 'ERR 83886179 cancelled'";
// after the phone has answered
const TYPE_PASSWORD: &str = "sleep 7; echo 'D hunter2'; echo OK";

#[test]
fn approval_replaces_the_dialog() {
    crate::test_home::run(
        "phone_test::approval_replaces_the_dialog",
        |dir| {
            let shown = unlock(dir, Phone::Approves(1), HANG, true);
            assert!(shown.contains("stopped"), "{shown}");
            assert!(shown.contains("to get \"a\""), "{shown}");
            assert!(
                shown.contains("only if it shows this phrase: "),
                "{shown}"
            );
        },
    );
}

#[test]
fn approval_works_without_a_dialog() {
    crate::test_home::run(
        "phone_test::approval_works_without_a_dialog",
        |dir| {
            unlock(dir, Phone::Approves(1), NO_SCREEN, true);
        },
    );
}

#[test]
fn cancelling_the_dialog_does_not_wait_for_the_phone() {
    crate::test_home::run(
        "phone_test::cancelling_the_dialog_does_not_wait_for_the_phone",
        |dir| {
            unlock(dir, Phone::Approves(1), CANCEL, false);
        },
    );
}

#[test]
fn denial_without_a_dialog_fails() {
    crate::test_home::run(
        "phone_test::denial_without_a_dialog_fails",
        |dir| {
            unlock(dir, Phone::Denies, NO_SCREEN, false);
        },
    );
}

#[test]
fn password_works_after_a_denial() {
    crate::test_home::run(
        "phone_test::password_works_after_a_denial",
        |dir| {
            unlock(dir, Phone::Denies, TYPE_PASSWORD, true);
        },
    );
}

#[test]
fn key_of_another_vault_is_refused() {
    crate::test_home::run(
        "phone_test::key_of_another_vault_is_refused",
        |dir| {
            unlock(dir, Phone::Approves(2), NO_SCREEN, false);
        },
    );
}

// returns what the dialog was told to show
#[tokio::main]
async fn unlock(
    dir: &std::path::Path,
    phone: Phone,
    getpin: &str,
    unlocks: bool,
) -> String {
    rbw::dirs::make_all().unwrap();

    let server = Shared::new(std::sync::Mutex::new(Server {
        phone,
        request: None,
        polls: 0,
    }));
    let listener =
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = axum::Router::new()
        .route("/api/auth-requests/", axum::routing::post(create))
        .route(
            "/api/auth-requests/{id}/response",
            axum::routing::get(response),
        )
        .with_state(server.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let pinentry = dir.join("pinentry");
    let shown = dir.join("shown");
    std::fs::write(
        &pinentry,
        format!(
            "#!/bin/sh\ntrap 'echo stopped >>\"{shown}\"; exit' TERM\n\
             echo OK\nwhile read -r line; do case $line in\n\
             GETPIN*) {getpin};;\n\
             *) printf '%s\\n' \"$line\" >>'{shown}'; echo OK;;\n\
             esac; done\n",
            shown = shown.display(),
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
    config.base_url = Some(format!("http://{address}"));
    config.pinentry = pinentry.to_str().unwrap().to_string();
    config.phone_unlock = true;
    config.save().unwrap();

    let mut password = rbw::locked::Vec::new();
    password.extend(PASSWORD.bytes());
    let identity = rbw::identity::Identity::new(
        EMAIL,
        &rbw::locked::Password::new(password),
        rbw::api::KdfType::Pbkdf2,
        5000,
        None,
        None,
    )
    .unwrap();
    let mut db = rbw::db::Db::new();
    db.kdf = Some(rbw::api::KdfType::Pbkdf2);
    db.iterations = Some(5000);
    db.protected_key = Some(encrypted(&identity.keys, &[1; 64]));
    db.protected_private_key = Some(encrypted(&keys(1), b"unused"));
    let name = config.server_name();
    db.save(&name, EMAIL).unwrap();
    let mut gate = crate::gate::Gate::default();
    gate.logged_in();
    gate.saw(&[]);
    gate.ensure(&keys(1), &rbw::dirs::gate_index_file(&name, EMAIL))
        .unwrap();

    let hour = std::time::Duration::from_secs(3600);
    let state =
        std::sync::Arc::new(tokio::sync::Mutex::new(crate::state::State {
            priv_key: None,
            org_keys: None,
            timeout: crate::timeout::Timeout::new().0,
            timeout_duration: hour,
            sync_timeout: crate::timeout::Timeout::new().0,
            sync_timeout_duration: hour,
            notifications_handler: crate::notifications::Handler::new(),
            gate: crate::gate::Gate::default(),
            ssh_approvals: vec![],
            last_environment: rbw::protocol::Environment::default(),
            #[cfg(feature = "clipboard")]
            clipboard: None,
        }));
    let res = crate::actions::unlock_state(
        state.clone(),
        &rbw::protocol::Environment::default(),
        None,
        Some("get \"a\""),
        None,
    )
    .await;
    assert_eq!(res.is_ok(), unlocks, "{res:?}");
    let state = state.lock().await;
    assert_eq!(
        state.priv_key.as_ref().map(|keys| keys.enc_key().to_vec()),
        unlocks.then(|| vec![1; 32])
    );
    std::fs::read_to_string(&shown).unwrap()
}

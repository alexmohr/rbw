use std::os::unix::fs::PermissionsExt as _;

pub const EMAIL: &str = "test@example.com";
const PASSWORD: &str = "hunter2";

// for a pinentry that waits for the user
pub const HANG: &str = "while :; do sleep 0.1; done";

pub fn keys(byte: u8) -> rbw::locked::Keys {
    let mut key = rbw::locked::Vec::new();
    key.extend(std::iter::repeat_n(byte, 64));
    rbw::locked::Keys::new(key)
}

fn encrypted(keys: &rbw::locked::Keys, plaintext: &[u8]) -> String {
    rbw::cipherstring::CipherString::encrypt_symmetric(keys, plaintext)
        .unwrap()
        .to_string()
}

// A locked agent whose vault key is `keys(1)`, with a pinentry that runs
// `getpin` in the shell to answer. $prompt is what it was told to ask for, and
// messages stay up until they are taken away.
pub fn vault(
    dir: &std::path::Path,
    mut config: rbw::config::Config,
    getpin: &str,
) -> std::sync::Arc<tokio::sync::Mutex<crate::state::State>> {
    rbw::dirs::make_all().unwrap();

    let pinentry = dir.join("pinentry");
    std::fs::write(
        &pinentry,
        format!(
            "#!/bin/sh\ntrap 'echo stopped >>\"{shown}\"; exit' TERM\n\
             echo OK\nwhile read -r line; do case $line in\n\
             GETPIN*) {getpin};;\n\
             CONFIRM*) {HANG};;\n\
             *) printf '%s\\n' \"$line\" >>'{shown}'\n\
             case $line in SETPROMPT*) prompt=${{line#* }};; esac\n\
             echo OK;;\n\
             esac; done\n",
            shown = dir.join("shown").display(),
        ),
    )
    .unwrap();
    std::fs::set_permissions(
        &pinentry,
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();

    config.email = Some(EMAIL.to_string());
    config.pinentry = pinentry.to_str().unwrap().to_string();
    config.save().unwrap();
    crate::test_home::assert_pinentry(&pinentry);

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
    }))
}

// what the pinentry was told to show
pub fn shown(dir: &std::path::Path) -> String {
    std::fs::read_to_string(dir.join("shown")).unwrap_or_default()
}

const CHILD: &str = "RBW_TEST_HOME";

// An sshd that can log in the user who runs the tests. The one of macos only
// starts a session as root, so there it has to be the one from homebrew.
pub fn sshd() -> Option<&'static str> {
    let paths = if cfg!(target_os = "macos") {
        ["/opt/homebrew/sbin/sshd", "/usr/local/sbin/sshd"]
    } else {
        ["/usr/sbin/sshd", "/usr/bin/sshd"]
    };
    paths
        .into_iter()
        .find(|sshd| std::path::Path::new(sshd).exists())
}

// The agent finds its files through the environment, which is shared by all
// tests, so this runs the test called `name` again in a process of its own
// with an empty home, where it calls `f`.
pub fn run(name: &str, f: impl FnOnce(&std::path::Path)) {
    if let Some(dir) = std::env::var_os(CHILD) {
        let dir = std::path::Path::new(&dir);
        f(dir);
        std::fs::write(dir.join("done"), "").unwrap();
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "--nocapture", name])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("HOME", dir.path())
        .env("TMPDIR", dir.path())
        .env("XDG_RUNTIME_DIR", dir.path())
        .env("RBW_PROFILE", "t")
        .env(CHILD, dir.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(dir.path().join("done").exists());
}

// Call this before anything can ask for a password: with the pinentry of a
// policy, whoever runs the tests would see a real dialog.
pub fn assert_pinentry(fake: &std::path::Path) {
    let config = rbw::config::Config::load().unwrap();
    assert_eq!(std::path::Path::new(&config.pinentry), fake);
}

#[test]
fn ignores_the_policy_of_this_computer() {
    run("test_home::ignores_the_policy_of_this_computer", |_| {
        assert_eq!(
            rbw::policy::Policy::load().unwrap(),
            rbw::policy::Policy::default()
        );
    });
}

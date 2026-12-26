const CHILD: &str = "RBW_TEST_HOME";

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

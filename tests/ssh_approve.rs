// Runs the real programs, with logins to an sshd that is started by ssh.

use hmac::Mac as _;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};

#[path = "../src/bin/rbw-agent/test_home.rs"]
mod test_home;

const EMAIL: &str = "test@example.com";
const PASSWORD: &str = "hunter2";
const RBW: &str = env!("CARGO_BIN_EXE_rbw");

struct Setup {
    dir: std::path::PathBuf,
    agent: std::process::Child,
    fingerprint: String,
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = self.agent.kill();
        let _ = self.agent.wait();
    }
}

impl Setup {
    fn command(&self, program: &str) -> std::process::Command {
        let mut command = std::process::Command::new(program);
        command
            .env("DIR", &self.dir)
            .env("SSH_AUTH_SOCK", rbw::dirs::ssh_agent_socket_file());
        command
    }

    fn rbw(&self, args: &[&str]) -> std::process::Output {
        self.command(RBW).args(args).output().unwrap()
    }

    // args for the script are those of ssh, after the name of the server
    fn approve(&self, args: &[&str], script: &str) -> std::process::Command {
        let mut command = self.command(RBW);
        command
            .arg("ssh-approve")
            .args(args)
            .args(["--", "sh", "-c", script]);
        command
    }

    fn login(&self, args: &str) -> bool {
        self.command("sh")
            .args(["-c", &format!("$DIR/login {args}")])
            .output()
            .unwrap()
            .status
            .success()
    }

    fn asked(&self) -> usize {
        std::fs::read_to_string(self.dir.join("prompts"))
            .map_or(0, |prompts| prompts.lines().count())
    }

    fn last_prompt(&self) -> String {
        let prompts =
            std::fs::read_to_string(self.dir.join("prompts")).unwrap();
        prompts.lines().last().unwrap().to_string()
    }

    fn accept(&self, accept: bool) {
        let answer = if accept {
            format!("D {PASSWORD}\nOK")
        } else {
            "ERR 83886179 cancelled".to_string()
        };
        std::fs::write(self.dir.join("answer"), answer).unwrap();
    }

    fn wait_for(&self, file: &str) {
        for _ in 0..200 {
            if self.dir.join(file).exists() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        panic!("{file} did not appear");
    }

    fn has(&self, file: &str) -> bool {
        self.dir.join(file).exists()
    }
}

fn ok(output: &std::process::Output) {
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn script(file: &std::path::Path, content: &str) {
    std::fs::write(file, content).unwrap();
    std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o700))
        .unwrap();
}

fn keygen(file: &std::path::Path, kind: &str) -> String {
    ok(&std::process::Command::new("ssh-keygen")
        // the default size depends on the version of openssh
        .args(if kind == "ecdsa" {
            &["-b", "256"][..]
        } else {
            &[]
        })
        .args(["-q", "-t", kind, "-N", "", "-f"])
        .arg(file)
        .output()
        .unwrap());
    std::fs::read_to_string(file.with_extension("pub"))
        .unwrap()
        .parse::<ssh_agent_lib::ssh_key::PublicKey>()
        .unwrap()
        .fingerprint(ssh_agent_lib::ssh_key::HashAlg::Sha256)
        .to_string()
}

// `$DIR/login SERVER OPTIONS...` logs in to "one", which has the listed
// machines "server" and "other" and an unlisted one as its host keys, or to
// "two", which is the listed machine "second", or to "certificate"
fn write_servers(dir: &std::path::Path, sshd: &str) -> String {
    let mut hosts = vec![];
    for (server, keys) in [
        (
            "one",
            &[("ed25519", "server"), ("ecdsa", "other"), ("rsa", "")][..],
        ),
        ("two", &[("ed25519", "second")]),
        ("certificate", &[("ed25519", "certified")]),
    ] {
        let mut config = format!(
            "AuthorizedKeysFile {}\nStrictModes no\nUsePAM no\n\
             PermitRootLogin yes\nPidFile none\n",
            dir.join("laptop.pub").display()
        );
        for (kind, name) in keys {
            let key = dir.join(format!("{server}_{kind}"));
            let fingerprint = keygen(&key, kind);
            config = format!("{config}HostKey {}\n", key.display());
            if server == "certificate" {
                ok(&std::process::Command::new("ssh-keygen")
                    .args(["-q", "-h", "-I", "server", "-s"])
                    .args([&key, &key.with_extension("pub")])
                    .output()
                    .unwrap());
                config = format!(
                    "{config}HostCertificate {}-cert.pub\n",
                    key.display()
                );
            }
            if !name.is_empty() {
                hosts.push(format!("{name}={fingerprint}"));
            }
        }
        std::fs::write(dir.join(server), config).unwrap();
    }
    script(
        &dir.join("login"),
        &format!(
            "#!/bin/sh\nserver=$1; shift\n\
             exec ssh -F none -T -i '{dir}/laptop.pub' \
             -o ProxyCommand='{sshd} -i -f {dir}/'$server \
             -o IdentitiesOnly=yes -o BatchMode=yes \
             -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
             -o LogLevel=ERROR \"$@\" server ${{REMOTE:-true}}\n",
            dir = dir.display()
        ),
    );
    hosts.join(",")
}

// what a sync leaves behind, and the record that the agent makes of it
fn write_vault(dir: &std::path::Path, lock_timeout: u64) -> String {
    let mut key = rbw::locked::Vec::new();
    key.extend(std::iter::repeat_n(1, 64));
    let keys = rbw::locked::Keys::new(key);
    let mut password = rbw::locked::Vec::new();
    password.extend(PASSWORD.bytes());
    let password_keys = rbw::identity::Identity::new(
        EMAIL,
        &rbw::locked::Password::new(password),
        rbw::api::KdfType::Pbkdf2,
        5000,
        None,
        None,
    )
    .unwrap()
    .keys;
    let encrypt = |keys, plaintext: &[u8]| {
        rbw::cipherstring::CipherString::encrypt_symmetric(keys, plaintext)
            .unwrap()
            .to_string()
    };

    let mut config = rbw::config::Config::new();
    config.email = Some(EMAIL.to_string());
    config.base_url = Some("http://127.0.0.1:1".to_string());
    config.pinentry = dir.join("pinentry").to_str().unwrap().to_string();
    config.lock_timeout = lock_timeout;
    config.save().unwrap();
    let server = rbw::config::Config::load().unwrap().server_name();

    let laptop = dir.join("laptop");
    let fingerprint = keygen(&laptop, "ed25519");
    let private = std::fs::read(&laptop).unwrap();
    let public = std::fs::read(laptop.with_extension("pub")).unwrap();
    std::fs::remove_file(&laptop).unwrap();
    let [name, private_key, public_key] =
        [&b"laptop"[..], &private, public.trim_ascii()]
            .map(|plaintext| encrypt(&keys, plaintext));

    let items: serde_json::Map<_, _> = [&name, &private_key, &public_key]
        .into_iter()
        .map(|value| {
            let value = rbw::cipherstring::CipherString::new(value).unwrap();
            (
                rbw::base64::encode(value.digest()),
                serde_json::json!({"entry": "laptop", "class": "Silent"}),
            )
        })
        .collect();
    let payload = serde_json::json!(
        {"items": items, "names": {}, "reprompt": []}
    )
    .to_string();
    let mut mac_key = [0; 32];
    hkdf::Hkdf::<sha2::Sha256>::from_prk(keys.mac_key())
        .unwrap()
        .expand(b"rbw-agent gate index v1", &mut mac_key)
        .unwrap();
    let mut mac =
        hmac::Hmac::<sha2::Sha256>::new_from_slice(&mac_key).unwrap();
    mac.update(payload.as_bytes());
    let mac = rbw::base64::encode(mac.finalize().into_bytes());

    let mut db = rbw::db::Db::new();
    db.kdf = Some(rbw::api::KdfType::Pbkdf2);
    db.iterations = Some(5000);
    db.protected_key = Some(encrypt(&password_keys, &[1; 64]));
    db.protected_private_key = Some(encrypt(&keys, b"unused"));
    db.entries = vec![rbw::db::Entry {
        id: "laptop".to_string(),
        org_id: None,
        folder: None,
        folder_id: None,
        name,
        data: rbw::db::EntryData::SshKey {
            private_key: Some(private_key),
            public_key: Some(public_key),
            fingerprint: None,
        },
        fields: vec![],
        notes: None,
        history: vec![],
        key: None,
        master_password_reprompt: rbw::api::CipherRepromptType::None,
    }];
    db.save(&server, EMAIL).unwrap();
    std::fs::write(
        rbw::dirs::gate_index_file(&server, EMAIL),
        serde_json::json!({"payload": payload, "mac": mac}).to_string(),
    )
    .unwrap();
    fingerprint
}

// None without an sshd
fn setup(dir: &std::path::Path, lock_timeout: u64) -> Option<Setup> {
    let Some(sshd) = test_home::sshd() else {
        eprintln!("skipped: there is no usable sshd");
        return None;
    };
    assert!(rbw::dirs::socket_file().starts_with(dir));
    assert!(rbw::dirs::config_file().starts_with(dir));
    rbw::dirs::make_all().unwrap();
    script(
        &dir.join("pinentry"),
        &format!(
            "#!/bin/sh\necho OK\nwhile read -r line; do [ ${{#line}} -le 1000 ] || exit 1; case $line in\n\
             GETPIN*) cat '{dir}/answer'; echo;;\n\
             SETDESC*) printf '%s\\n' \"$line\" >> '{dir}/prompts'; echo OK;;\n\
             *) echo OK;;\nesac; done\n",
            dir = dir.display()
        ),
    );
    let fingerprint = write_vault(dir, lock_timeout);
    let hosts = write_servers(dir, sshd);
    test_home::assert_pinentry(&dir.join("pinentry"));

    let agent = std::process::Command::new(env!("CARGO_BIN_EXE_rbw-agent"))
        .arg("--no-daemonize")
        .spawn()
        .unwrap();
    let setup = Setup {
        dir: dir.to_path_buf(),
        agent,
        fingerprint,
    };
    for _ in 0..200 {
        if rbw::dirs::ssh_agent_socket_file().exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    setup.accept(true);
    ok(&setup.rbw(&["config", "set", "ssh_hosts", &hosts]));
    ok(&setup.rbw(&["config", "set", "ssh_confirm_logins", "true"]));
    Some(setup)
}

#[test]
fn asks_once_for_a_whole_command() {
    test_home::run("asks_once_for_a_whole_command", |dir| {
        let Some(setup) = setup(dir, 3600) else {
            return;
        };
        let both = ["--host", "server", "--host", "second"];

        // logins by a child and by a grandchild
        let asked = setup.asked();
        let logins = "for i in 1 2 3; do $DIR/login one || exit 1; \
                      (sh -c '$DIR/login two; exit $?') || exit 1; done";
        ok(&setup.approve(&both, logins).output().unwrap());
        assert_eq!(setup.asked(), asked + 1);
        let prompt = setup.last_prompt();
        assert!(
            prompt.contains(
                "log in to \"second\", \"server\" without asking again \
                 while this runs: sh -c 'for i in"
            ),
            "{prompt}"
        );
        assert!(prompt.contains("1h"), "{prompt}");

        // also when it has to unlock the agent first
        ok(&setup.rbw(&["lock"]));
        ok(&setup.approve(&both, logins).output().unwrap());
        assert_eq!(setup.asked(), asked + 2);

        // over when the command is, also for what it left running
        setup.accept(false);
        assert!(!setup.login("one"));
        assert_eq!(setup.asked(), asked + 3);
        setup.accept(true);
        let leave = "(until [ -e $DIR/go ]; do sleep 0.1; done; \
                     $DIR/login one && touch $DIR/in; touch $DIR/tried) \
                     >/dev/null 2>&1 &";
        ok(&setup.approve(&both, leave).output().unwrap());
        setup.accept(false);
        std::fs::write(dir.join("go"), "").unwrap();
        setup.wait_for("tried");
        assert!(!setup.has("in"));
        assert_eq!(setup.asked(), asked + 5);
    });
}

// recognized by the binding alone
const UNBOUND: &str = "one -o HostKeyAlgorithms=ssh-ed25519 \
                       -o PubkeyAuthentication=unbound";
// not recognized
const CERTIFICATE: &str = "certificate";
const OTHER: &str = "one -o HostKeyAlgorithms=ecdsa-sha2-nistp256";
const UNLISTED: &str = "one -o HostKeyAlgorithms=rsa-sha2-512";
const ED25519: &str = "one -o HostKeyAlgorithms=ssh-ed25519";

#[test]
fn covers_nothing_else() {
    test_home::run("covers_nothing_else", |dir| {
        let Some(setup) = setup(dir, 3600) else {
            return;
        };
        let args = ["--host", "server"];

        for (login, covered) in [
            (ED25519, true),
            (UNBOUND, true),
            (CERTIFICATE, false),
            (OTHER, false),
            (UNLISTED, false),
        ] {
            setup.accept(true);
            let asked = setup.asked();
            // only the first prompt is answered
            let script = format!(
                "echo 'ERR 83886179 cancelled' > $DIR/answer; \
                 $DIR/login {login}"
            );
            let output = setup.approve(&args, &script).output().unwrap();
            assert_eq!(output.status.success(), covered, "{login}");
            let expected = asked + 1 + usize::from(!covered);
            assert_eq!(setup.asked(), expected, "{login}");
        }

        // a process outside asks while the approval is there
        setup.accept(true);
        let mut wrapper = setup
            .approve(
                &args,
                "touch $DIR/ready; until [ -e $DIR/go ]; do sleep 0.1; done",
            )
            .spawn()
            .unwrap();
        setup.wait_for("ready");
        setup.accept(false);
        for login in [ED25519, UNBOUND] {
            let asked = setup.asked();
            assert!(!setup.login(login));
            assert_eq!(setup.asked(), asked + 1);
        }
        std::fs::write(dir.join("go"), "").unwrap();
        assert!(wrapper.wait().unwrap().success());

        // so does the machine that an agent is forwarded to
        setup.accept(true);
        let asked = setup.asked();
        let forward = format!(
            "echo 'ERR 83886179 cancelled' > $DIR/answer; \
             REMOTE=\"$DIR/login {ED25519}\" $DIR/login {ED25519} -A"
        );
        let output = setup.approve(&args, &forward).output().unwrap();
        assert!(!output.status.success());
        assert_eq!(setup.asked(), asked + 2);

        // and a key that always asks
        setup.accept(true);
        ok(&setup.rbw(&[
            "config",
            "set",
            "ssh_confirm_keys",
            &setup.fingerprint,
        ]));
        let asked = setup.asked();
        let login = format!("$DIR/login {ED25519}");
        ok(&setup.approve(&args, &login).output().unwrap());
        assert_eq!(setup.asked(), asked + 2);
        assert!(setup.last_prompt().contains("the ssh key \"laptop\""));
    });
}

#[test]
fn covers_only_the_approved_user() {
    test_home::run("covers_only_the_approved_user", |dir| {
        let Some(setup) = setup(dir, 3600) else {
            return;
        };
        let id = setup.command("id").arg("-un").output().unwrap();
        let me = String::from_utf8(id.stdout).unwrap().trim().to_string();

        // sshd ignores what follows the colon, so this would get in
        let styled = format!("{me}:x");
        for (approved, user, covered) in [
            (me.as_str(), me.as_str(), true),
            (&me, &styled, false),
            ("somebody", &me, false),
        ] {
            setup.accept(true);
            let asked = setup.asked();
            let script = format!(
                "echo 'ERR 83886179 cancelled' > $DIR/answer; \
                 $DIR/login {ED25519} -l {user}"
            );
            let host = format!("{approved}@server");
            let output =
                setup.approve(&["--host", &host], &script).output().unwrap();
            assert_eq!(output.status.success(), covered, "{user}");
            let expected = asked + 1 + usize::from(!covered);
            assert_eq!(setup.asked(), expected, "{user}");
        }

        setup.accept(true);
        let asked = setup.asked();
        for host in ["root@unknown", "root:x@server"] {
            let output =
                setup.approve(&["--host", host], "true").output().unwrap();
            assert_eq!(output.status.code(), Some(1), "{host}");
        }
        assert_eq!(setup.asked(), asked);
    });
}

#[test]
fn changes_one_machine_in_the_list() {
    test_home::run("changes_one_machine_in_the_list", |dir| {
        let Some(setup) = setup(dir, 3600) else {
            return;
        };
        let list = || {
            let output = setup.rbw(&["config", "show"]);
            ok(&output);
            let config: serde_json::Value =
                serde_json::from_slice(&output.stdout).unwrap();
            let hosts = config["ssh_hosts"].as_array().unwrap().clone();
            hosts
                .iter()
                .map(|host| host.as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        };
        let before = list();
        let key = format!("SHA256:{}A", "B".repeat(42));
        let add = ["ssh-hosts", "add", "--exempt", "me@new", "--key", &key];

        setup.accept(false);
        assert!(!setup.rbw(&add).status.success());
        assert_eq!(list(), before);

        setup.accept(true);
        ok(&setup.rbw(&add));
        let entry = format!("exempt:me@new={key}");
        assert!(setup.last_prompt().contains(&entry));
        assert_eq!(list(), [&before[..], &[entry]].concat());

        let asked = setup.asked();
        assert!(!setup.rbw(&["ssh-hosts", "remove", "x"]).status.success());
        assert_eq!(setup.asked(), asked);
        ok(&setup.rbw(&["ssh-hosts", "remove", "new"]));
        assert_eq!(list(), before);

        // ssh takes the home of the user from the system, not from HOME
        let bin = dir.join("bin");
        std::fs::create_dir(&bin).unwrap();
        let path = std::env::var("PATH").unwrap();
        script(
            &bin.join("ssh"),
            &format!(
                "#!/bin/sh\nPATH='{path}'\n\
                 exec ssh -F '{}/ssh_config' \"$@\"\n",
                dir.display()
            ),
        );
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let known = dir.join("known_hosts");
        std::fs::write(
            dir.join("ssh_config"),
            format!(
                "Host new\nHostName 127.0.0.1\nPort {port}\n\
                 UserKnownHostsFile {}\n",
                known.display()
            ),
        )
        .unwrap();
        let sshd = test_home::sshd().unwrap();
        let new = keygen(&dir.join("new"), "ed25519");
        let mut server = std::process::Command::new(sshd)
            .args(["-D", "-f", "/dev/null", "-h"])
            .arg(dir.join("new"))
            .args(["-o", "PidFile=none", "-o"])
            .arg(format!("ListenAddress=127.0.0.1:{port}"))
            .spawn()
            .unwrap();
        for _ in 0..200 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let scan = |key: &str| {
            let public =
                std::fs::read_to_string(dir.join(key).with_extension("pub"))
                    .unwrap();
            std::fs::write(&known, format!("[127.0.0.1]:{port} {public}"))
                .unwrap();
            setup
                .command(RBW)
                .args(["ssh-hosts", "add", "new"])
                .env("PATH", format!("{}:{path}", bin.display()))
                .output()
                .unwrap()
        };
        let asked = setup.asked();
        // another key than the one of the server
        let different = scan("two_ed25519");
        let refused = setup.asked() == asked;
        let same = scan("new");
        server.kill().unwrap();
        server.wait().unwrap();
        assert!(!different.status.success());
        assert!(refused);
        ok(&same);
        let shown = String::from_utf8_lossy(&same.stdout);
        assert!(shown.contains("the same as in known_hosts"), "{shown}");
        assert_eq!(list(), [&before[..], &[format!("new={new}")]].concat());
    });
}

#[test]
fn runs_nothing_when_refused() {
    test_home::run("runs_nothing_when_refused", |dir| {
        let Some(setup) = setup(dir, 3600) else {
            return;
        };
        let run = "touch $DIR/ran";
        let approve = |name: &str| {
            setup.approve(&["--host", name], run).output().unwrap()
        };

        setup.accept(false);
        let asked = setup.asked();
        assert_eq!(approve("server").status.code(), Some(1));
        assert_eq!(setup.asked(), asked + 1);

        setup.accept(true);
        let output = approve("unknown");
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr)
            .contains("unknown is not in ssh_hosts"));
        assert_eq!(setup.asked(), asked + 1);
        assert!(!setup.has("ran"));

        // nothing asks while it is turned off, and this doesn't either
        ok(&setup.rbw(&["config", "unset", "ssh_confirm_logins"]));
        let asked = setup.asked();
        ok(&approve("server"));
        assert!(setup.has("ran"));
        assert_eq!(setup.asked(), asked);
    });
}

#[test]
fn passes_everything_through() {
    use std::io::{Read as _, Write as _};

    test_home::run("passes_everything_through", |dir| {
        let Some(setup) = setup(dir, 3600) else {
            return;
        };
        let args = ["--host", "server"];

        let mut wrapper = setup
            .approve(&args, "cat; echo problem >&2; exit 7")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        wrapper.stdin.take().unwrap().write_all(b"input").unwrap();
        let output = wrapper.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(7));
        assert_eq!(output.stdout, b"input");
        assert_eq!(output.stderr, b"problem\n");

        // once to the wrapper alone, and once to both like from a terminal
        for (group, trap, code, signal) in [
            (false, "trap 'exit 9' TERM", Some(9), None),
            (true, "trap 'exit 9' TERM", Some(9), None),
            (false, "", None, Some(15)),
            (true, "", None, Some(15)),
        ] {
            let mut wrapper = setup
                .approve(
                    &args,
                    &format!("{trap}\necho x; while :; do sleep 0.1; done"),
                )
                .stdout(std::process::Stdio::piped())
                .process_group(0)
                .spawn()
                .unwrap();
            let mut ready = [0];
            wrapper
                .stdout
                .as_mut()
                .unwrap()
                .read_exact(&mut ready)
                .unwrap();
            let pid = rustix::process::Pid::from_child(&wrapper);
            let term = rustix::process::Signal::TERM;
            if group {
                rustix::process::kill_process_group(pid, term).unwrap();
            } else {
                rustix::process::kill_process(pid, term).unwrap();
            }
            let status = wrapper.wait().unwrap();
            assert_eq!(status.code(), code);
            assert_eq!(status.signal(), signal);
        }

        let mut missing = setup.command(RBW);
        missing.args(["ssh-approve", "--host", "server", "--", "/missing"]);
        assert_eq!(missing.output().unwrap().status.code(), Some(1));
    });
}

#[test]
fn outlives_only_the_lock_timeout() {
    test_home::run("outlives_only_the_lock_timeout", |dir| {
        let Some(setup) = setup(dir, 2) else { return };
        let args = ["--host", "server"];
        let login = "$DIR/login one";
        let locked = || !setup.rbw(&["unlocked"]).status.success();

        let asked = setup.asked();
        ok(&setup
            .approve(&args, &format!("sleep 5; {login}"))
            .output()
            .unwrap());
        assert_eq!(setup.asked(), asked + 1);
        // the timeout starts again
        assert!(!locked());
        std::thread::sleep(std::time::Duration::from_secs(5));
        assert!(locked());

        // a limit ends it, and then the agent locks as always
        let asked = setup.asked();
        let args = ["--host", "server", "--max-time", "2"];
        let late = format!(
            "{login} || exit 8; echo 'ERR 83886179 cancelled' > $DIR/answer; \
             sleep 7; {RBW} unlocked 2>/dev/null && exit 8; {login} || exit 9"
        );
        let output = setup.approve(&args, &late).output().unwrap();
        assert_eq!(output.status.code(), Some(9));
        assert_eq!(setup.asked(), asked + 2);
    });
}

#[test]
fn locking_ends_it() {
    test_home::run("locking_ends_it", |dir| {
        let Some(setup) = setup(dir, 3600) else {
            return;
        };
        let asked = setup.asked();
        let lock = format!(
            "$DIR/login one || exit 8; {RBW} lock; {RBW} unlock; \
             echo 'ERR 83886179 cancelled' > $DIR/answer; \
             $DIR/login one || exit 9"
        );
        let output = setup
            .approve(&["--host", "server"], &lock)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(9));
        // the approval, the unlock and the login
        assert_eq!(setup.asked(), asked + 3);
    });
}

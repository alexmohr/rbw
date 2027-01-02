// Finds the host keys of a machine, for `rbw ssh-hosts add`.

use anyhow::Context as _;
use rbw::ssh_host::SshHost;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Known {
    Same,
    New,
    Different,
}

#[derive(Debug)]
pub struct HostKey {
    pub fingerprint: String,
    pub kind: String,
    // compared to known_hosts, which the user can write to. it proves nothing
    pub known: Known,
}

// what ssh would connect to
#[derive(Debug, Default)]
struct Target {
    hostname: String,
    port: String,
    alias: Option<String>,
    proxy: bool,
    known_hosts: Vec<String>,
}

impl Target {
    fn parse(config: &str) -> Self {
        let mut target = Self::default();
        for line in config.lines() {
            let (key, value) = line.split_once(' ').unwrap_or((line, ""));
            match key {
                "hostname" => target.hostname = value.to_string(),
                "port" => target.port = value.to_string(),
                "hostkeyalias" => target.alias = Some(value.to_string()),
                "proxyjump" | "proxycommand" => {
                    target.proxy |= value != "none";
                }
                "userknownhostsfile" | "globalknownhostsfile" => target
                    .known_hosts
                    .extend(value.split(' ').map(str::to_string)),
                _ => {}
            }
        }
        target
    }

    // the name that ssh looks for in known_hosts
    fn known_as(&self) -> String {
        match &self.alias {
            Some(alias) => alias.clone(),
            None if self.port == "22" => self.hostname.clone(),
            None => format!("[{}]:{}", self.hostname, self.port),
        }
    }
}

fn output(command: &mut std::process::Command) -> anyhow::Result<String> {
    let program = command.get_program().to_string_lossy().to_string();
    let output = command
        .stdin(std::process::Stdio::null())
        .output()
        .with_context(|| format!("failed to run {program}"))?;
    if !output.status.success() {
        return Err(anyhow::anyhow!(
            "{program} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

// the type and the key of each line of ssh-keyscan or known_hosts. lines
// with a marker, such as @cert-authority, are not host keys
fn host_keys(lines: &str) -> Vec<(&str, &str)> {
    lines
        .lines()
        .filter(|line| !line.starts_with(['#', '@']))
        .filter_map(|line| {
            let mut fields = line.split_whitespace().skip(1);
            Some((fields.next()?, fields.next()?))
        })
        .collect()
}

fn compare(known: &str, (kind, key): (&str, &str)) -> Known {
    let mut same_kind = host_keys(known)
        .into_iter()
        .filter(|(known_kind, _)| *known_kind == kind)
        .peekable();
    if same_kind.peek().is_none() {
        Known::New
    } else if same_kind.any(|(_, known_key)| known_key == key) {
        Known::Same
    } else {
        Known::Different
    }
}

// Some versions of ssh print these paths the way they are in the config. A
// path that is not found because of that must not look like a machine that
// is not in known_hosts: a changed host key would then pass as a new one.
fn known_hosts_file(
    file: &str,
    home: Option<&std::path::Path>,
) -> anyhow::Result<std::path::PathBuf> {
    let unreadable = || {
        anyhow::anyhow!(
            "can't tell which file ssh means by {file}, to compare the \
             host keys with it. Pass the fingerprints with --key instead"
        )
    };
    let path = if file == "~" {
        home.ok_or_else(unreadable)?.to_path_buf()
    } else if let Some(rest) = file.strip_prefix("~/") {
        home.ok_or_else(unreadable)?.join(rest)
    } else {
        std::path::PathBuf::from(file)
    };
    // ~user, or a token such as %d that ssh did not fill in. a real file of
    // such a name is what ssh meant
    if (file.starts_with('~') && path.as_os_str() == file
        || file.contains('%'))
        && !path.exists()
    {
        return Err(unreadable());
    }
    Ok(path)
}

/// Asks the machine that `ssh` connects to with this argument for its keys.
pub fn scan(
    machine: &str,
    ssh_options: &[&str],
) -> anyhow::Result<Vec<HostKey>> {
    let config = output(
        std::process::Command::new("ssh")
            .args(ssh_options)
            .args(["-G", "--", machine]),
    )?;
    let target = Target::parse(&config);
    if target.proxy {
        return Err(anyhow::anyhow!(
            "ssh reaches {machine} through another program or machine, which \
             ssh-keyscan can't do. Run this on {machine} and pass the \
             fingerprints with --key: {SHOW_KEYS}"
        ));
    }
    let scanned = output(std::process::Command::new("ssh-keyscan").args([
        "-p",
        &target.port,
        "--",
        &target.hostname,
    ]))?;
    let known_as = target.known_as();
    let known_hosts = target
        .known_hosts
        .iter()
        .map(|file| known_hosts_file(file, std::env::home_dir().as_deref()))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let known: String = known_hosts
        .iter()
        .filter(|file| file.exists())
        // this fails if there is no entry
        .filter_map(|file| {
            output(
                std::process::Command::new("ssh-keygen")
                    .args(["-F", &known_as, "-f"])
                    .arg(file),
            )
            .ok()
        })
        .collect();

    let keys = host_keys(&scanned)
        .into_iter()
        .map(|(kind, key)| {
            let public_key = ssh_agent_lib::ssh_key::PublicKey::from_openssh(
                &format!("{kind} {key}"),
            )
            .with_context(|| {
                format!("{machine} sent a host key that can't be read")
            })?;
            Ok(HostKey {
                fingerprint: public_key
                    .fingerprint(ssh_agent_lib::ssh_key::HashAlg::Sha256)
                    .to_string(),
                kind: kind.to_string(),
                known: compare(&known, (kind, key)),
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    if keys.is_empty() {
        return Err(anyhow::anyhow!(
            "{} sent no host key on port {}",
            target.hostname,
            target.port
        ));
    }
    Ok(keys)
}

pub const SHOW_KEYS: &str = "for key in /etc/ssh/ssh_host_*_key.pub; do \
                             ssh-keygen -lf \"$key\"; done";

/// Adds entries, or changes whether they are exempt if they are there.
pub fn add(hosts: &mut Vec<SshHost>, new: Vec<SshHost>) {
    for host in new {
        let same = hosts.iter_mut().find(|old| {
            old.name == host.name
                && old.user == host.user
                && old.fingerprint == host.fingerprint
        });
        match same {
            Some(old) => *old = host,
            None => hosts.push(host),
        }
    }
}

/// Removes the entries of a machine, or only those for one user.
pub fn remove(
    hosts: &mut Vec<SshHost>,
    user: Option<&str>,
    name: &str,
) -> bool {
    let before = hosts.len();
    hosts.retain(|host| {
        host.name != name || (user.is_some() && host.user.as_deref() != user)
    });
    hosts.len() != before
}

#[cfg(test)]
mod test {
    use super::*;

    fn hosts(machines: &[&str]) -> Vec<SshHost> {
        machines
            .iter()
            .map(|machine| {
                let (machine, key) = machine.split_once('=').unwrap();
                format!("{machine}=SHA256:{}A", key.repeat(42))
                    .parse()
                    .unwrap()
            })
            .collect()
    }

    #[test]
    fn changes_only_what_was_named() {
        let mut list = hosts(&["server=A", "root@server=A", "lab=B"]);
        add(&mut list, hosts(&["exempt:server=A", "server=C"]));
        assert_eq!(
            list,
            hosts(&["exempt:server=A", "root@server=A", "lab=B", "server=C"])
        );
        assert!(!remove(&mut list, Some("backup"), "server"));
        assert!(!remove(&mut list, None, "serve"));
        assert!(remove(&mut list, Some("root"), "server"));
        assert_eq!(list, hosts(&["exempt:server=A", "lab=B", "server=C"]));
        add(&mut list, hosts(&["root@server=A"]));
        assert!(remove(&mut list, None, "server"));
        assert_eq!(list, hosts(&["lab=B"]));
    }

    #[test]
    fn finds_known_hosts_files_that_ssh_did_not_expand() {
        let home = std::path::Path::new("/home/me");
        let file = |file| known_hosts_file(file, Some(home)).unwrap();
        assert_eq!(file("~/.ssh/known_hosts"), home.join(".ssh/known_hosts"));
        assert_eq!(
            file("/etc/ssh/ssh_known_hosts"),
            std::path::Path::new("/etc/ssh/ssh_known_hosts")
        );
        assert!(known_hosts_file("~/.ssh/known_hosts", None).is_err());
        assert!(known_hosts_file("~other/known_hosts", Some(home)).is_err());
        assert!(known_hosts_file("%d/.ssh/known_hosts", Some(home)).is_err());
        assert!(known_hosts_file("~/.ssh/%h", Some(home)).is_err());
    }

    #[test]
    fn scans_an_sshd() {
        let Some(sshd) = ["/usr/sbin/sshd", "/usr/bin/sshd"]
            .into_iter()
            .find(|sshd| std::path::Path::new(sshd).exists())
        else {
            eprintln!("skipped: there is no sshd");
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str| dir.path().join(name).display().to_string();
        let mut sshd_config = "PidFile none\nStrictModes no\n".to_string();
        let mut expected = vec![];
        let mut public = vec![];
        for (name, kind) in [
            ("ed25519", "ed25519"),
            ("ecdsa", "ecdsa"),
            ("rsa", "rsa"),
            ("other", "ecdsa"),
        ] {
            let key = file(name);
            output(
                std::process::Command::new("ssh-keygen")
                    .args(["-q", "-t", kind, "-N", "", "-f", &key]),
            )
            .unwrap();
            public
                .push(std::fs::read_to_string(format!("{key}.pub")).unwrap());
            if name == "other" {
                continue;
            }
            sshd_config = format!("{sshd_config}HostKey {key}\n");
            let shown = output(
                std::process::Command::new("ssh-keygen").args(["-lf", &key]),
            )
            .unwrap();
            expected
                .push(shown.split(' ').nth(1).unwrap().trim().to_string());
        }
        std::fs::write(file("sshd_config"), sshd_config).unwrap();

        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut server = std::process::Command::new(sshd)
            .args(["-D", "-f", &file("sshd_config"), "-o"])
            .arg(format!("ListenAddress=127.0.0.1:{port}"))
            .spawn()
            .unwrap();
        for _ in 0..200 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }

        // the first key is known, the second is another one, and the third
        // is not there
        let known = file("known_hosts");
        std::fs::write(
            &known,
            format!(
                "[127.0.0.1]:{port} {}[127.0.0.1]:{port} {}",
                public[0], public[3]
            ),
        )
        .unwrap();
        output(
            std::process::Command::new("ssh-keygen")
                .args(["-q", "-H", "-f", &known]),
        )
        .unwrap();
        let config = file("ssh_config");
        std::fs::write(
            &config,
            format!(
                "Host server\nHostName 127.0.0.1\nPort {port}\n\
                 UserKnownHostsFile {known}\n\
                 Host behind\nProxyJump server\n"
            ),
        )
        .unwrap();
        let scanned = scan("root@server", &["-F", &config]);
        let behind = scan("behind", &["-F", &config]);
        server.kill().unwrap();
        server.wait().unwrap();
        let closed = scan("server", &["-F", &config]);

        let mut scanned = scanned.unwrap();
        scanned.sort_by_key(|key| {
            expected.iter().position(|other| *other == key.fingerprint)
        });
        let found: Vec<_> = scanned
            .iter()
            .map(|key| (key.fingerprint.as_str(), key.known))
            .collect();
        assert_eq!(
            found,
            [
                (expected[0].as_str(), Known::Same),
                (expected[1].as_str(), Known::Different),
                (expected[2].as_str(), Known::New),
            ]
        );
        assert!(behind.unwrap_err().to_string().contains("--key"));
        closed.unwrap_err();
    }

    #[test]
    fn looks_for_the_name_that_ssh_uses() {
        for (config, name) in [
            ("hostname server\nport 22", "server"),
            ("hostname server\nport 2222", "[server]:2222"),
            ("hostname 10.0.0.1\nport 2222\nhostkeyalias lab", "lab"),
        ] {
            assert_eq!(Target::parse(config).known_as(), name);
        }
        assert!(Target::parse("proxyjump lab").proxy);
        assert!(!Target::parse("proxycommand none").proxy);
    }
}

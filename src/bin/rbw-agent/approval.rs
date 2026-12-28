// An answer that covers the ssh logins of one command, see `rbw ssh-approve`.

// more than this is a loop
const MAX_DEPTH: usize = 64;

pub struct Approval {
    // the wrapper, which waits for the command
    pub wrapper: crate::sock::Peer,
    // held for as long as the wrapper is connected. while it is, its pid
    // can't be used by something else
    pub connected: std::sync::Weak<()>,
    pub start: std::time::SystemTime,
    pub limit: std::time::Duration,
    // `[user@]name`, with names from ssh_hosts
    pub hosts: Vec<String>,
}

impl Approval {
    pub fn is_active(&self) -> bool {
        self.connected.strong_count() > 0
            && self
                .start
                .elapsed()
                .is_ok_and(|elapsed| elapsed < self.limit)
    }

    // the user has to be exactly the one that was approved. another way to
    // write it, such as `user:x`, asks
    fn names(&self, name: &str, user: Option<&str>) -> bool {
        self.hosts.iter().any(|host| {
            rbw::ssh_host::split_user(host).is_ok_and(|(only, host)| {
                host == name && (only.is_none() || only == user)
            })
        })
    }

    pub fn covers(
        &self,
        peer: crate::sock::Peer,
        login: &crate::ssh_agent::Login,
        hosts: &[rbw::ssh_host::SshHost],
    ) -> bool {
        login
            .host_key
            .as_ref()
            .and_then(|host_key| rbw::ssh_host::name(hosts, host_key))
            .is_some_and(|name| self.names(name, login.user.as_deref()))
            && self.is_active()
            && descends_from(peer, self.wrapper)
    }
}

// Whether `ancestor` started the process, directly or not. Anything unclear
// is a no, such as a process whose parent has exited. On macos, the
// generation changes when a process runs another program. That can only turn
// a yes into a no here: the wrapper never does, and the others are only
// compared to what they were a moment ago.
fn descends_from(
    peer: crate::sock::Peer,
    ancestor: crate::sock::Peer,
) -> bool {
    use crate::sock::Peer;

    let mut child = peer;
    for _ in 0..MAX_DEPTH {
        if Peer::current(child.pid) != Some(child) {
            return false;
        }
        if child == ancestor {
            return true;
        }
        let Some(parent) = crate::process::parent(child.pid)
            .filter(|pid| *pid > 1)
            .and_then(Peer::current)
        else {
            return false;
        };
        // a process gets another parent when its own exits. if it still has
        // this one, that pid was not reused before we looked at it
        if crate::process::parent(child.pid) != Some(parent.pid) {
            return false;
        }
        child = parent;
    }
    false
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::sock::Peer;

    // runs a script that prints a pid. that process must not run another
    // program afterwards, which changes its generation on macos
    fn start(script: &str) -> (std::process::Child, Peer) {
        use std::io::BufRead as _;

        let mut child = std::process::Command::new("sh")
            .args(["-c", script])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let peer = Peer::current(line.trim().parse().unwrap()).unwrap();
        (child, peer)
    }

    #[test]
    fn covers_only_what_the_wrapper_started() {
        let us = Peer::current(std::process::id()).unwrap();
        let outside =
            Peer::current(crate::process::parent(us.pid).unwrap()).unwrap();
        // the inner sh of the first is a grandchild. that of the second has
        // lost its parent
        let (mut child, grandchild) =
            start("sh -c 'echo $$; while :; do sleep 1; done' & wait");
        let (mut exited, orphan) =
            start("sh -c 'echo $$; while :; do sleep 1; done' &");
        exited.wait().unwrap();
        let child_peer = Peer::current(child.id()).unwrap();

        let connected = std::sync::Arc::new(());
        let mut approval = Approval {
            wrapper: us,
            connected: std::sync::Arc::downgrade(&connected),
            start: std::time::SystemTime::now(),
            limit: std::time::Duration::from_secs(60),
            hosts: vec!["server".to_string()],
        };
        let [server, other] = ["A", "B"].map(|c| {
            let host = if c == "A" { "server" } else { "other" };
            format!("{host}=SHA256:{}A", c.repeat(42))
                .parse::<rbw::ssh_host::SshHost>()
                .unwrap()
        });
        let hosts = [server.clone(), other.clone()];
        let login = |host: Option<&str>| crate::ssh_agent::Login {
            user: Some("root".to_string()),
            host_key: host.map(str::to_string),
        };
        let to_server = login(Some(&server.fingerprint));
        let to_other = login(Some(&other.fingerprint));
        let to_unlisted = login(Some("SHA256:C"));
        let unknown = login(None);

        let reused = Peer::for_test(grandchild.pid, u64::MAX);
        for (peer, expected) in [
            (child_peer, true),
            (grandchild, true),
            (outside, false),
            (orphan, false),
            (reused, false),
        ] {
            assert_eq!(approval.covers(peer, &to_server, &hosts), expected);
        }
        approval.wrapper = Peer::for_test(us.pid, u64::MAX);
        assert!(!approval.covers(child_peer, &to_server, &hosts));
        approval.wrapper = us;

        for login in [&to_other, &to_unlisted, &unknown] {
            assert!(!approval.covers(grandchild, login, &hosts));
        }

        for (host, user, expected) in [
            ("root@server", Some("root"), true),
            ("root@server", Some("backup"), false),
            ("root@server", Some("Root"), false),
            ("root@server", Some("root:x"), false),
            ("root@server", None, false),
            ("root@other", Some("root"), false),
            ("server", None, true),
        ] {
            approval.hosts = vec![host.to_string()];
            let login = crate::ssh_agent::Login {
                user: user.map(str::to_string),
                host_key: Some(server.fingerprint.clone()),
            };
            assert_eq!(
                approval.covers(child_peer, &login, &hosts),
                expected,
                "{host} {user:?}"
            );
        }
        approval.hosts = vec!["other".to_string(), "root@server".to_string()];

        approval.limit = std::time::Duration::ZERO;
        assert!(!approval.covers(child_peer, &to_server, &hosts));
        approval.limit = std::time::Duration::from_secs(60);
        assert!(approval.covers(child_peer, &to_server, &hosts));
        drop(connected);
        assert!(!approval.covers(child_peer, &to_server, &hosts));

        child.kill().unwrap();
        child.wait().unwrap();
        for process in [grandchild, orphan] {
            let pid = rustix::process::Pid::from_raw(
                i32::try_from(process.pid).unwrap(),
            );
            rustix::process::kill_process(
                pid.unwrap(),
                rustix::process::Signal::KILL,
            )
            .unwrap();
        }
    }
}

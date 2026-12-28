/// A host key of a machine that the user knows, written as
/// `[exempt:][user@]name=SHA256:...`.
#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq,
)]
#[serde(try_from = "String", into = "String")]
pub struct SshHost {
    pub name: String,
    // unset is every user
    pub user: Option<String>,
    pub fingerprint: String,
    // whether a login needs no confirmation
    pub exempt: bool,
}

// has to fit in a prompt
const MAX_NAME: usize = 40;

impl std::str::FromStr for SshHost {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, String> {
        let invalid = |why| format!("{why}: {s}");

        let (exempt, rest) = s
            .strip_prefix("exempt:")
            .map_or((false, s), |rest| (true, rest));
        let (machine, fingerprint) =
            rest.split_once('=').ok_or_else(|| {
                invalid("not of the form [exempt:][user@]name=SHA256:...")
            })?;
        let (user, name) = split_user(machine).map_err(invalid)?;
        let fingerprint = fingerprint
            .parse::<ssh_agent_lib::ssh_key::Fingerprint>()
            .ok()
            .filter(|fingerprint| fingerprint.is_sha256())
            .ok_or_else(|| {
                invalid("not the SHA256 fingerprint of a host key")
            })?;
        Ok(Self {
            name: name.to_string(),
            user: user.map(std::string::ToString::to_string),
            fingerprint: fingerprint.to_string(),
            exempt,
        })
    }
}

impl std::fmt::Display for SshHost {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        if self.exempt {
            write!(f, "exempt:")?;
        }
        if let Some(user) = &self.user {
            write!(f, "{user}@")?;
        }
        write!(f, "{}={}", self.name, self.fingerprint)
    }
}

impl TryFrom<String> for SshHost {
    type Error = String;

    fn try_from(s: String) -> std::result::Result<Self, String> {
        s.parse()
    }
}

impl From<SshHost> for String {
    fn from(host: SshHost) -> Self {
        host.to_string()
    }
}

impl SshHost {
    // sshd ignores what follows a ':' in the user name (on Debian also a
    // '/'), and some systems ignore case or have several forms of a name.
    // only a plain name is certainly somebody else
    fn could_be_for(&self, user: &str) -> bool {
        let plain = |s: &str| {
            s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
        };
        self.user.as_deref().is_some_and(|ours| {
            !plain(ours) || !plain(user) || ours.eq_ignore_ascii_case(user)
        })
    }
}

/// Splits `[user@]name`.
pub fn split_user(
    machine: &str,
) -> std::result::Result<(Option<&str>, &str), &'static str> {
    // a user name can contain an @
    let (user, name) = machine
        .rsplit_once('@')
        .map_or((None, machine), |(user, name)| (Some(user), name));
    if !is_name(name, "-_.") {
        return Err("not a name for a machine");
    }
    if user.is_some_and(|user| !is_name(user, "-_.@$+\\")) {
        return Err("not a user name");
    }
    Ok((user, name))
}

fn is_name(s: &str, special: &str) -> bool {
    !s.is_empty()
        && s.chars().count() <= MAX_NAME
        && s.chars()
            .all(|c| c.is_alphanumeric() || special.contains(c))
}

/// The name of the machine with this host key.
pub fn name<'a>(hosts: &'a [SshHost], fingerprint: &str) -> Option<&'a str> {
    hosts
        .iter()
        .find(|host| host.fingerprint == fingerprint)
        .map(|host| host.name.as_str())
}

/// Whether a login as this user needs no confirmation. An entry with a user
/// counts more than one without, and asking more than an exemption.
pub fn is_exempt(hosts: &[SshHost], fingerprint: &str, user: &str) -> bool {
    let hosts: Vec<_> = hosts
        .iter()
        .filter(|host| host.fingerprint == fingerprint)
        .collect();
    if hosts
        .iter()
        .any(|host| !host.exempt && host.could_be_for(user))
    {
        return false;
    }
    if hosts
        .iter()
        .any(|host| host.exempt && host.user.as_deref() == Some(user))
    {
        return true;
    }
    let mut for_everyone =
        hosts.iter().filter(|host| host.user.is_none()).peekable();
    for_everyone.peek().is_some() && for_everyone.all(|host| host.exempt)
}

#[cfg(test)]
mod test {
    use super::*;

    fn fingerprint(c: &str) -> String {
        format!("SHA256:{}A", c.repeat(42))
    }

    #[test]
    fn parses_what_it_prints() {
        let key = fingerprint("A");
        for (machine, exempt, user, name) in [
            ("server", false, None, "server"),
            ("exempt:server", true, None, "server"),
            ("root@server", false, Some("root"), "server"),
            ("exempt:a@b.example@s-1", true, Some("a@b.example"), "s-1"),
        ] {
            let text = format!("{machine}={key}");
            let host: SshHost = text.parse().unwrap();
            assert_eq!(host.name, name);
            assert_eq!(host.user.as_deref(), user);
            assert_eq!(host.exempt, exempt);
            assert_eq!(host.to_string(), text);
        }
        let long = format!("{}={key}", "a".repeat(41));
        for invalid in [
            "server",
            "server=SHA256:AAAA",
            "server=",
            &key,
            &long,
            &format!("={key}"),
            &format!("@server={key}"),
            &format!("root:x@server={key}"),
            &format!("root/x@server={key}"),
            &format!("Exempt:server={key}"),
            &format!("a\"b={key}"),
            &format!("a\u{202e}b={key}"),
            &format!("server=SHA512:{}", "A".repeat(86)),
        ] {
            invalid.parse::<SshHost>().unwrap_err();
        }
    }

    #[test]
    fn exempts_only_what_is_certain() {
        let [a, b] = ["A", "B"].map(fingerprint);
        let exempt = |hosts: &[&str], key: &str, user: &str| {
            let hosts: Vec<_> = hosts
                .iter()
                .map(|host| format!("{host}={a}").parse().unwrap())
                .collect();
            is_exempt(&hosts, key, user)
        };

        assert!(!exempt(&[], &a, "root"));
        assert!(!exempt(&["server"], &a, "root"));
        assert!(exempt(&["exempt:server"], &a, "root"));
        assert!(!exempt(&["exempt:server"], &b, "root"));
        assert!(!exempt(&["exempt:server", "server"], &a, "root"));

        for hosts in [
            &["exempt:backup@server"][..],
            &["server", "exempt:backup@server"],
        ] {
            assert!(exempt(hosts, &a, "backup"));
            for other in ["root", "Backup", "backup:x", "backup/x", ""] {
                assert!(!exempt(hosts, &a, other), "{other}");
            }
        }

        let all_but_root = &["exempt:server", "root@server"];
        assert!(exempt(all_but_root, &a, "backup"));
        for root in ["root", "Root", "root:x", "root/x", "x\\root"] {
            assert!(!exempt(all_but_root, &a, root), "{root}");
        }
        let all_but_domain = &["exempt:server", "x\\root@server"];
        assert!(!exempt(all_but_domain, &a, "root"));
        let both = &["exempt:root@server", "root@server"];
        assert!(!exempt(both, &a, "root"));
    }
}

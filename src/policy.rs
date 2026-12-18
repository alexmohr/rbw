// Settings that a process running as the user must not be able to change.
//
// The config file is writable by the user, so anything running as the user
// can point the agent at another server or pinentry, and could exempt
// entries from the authentication the agent asks for before it releases a
// secret. The policy file is only honored when root owns it and nobody else
// can write to it or to its directory.

use crate::prelude::*;

use std::os::unix::fs::MetadataExt as _;

const POLICY_FILE: &str = "/etc/rbw/policy.json";

#[derive(serde::Deserialize, Debug, Default, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    // ids of the entries whose secrets are released without asking
    #[serde(default)]
    pub allow: std::collections::BTreeSet<String>,
    // when set, these replace the values in the user's config file
    pub base_url: Option<String>,
    pub identity_url: Option<String>,
    pub ui_url: Option<String>,
    pub notifications_url: Option<String>,
    pub pinentry: Option<String>,
}

impl Policy {
    // a missing file is an empty policy; a file that exists but can't be
    // trusted or parsed is an error, so that a typo doesn't silently drop
    // the pinned server
    pub fn load() -> Result<Self> {
        Self::load_from(std::path::Path::new(POLICY_FILE), 0)
    }

    fn load_from(file: &std::path::Path, owner: u32) -> Result<Self> {
        let json = match std::fs::read_to_string(file) {
            Ok(json) => json,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default())
            }
            Err(source) => {
                return Err(Error::LoadPolicy {
                    source,
                    file: file.to_path_buf(),
                })
            }
        };
        let dir = file.parent().unwrap_or(file);
        for path in [file, dir] {
            let meta = std::fs::metadata(path).map_err(|source| {
                Error::LoadPolicy {
                    source,
                    file: path.to_path_buf(),
                }
            })?;
            if meta.uid() != owner || meta.mode() & 0o022 != 0 {
                return Err(Error::UntrustedPolicy {
                    file: path.to_path_buf(),
                });
            }
        }
        serde_json::from_str(&json).map_err(|source| Error::LoadPolicyJson {
            source,
            file: file.to_path_buf(),
        })
    }

    pub fn allows(&self, entry_id: &str) -> bool {
        self.allow.contains(entry_id)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    use std::os::unix::fs::PermissionsExt as _;

    fn write(
        dir: &std::path::Path,
        mode: u32,
        json: &str,
    ) -> std::path::PathBuf {
        let file = dir.join("policy.json");
        std::fs::write(&file, json).unwrap();
        std::fs::set_permissions(
            &file,
            std::fs::Permissions::from_mode(mode),
        )
        .unwrap();
        file
    }

    fn me() -> u32 {
        rustix::process::getuid().as_raw()
    }

    #[test]
    fn missing_file_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        let policy =
            Policy::load_from(&dir.path().join("policy.json"), me()).unwrap();
        assert_eq!(policy, Policy::default());
    }

    #[test]
    fn loads_owned_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = write(
            dir.path(),
            0o644,
            r#"{"allow":["a"],"base_url":"https://example.com"}"#,
        );
        let policy = Policy::load_from(&file, me()).unwrap();
        assert!(policy.allows("a"));
        assert!(!policy.allows("b"));
        assert_eq!(policy.base_url.as_deref(), Some("https://example.com"));
    }

    #[test]
    fn rejects_other_owner() {
        let dir = tempfile::tempdir().unwrap();
        let file = write(dir.path(), 0o644, r#"{"allow":["a"]}"#);
        assert!(matches!(
            Policy::load_from(&file, me().wrapping_add(1)),
            Err(Error::UntrustedPolicy { .. })
        ));
    }

    #[test]
    fn rejects_writable_file_or_directory() {
        let dir = tempfile::tempdir().unwrap();
        let file = write(dir.path(), 0o664, r#"{"allow":["a"]}"#);
        assert!(matches!(
            Policy::load_from(&file, me()),
            Err(Error::UntrustedPolicy { .. })
        ));

        let file = write(dir.path(), 0o644, r#"{"allow":["a"]}"#);
        std::fs::set_permissions(
            dir.path(),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        assert!(matches!(
            Policy::load_from(&file, me()),
            Err(Error::UntrustedPolicy { .. })
        ));
    }

    #[test]
    fn rejects_unknown_keys() {
        let dir = tempfile::tempdir().unwrap();
        let file = write(dir.path(), 0o644, r#"{"alow":["a"]}"#);
        assert!(matches!(
            Policy::load_from(&file, me()),
            Err(Error::LoadPolicyJson { .. })
        ));
    }
}

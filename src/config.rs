use crate::prelude::*;

use std::io::{Read as _, Write as _};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

#[derive(serde::Serialize, serde::Deserialize, Debug)]
pub struct Config {
    pub email: Option<String>,
    pub sso_id: Option<String>,
    pub base_url: Option<String>,
    pub identity_url: Option<String>,
    pub ui_url: Option<String>,
    pub notifications_url: Option<String>,
    #[serde(default = "default_lock_timeout")]
    pub lock_timeout: u64,
    #[serde(default = "default_sync_interval")]
    pub sync_interval: u64,
    #[serde(default = "default_pinentry")]
    pub pinentry: String,
    #[serde(default)]
    pub touch_id: bool,
    #[serde(default)]
    pub phone_unlock: bool,
    // sha256 fingerprints of the only keys that the ssh agent may use. unset
    // is every key, empty is none
    pub ssh_keys: Option<Vec<String>>,
    // those that the user has to confirm every signature with
    pub ssh_confirm_keys: Option<Vec<String>>,
    pub client_cert_path: Option<std::path::PathBuf>,
    // backcompat, no longer generated in new configs
    #[serde(skip_serializing)]
    pub device_id: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            email: None,
            sso_id: None,
            base_url: None,
            identity_url: None,
            ui_url: None,
            notifications_url: None,
            lock_timeout: default_lock_timeout(),
            sync_interval: default_sync_interval(),
            pinentry: default_pinentry(),
            touch_id: false,
            phone_unlock: false,
            ssh_keys: None,
            ssh_confirm_keys: None,
            client_cert_path: None,
            device_id: None,
        }
    }
}

pub fn default_lock_timeout() -> u64 {
    3600
}

pub fn default_sync_interval() -> u64 {
    3600
}

pub fn default_pinentry() -> String {
    "pinentry".to_string()
}

impl Config {
    pub fn new() -> Self {
        Self::default()
    }

    // the config with the root-owned policy applied: what everything other
    // than editing the config file itself must use
    pub fn load() -> Result<Self> {
        Self::load_unpinned()?.pinned()
    }

    pub async fn load_async() -> Result<Self> {
        Self::load_unpinned_async().await?.pinned()
    }

    fn pinned(self) -> Result<Self> {
        Ok(self.with_policy(crate::policy::Policy::load()?))
    }

    fn with_policy(mut self, policy: crate::policy::Policy) -> Self {
        if policy.base_url.is_some() {
            self.base_url = policy.base_url;
            // derived from the pinned base url unless pinned themselves
            self.identity_url = None;
            self.ui_url = None;
            self.notifications_url = None;
        }
        if policy.identity_url.is_some() {
            self.identity_url = policy.identity_url;
        }
        if policy.ui_url.is_some() {
            self.ui_url = policy.ui_url;
        }
        if policy.notifications_url.is_some() {
            self.notifications_url = policy.notifications_url;
        }
        if let Some(pinentry) = policy.pinentry {
            self.pinentry = pinentry;
        }
        if policy.ssh_keys.is_some() {
            self.ssh_keys = policy.ssh_keys;
        }
        if policy.ssh_confirm_keys.is_some() {
            self.ssh_confirm_keys = policy.ssh_confirm_keys;
        }
        self
    }

    // the config file as it is on disk
    pub fn load_unpinned() -> Result<Self> {
        let file = crate::dirs::config_file();
        let mut fh = std::fs::File::open(&file).map_err(|source| {
            Error::LoadConfig {
                source,
                file: file.clone(),
            }
        })?;
        let mut json = String::new();
        fh.read_to_string(&mut json)
            .map_err(|source| Error::LoadConfig {
                source,
                file: file.clone(),
            })?;
        let mut slf: Self = serde_json::from_str(&json)
            .map_err(|source| Error::LoadConfigJson { source, file })?;
        if slf.lock_timeout == 0 {
            log::warn!("lock_timeout must be greater than 0");
            slf.lock_timeout = default_lock_timeout();
        }
        Ok(slf)
    }

    async fn load_unpinned_async() -> Result<Self> {
        let file = crate::dirs::config_file();
        let mut fh =
            tokio::fs::File::open(&file).await.map_err(|source| {
                Error::LoadConfigAsync {
                    source,
                    file: file.clone(),
                }
            })?;
        let mut json = String::new();
        fh.read_to_string(&mut json).await.map_err(|source| {
            Error::LoadConfigAsync {
                source,
                file: file.clone(),
            }
        })?;
        let mut slf: Self = serde_json::from_str(&json)
            .map_err(|source| Error::LoadConfigJson { source, file })?;
        if slf.lock_timeout == 0 {
            log::warn!("lock_timeout must be greater than 0");
            slf.lock_timeout = default_lock_timeout();
        }
        Ok(slf)
    }

    pub fn save(&self) -> Result<()> {
        let file = crate::dirs::config_file();
        // unwrap is safe here because Self::filename is explicitly
        // constructed as a filename in a directory
        std::fs::create_dir_all(file.parent().unwrap()).map_err(
            |source| Error::SaveConfig {
                source,
                file: file.clone(),
            },
        )?;
        let mut fh = std::fs::File::create(&file).map_err(|source| {
            Error::SaveConfig {
                source,
                file: file.clone(),
            }
        })?;
        fh.write_all(
            serde_json::to_string(self)
                .map_err(|source| Error::SaveConfigJson {
                    source,
                    file: file.clone(),
                })?
                .as_bytes(),
        )
        .map_err(|source| Error::SaveConfig { source, file })?;
        Ok(())
    }

    pub fn validate() -> Result<()> {
        let config = Self::load()?;
        if config.email.is_none() {
            return Err(Error::ConfigMissingEmail);
        }
        Ok(())
    }

    pub fn base_url(&self) -> String {
        self.base_url.clone().map_or_else(
            || "https://api.bitwarden.com".to_string(),
            |url| {
                let clean_url = url.trim_end_matches('/');
                if clean_url == "https://api.bitwarden.eu" {
                    "https://api.bitwarden.eu".to_string()
                } else {
                    format!("{clean_url}/api")
                }
            },
        )
    }

    pub fn identity_url(&self) -> String {
        self.identity_url.clone().unwrap_or_else(|| {
            self.base_url.clone().map_or_else(
                || "https://identity.bitwarden.com".to_string(),
                |url| {
                    let clean_url = url.trim_end_matches('/');
                    if clean_url == "https://api.bitwarden.eu" {
                        "https://identity.bitwarden.eu".to_string()
                    } else {
                        format!("{clean_url}/identity")
                    }
                },
            )
        })
    }

    pub fn ui_url(&self) -> String {
        self.ui_url.clone().unwrap_or_else(|| {
            self.base_url.clone().map_or_else(
                || "https://vault.bitwarden.com".to_string(),
                |url| {
                    let clean_url = url.trim_end_matches('/');
                    if clean_url == "https://api.bitwarden.eu" {
                        "https://vault.bitwarden.eu".to_string()
                    } else {
                        clean_url.to_string()
                    }
                },
            )
        })
    }

    pub fn notifications_url(&self) -> String {
        self.notifications_url.clone().unwrap_or_else(|| {
            self.base_url.clone().map_or_else(
                || "https://notifications.bitwarden.com".to_string(),
                |url| {
                    let clean_url = url.trim_end_matches('/');
                    if clean_url == "https://api.bitwarden.eu" {
                        "https://notifications.bitwarden.eu".to_string()
                    } else {
                        format!("{clean_url}/notifications")
                    }
                },
            )
        })
    }

    pub fn client_cert_path(&self) -> Option<&std::path::Path> {
        self.client_cert_path.as_deref()
    }

    pub fn allows_ssh_key(&self, fingerprint: &str) -> bool {
        self.ssh_keys
            .as_ref()
            .is_none_or(|keys| keys.iter().any(|key| key == fingerprint))
    }

    pub fn confirms_ssh_key(&self, fingerprint: &str) -> bool {
        self.ssh_confirm_keys
            .iter()
            .flatten()
            .any(|key| key == fingerprint)
    }

    pub fn server_name(&self) -> String {
        self.base_url
            .clone()
            .unwrap_or_else(|| "default".to_string())
    }
}

pub async fn device_id(config: &Config) -> Result<String> {
    let file = crate::dirs::device_id_file();
    if let Ok(mut fh) = tokio::fs::File::open(&file).await {
        let mut s = String::new();
        fh.read_to_string(&mut s)
            .await
            .map_err(|e| Error::LoadDeviceId {
                source: e,
                file: file.clone(),
            })?;
        Ok(s.trim().to_string())
    } else {
        let id = config.device_id.as_ref().map_or_else(
            || uuid::Uuid::new_v4().hyphenated().to_string(),
            String::to_string,
        );
        let mut fh = tokio::fs::File::create(&file).await.map_err(|e| {
            Error::LoadDeviceId {
                source: e,
                file: file.clone(),
            }
        })?;
        fh.write_all(id.as_bytes()).await.map_err(|e| {
            Error::LoadDeviceId {
                source: e,
                file: file.clone(),
            }
        })?;
        Ok(id)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    fn with_ssh_keys(config: &str, policy: &str) -> Config {
        serde_json::from_str::<Config>(config)
            .unwrap()
            .with_policy(serde_json::from_str(policy).unwrap())
    }

    #[test]
    fn limits_ssh_keys() {
        let config = with_ssh_keys("{}", "{}");
        assert!(config.allows_ssh_key("SHA256:a"));

        let config = with_ssh_keys(r#"{"ssh_keys":["SHA256:a"]}"#, "{}");
        assert!(config.allows_ssh_key("SHA256:a"));
        assert!(!config.allows_ssh_key("SHA256:b"));

        let config = with_ssh_keys(r#"{"ssh_keys":[]}"#, "{}");
        assert!(!config.allows_ssh_key("SHA256:a"));
    }

    #[test]
    fn confirms_only_the_listed_ssh_keys() {
        let listed = r#"{"ssh_confirm_keys":["SHA256:a"]}"#;
        for (config, policy, confirms) in [
            ("{}", "{}", false),
            (listed, "{}", true),
            ("{}", listed, true),
            (r#"{"ssh_confirm_keys":[]}"#, listed, true),
        ] {
            let config = with_ssh_keys(config, policy);
            assert_eq!(config.confirms_ssh_key("SHA256:a"), confirms);
            assert!(!config.confirms_ssh_key("SHA256:b"));
        }
    }

    #[test]
    fn policy_replaces_ssh_keys() {
        for config in ["{}", r#"{"ssh_keys":["SHA256:b"]}"#] {
            let config =
                with_ssh_keys(config, r#"{"ssh_keys":["SHA256:a"]}"#);
            assert!(config.allows_ssh_key("SHA256:a"));
            assert!(!config.allows_ssh_key("SHA256:b"));
        }

        let config = with_ssh_keys("{}", r#"{"ssh_keys":[]}"#);
        assert!(!config.allows_ssh_key("SHA256:a"));
    }
}

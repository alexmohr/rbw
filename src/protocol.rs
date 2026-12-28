use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};

pub const VERSION: u32 = {
    const fn unwrap(res: &Result<u32, std::num::ParseIntError>) -> u32 {
        match res {
            Ok(t) => *t,
            Err(_) => panic!("failed to parse cargo version"),
        }
    }

    let major = env!("CARGO_PKG_VERSION_MAJOR");
    let minor = env!("CARGO_PKG_VERSION_MINOR");
    let patch = env!("CARGO_PKG_VERSION_PATCH");

    unwrap(&u32::from_str_radix(major, 10)) * 1_000_000
        + unwrap(&u32::from_str_radix(minor, 10)) * 1_000_000
        + unwrap(&u32::from_str_radix(patch, 10)) * 1_000_000
        + REVISION
};

// changes of the protocol since the last release. An agent that doesn't know
// `entry_key` in `Encrypt` would use the wrong key without an error, and one
// that doesn't know `purpose` in `Unlock` would not show it. A client that
// doesn't know `Notice` would take it for the answer. An agent that doesn't
// know the ssh logins would not ask about them, and one that doesn't know
// `SshApprove` would refuse it.
const REVISION: u32 = 6;

#[derive(serde::Serialize, serde::Deserialize, Debug)]
pub struct Request {
    tty: Option<String>,
    environment: Option<Environment>,
    action: Action,
}

impl Request {
    pub fn new(environment: Environment, action: Action) -> Self {
        Self {
            tty: None,
            environment: Some(environment),
            action,
        }
    }

    pub fn into_parts(self) -> (Action, Environment) {
        (
            self.action,
            self.environment.unwrap_or_else(|| Environment {
                tty: self.tty.map(|tty| SerializableOsString(tty.into())),
                env_vars: vec![],
            }),
        )
    }
}

// Taken from https://github.com/gpg/gnupg/blob/36dbca3e6944d13e75e96eace634e58a7d7e201d/common/session-env.c#L62-L91
pub const ENVIRONMENT_VARIABLES: &[&str] = &[
    // Used to set ttytype
    "TERM",
    // The X display
    "DISPLAY",
    // Xlib Authentication
    "XAUTHORITY",
    // Used by Xlib to select X input modules (e.g. "@im=SCIM")
    "XMODIFIERS",
    // For the Wayland display engine.
    "WAYLAND_DISPLAY",
    // Used by Qt and other non-GTK toolkits to check for X11 or Wayland
    "XDG_SESSION_TYPE",
    // Used by Qt to explicitly request X11 or Wayland; in particular, needed to
    // make Qt use Wayland on GNOME
    "QT_QPA_PLATFORM",
    // Used by GTK to select GTK input modules (e.g. "scim-bridge")
    "GTK_IM_MODULE",
    // Used by GNOME 3 to talk to gcr over dbus
    "DBUS_SESSION_BUS_ADDRESS",
    // Used by Qt to select Qt input modules (e.g. "xim")
    "QT_IM_MODULE",
    // Used for communication with non-standard Pinentries
    "PINENTRY_USER_DATA",
    // Used to pass window information
    "PINENTRY_GEOM_HINT",
];

pub static ENVIRONMENT_VARIABLES_OS: std::sync::LazyLock<
    Vec<std::ffi::OsString>,
> = std::sync::LazyLock::new(|| {
    ENVIRONMENT_VARIABLES
        .iter()
        .map(std::ffi::OsString::from)
        .collect()
});

#[derive(Hash, PartialEq, Eq, Debug, Clone)]
struct SerializableOsString(std::ffi::OsString);

impl serde::Serialize for SerializableOsString {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&crate::base64::encode(self.0.as_bytes()))
    }
}

impl<'de> serde::Deserialize<'de> for SerializableOsString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl serde::de::Visitor<'_> for Visitor {
            type Value = SerializableOsString;

            fn expecting(
                &self,
                formatter: &mut std::fmt::Formatter,
            ) -> std::fmt::Result {
                formatter.write_str("base64 encoded os string")
            }

            fn visit_str<E>(self, s: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(SerializableOsString(std::ffi::OsString::from_vec(
                    crate::base64::decode(s).map_err(|_| {
                        E::invalid_value(serde::de::Unexpected::Str(s), &self)
                    })?,
                )))
            }
        }

        deserializer.deserialize_str(Visitor)
    }
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
pub struct Environment {
    tty: Option<SerializableOsString>,
    env_vars: Vec<(SerializableOsString, SerializableOsString)>,
}

impl Environment {
    pub fn new(
        tty: Option<std::ffi::OsString>,
        env_vars: Vec<(std::ffi::OsString, std::ffi::OsString)>,
    ) -> Self {
        Self {
            tty: tty.map(SerializableOsString),
            env_vars: env_vars
                .into_iter()
                .map(|(k, v)| {
                    (SerializableOsString(k), SerializableOsString(v))
                })
                .collect(),
        }
    }

    pub fn tty(&self) -> Option<&std::ffi::OsStr> {
        self.tty.as_ref().map(|tty| tty.0.as_os_str())
    }

    pub fn env_vars(
        &self,
    ) -> std::collections::HashMap<std::ffi::OsString, std::ffi::OsString>
    {
        self.env_vars
            .iter()
            .map(|(var, val)| (var.0.clone(), val.0.clone()))
            .filter(|(var, _)| (*ENVIRONMENT_VARIABLES_OS).contains(var))
            .collect()
    }
}

// Which ssh keys the agent uses, by their sha256 fingerprints.
#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Default, PartialEq, Eq,
)]
pub struct SshLimits {
    // unset is every key, empty is none
    pub ssh_keys: Option<Vec<String>>,
    // those that the user has to confirm every signature with
    pub ssh_confirm_keys: Option<Vec<String>>,
    // whether to confirm logins, except to exempt machines. left out while
    // unused, so that the record stays the same as without them
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ssh_confirm_logins: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_hosts: Vec<crate::ssh_host::SshHost>,
}

impl SshLimits {
    pub fn allows(&self, fingerprint: &str) -> bool {
        self.ssh_keys
            .as_ref()
            .is_none_or(|keys| keys.iter().any(|key| key == fingerprint))
    }

    pub fn confirms(&self, fingerprint: &str) -> bool {
        self.ssh_confirm_keys
            .iter()
            .flatten()
            .any(|key| key == fingerprint)
    }

    pub fn get_mut(&mut self, list: SshList) -> &mut Option<Vec<String>> {
        match list {
            SshList::Allowed => &mut self.ssh_keys,
            SshList::Confirmed => &mut self.ssh_confirm_keys,
        }
    }
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq,
)]
pub enum SshList {
    Allowed,
    Confirmed,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub enum SshLogins {
    Confirm(bool),
    Hosts(Vec<crate::ssh_host::SshHost>),
}

// in seconds
pub const MAX_APPROVAL: u64 = 24 * 60 * 60;

// Covers the ssh logins of a command for as long as the connection is open.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct SshApproval {
    // `[user@]name`, with names from `ssh_hosts`
    pub hosts: Vec<String>,
    // to show in the prompt
    pub command: String,
    pub max_seconds: u64,
}

#[derive(serde::Serialize, serde::Deserialize, Debug)]
#[serde(tag = "type")]
pub enum Action {
    Login,
    Register,
    Unlock {
        // what the client is about to do, to show in the prompt: the agent
        // can't look up any names before it is unlocked
        purpose: Option<String>,
    },
    CheckLock,
    Lock,
    Sync,
    Decrypt {
        cipherstring: String,
        entry_key: Option<String>,
        org_id: Option<String>,
    },
    Encrypt {
        plaintext: String,
        entry_key: Option<String>,
        org_id: Option<String>,
    },
    ClipboardStore {
        text: String,
    },
    SetSshKeys {
        list: SshList,
        keys: Option<Vec<String>>,
    },
    SetSshLogins {
        change: SshLogins,
    },
    GetSshLimits,
    SshApprove(SshApproval),
    Quit,
    Version,
}

#[derive(serde::Serialize, serde::Deserialize, Debug)]
#[serde(tag = "type")]
pub enum Response {
    Ack,
    // something to show to the user; the actual response is still to come
    Notice { message: String },
    Error { error: String },
    Decrypt { plaintext: String },
    Encrypt { cipherstring: String },
    Version { version: u32 },
    SshLimits { limits: SshLimits },
}

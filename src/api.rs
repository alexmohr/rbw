// serde_repr generates some as conversions that we can't seem to silence from
// here, unfortunately
#![allow(clippy::as_conversions)]

use crate::prelude::*;

use rand::distr::SampleString as _;
use sha2::Digest as _;
use tokio::io::AsyncReadExt as _;

use crate::json::{
    DeserializeJsonWithPath as _, DeserializeJsonWithPathAsync as _,
};

#[derive(
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
    Debug,
    Copy,
    Clone,
    PartialEq,
    Eq,
)]
#[repr(u8)]
pub enum UriMatchType {
    Domain = 0,
    Host = 1,
    StartsWith = 2,
    Exact = 3,
    RegularExpression = 4,
    Never = 5,
}

impl std::fmt::Display for UriMatchType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        #[allow(clippy::enum_glob_use)]
        use UriMatchType::*;
        let s = match self {
            Domain => "domain",
            Host => "host",
            StartsWith => "starts_with",
            Exact => "exact",
            RegularExpression => "regular_expression",
            Never => "never",
        };
        write!(f, "{s}")
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum TwoFactorProviderType {
    Authenticator = 0,
    Email = 1,
    Duo = 2,
    Yubikey = 3,
    U2f = 4,
    Remember = 5,
    OrganizationDuo = 6,
    WebAuthn = 7,
}

impl TwoFactorProviderType {
    pub fn message(&self) -> &str {
        match *self {
            Self::Authenticator => "Enter the 6 digit verification code from your authenticator app.",
            Self::Yubikey => "Insert your Yubikey and push the button.",
            Self::Email => "Enter the PIN you received via email.",
            _ => "Enter the code."
        }
    }

    pub fn header(&self) -> &str {
        match *self {
            Self::Authenticator => "Authenticator App",
            Self::Yubikey => "Yubikey",
            Self::Email => "Email Code",
            _ => "Two Factor Authentication",
        }
    }

    pub fn grab(&self) -> bool {
        !matches!(self, Self::Email)
    }
}

impl<'de> serde::Deserialize<'de> for TwoFactorProviderType {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct TwoFactorProviderTypeVisitor;
        impl serde::de::Visitor<'_> for TwoFactorProviderTypeVisitor {
            type Value = TwoFactorProviderType;

            fn expecting(
                &self,
                formatter: &mut std::fmt::Formatter,
            ) -> std::fmt::Result {
                formatter.write_str("two factor provider id")
            }

            fn visit_str<E>(
                self,
                value: &str,
            ) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                value.parse().map_err(serde::de::Error::custom)
            }

            fn visit_u64<E>(
                self,
                value: u64,
            ) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                std::convert::TryFrom::try_from(value)
                    .map_err(serde::de::Error::custom)
            }
        }

        deserializer.deserialize_any(TwoFactorProviderTypeVisitor)
    }
}

impl std::convert::TryFrom<u64> for TwoFactorProviderType {
    type Error = Error;

    fn try_from(ty: u64) -> Result<Self> {
        match ty {
            0 => Ok(Self::Authenticator),
            1 => Ok(Self::Email),
            2 => Ok(Self::Duo),
            3 => Ok(Self::Yubikey),
            4 => Ok(Self::U2f),
            5 => Ok(Self::Remember),
            6 => Ok(Self::OrganizationDuo),
            7 => Ok(Self::WebAuthn),
            _ => Err(Error::InvalidTwoFactorProvider {
                ty: format!("{ty}"),
            }),
        }
    }
}

impl std::str::FromStr for TwoFactorProviderType {
    type Err = Error;

    fn from_str(ty: &str) -> Result<Self> {
        match ty {
            "0" => Ok(Self::Authenticator),
            "1" => Ok(Self::Email),
            "2" => Ok(Self::Duo),
            "3" => Ok(Self::Yubikey),
            "4" => Ok(Self::U2f),
            "5" => Ok(Self::Remember),
            "6" => Ok(Self::OrganizationDuo),
            "7" => Ok(Self::WebAuthn),
            _ => Err(Error::InvalidTwoFactorProvider { ty: ty.to_string() }),
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum KdfType {
    Pbkdf2 = 0,
    Argon2id = 1,
}

impl<'de> serde::Deserialize<'de> for KdfType {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct KdfTypeVisitor;
        impl serde::de::Visitor<'_> for KdfTypeVisitor {
            type Value = KdfType;

            fn expecting(
                &self,
                formatter: &mut std::fmt::Formatter,
            ) -> std::fmt::Result {
                formatter.write_str("kdf id")
            }

            fn visit_str<E>(
                self,
                value: &str,
            ) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                value.parse().map_err(serde::de::Error::custom)
            }

            fn visit_u64<E>(
                self,
                value: u64,
            ) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                std::convert::TryFrom::try_from(value)
                    .map_err(serde::de::Error::custom)
            }
        }

        deserializer.deserialize_any(KdfTypeVisitor)
    }
}

impl std::convert::TryFrom<u64> for KdfType {
    type Error = Error;

    fn try_from(ty: u64) -> Result<Self> {
        match ty {
            0 => Ok(Self::Pbkdf2),
            1 => Ok(Self::Argon2id),
            _ => Err(Error::InvalidKdfType {
                ty: format!("{ty}"),
            }),
        }
    }
}

impl std::str::FromStr for KdfType {
    type Err = Error;

    fn from_str(ty: &str) -> Result<Self> {
        match ty {
            "0" => Ok(Self::Pbkdf2),
            "1" => Ok(Self::Argon2id),
            _ => Err(Error::InvalidKdfType { ty: ty.to_string() }),
        }
    }
}

impl serde::Serialize for KdfType {
    fn serialize<S>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let s = match self {
            Self::Pbkdf2 => "0",
            Self::Argon2id => "1",
        };
        serializer.serialize_str(s)
    }
}

#[derive(
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
    Debug,
    Copy,
    Clone,
    PartialEq,
    Eq,
)]
#[repr(u8)]
pub enum CipherRepromptType {
    None = 0,
    Password = 1,
}

#[derive(serde::Serialize, Debug)]
struct PreloginReq {
    email: String,
}

#[derive(serde::Deserialize, Debug)]
struct PreloginRes {
    #[serde(rename = "Kdf", alias = "kdf")]
    kdf: KdfType,
    #[serde(rename = "KdfIterations", alias = "kdfIterations")]
    kdf_iterations: u32,
    #[serde(rename = "KdfMemory", alias = "kdfMemory")]
    kdf_memory: Option<u32>,
    #[serde(rename = "KdfParallelism", alias = "kdfParallelism")]
    kdf_parallelism: Option<u32>,
}

#[derive(serde::Serialize, Debug)]
struct ConnectTokenReq {
    grant_type: String,
    scope: String,
    client_id: String,
    #[serde(rename = "deviceType")]
    device_type: u32,
    #[serde(rename = "deviceIdentifier")]
    device_identifier: String,
    #[serde(rename = "deviceName")]
    device_name: String,
    #[serde(rename = "devicePushToken")]
    device_push_token: String,
    #[serde(rename = "twoFactorToken")]
    two_factor_token: Option<String>,
    #[serde(rename = "twoFactorProvider")]
    two_factor_provider: Option<u32>,
    #[serde(flatten)]
    auth: ConnectTokenAuth,
}

#[derive(serde::Serialize, Debug)]
#[serde(untagged)]
enum ConnectTokenAuth {
    Password(ConnectTokenPassword),
    AuthCode(ConnectTokenAuthCode),
    ClientCredentials(ConnectTokenClientCredentials),
}

#[derive(serde::Serialize, Debug)]
struct ConnectTokenPassword {
    username: String,
    password: String,
}

#[derive(serde::Serialize, Debug)]
struct ConnectTokenAuthCode {
    code: String,
    code_verifier: String,
    redirect_uri: String,
}

#[derive(serde::Serialize, Debug)]
struct ConnectTokenClientCredentials {
    username: String,
    client_secret: String,
}

#[derive(serde::Deserialize, Debug)]
struct ConnectTokenRes {
    access_token: String,
    refresh_token: String,
    #[serde(rename = "Key", alias = "key")]
    key: String,
}

#[derive(serde::Deserialize, Debug)]
struct ConnectErrorRes {
    error: String,
    error_description: Option<String>,
    #[serde(rename = "ErrorModel", alias = "errorModel")]
    error_model: Option<ConnectErrorResErrorModel>,
    #[serde(rename = "TwoFactorProviders", alias = "twoFactorProviders")]
    two_factor_providers: Option<Vec<TwoFactorProviderType>>,
    #[serde(
        rename = "SsoEmail2faSessionToken",
        alias = "ssoEmail2faSessionToken"
    )]
    sso_email_2fa_session_token: Option<String>,
}

#[derive(serde::Deserialize, Debug)]
struct ConnectErrorResErrorModel {
    #[serde(rename = "Message", alias = "message")]
    message: String,
}

#[derive(serde::Serialize, Debug)]
struct ConnectRefreshTokenReq {
    grant_type: String,
    client_id: String,
    refresh_token: String,
}

#[derive(serde::Deserialize, Debug)]
struct ConnectRefreshTokenRes {
    access_token: String,
}

#[derive(serde::Serialize, Debug)]
struct SendEmailLoginReq {
    email: String,
    #[serde(rename = "DeviceIdentifier", alias = "deviceIdentifier")]
    device_identifier: String,
    #[serde(
        rename = "SsoEmail2faSessionToken",
        alias = "ssoEmail2faSessionToken"
    )]
    sso_email_2fa_session_token: String,
}

#[derive(serde::Serialize, Debug)]
#[serde(rename_all = "camelCase")]
struct AuthRequestReq {
    email: String,
    public_key: String,
    device_identifier: String,
    access_code: String,
    #[serde(rename = "type")]
    ty: u32,
}

#[derive(serde::Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct AuthRequestRes {
    id: String,
    // both missing until the request is answered
    request_approved: Option<bool>,
    key: Option<String>,
}

#[derive(serde::Deserialize, Debug)]
struct SyncRes {
    #[serde(rename = "Ciphers", alias = "ciphers")]
    ciphers: Vec<SyncResCipher>,
    #[serde(rename = "Profile", alias = "profile")]
    profile: SyncResProfile,
    #[serde(rename = "Folders", alias = "folders")]
    folders: Vec<SyncResFolder>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct SyncResCipher {
    #[serde(rename = "Id", alias = "id")]
    id: String,
    #[serde(rename = "FolderId", alias = "folderId")]
    folder_id: Option<String>,
    #[serde(rename = "OrganizationId", alias = "organizationId")]
    organization_id: Option<String>,
    #[serde(rename = "Name", alias = "name")]
    name: String,
    #[serde(rename = "Login", alias = "login")]
    login: Option<CipherLogin>,
    #[serde(rename = "Card", alias = "card")]
    card: Option<CipherCard>,
    #[serde(rename = "Identity", alias = "identity")]
    identity: Option<CipherIdentity>,
    #[serde(rename = "SecureNote", alias = "secureNote")]
    secure_note: Option<CipherSecureNote>,
    #[serde(rename = "SshKey", alias = "sshKey")]
    ssh_key: Option<CipherSshKey>,
    #[serde(rename = "Notes", alias = "notes")]
    notes: Option<String>,
    #[serde(rename = "PasswordHistory", alias = "passwordHistory")]
    password_history: Option<Vec<SyncResPasswordHistory>>,
    #[serde(rename = "Fields", alias = "fields")]
    fields: Option<Vec<CipherField>>,
    #[serde(rename = "DeletedDate", alias = "deletedDate")]
    deleted_date: Option<String>,
    #[serde(rename = "Key", alias = "key")]
    key: Option<String>,
    #[serde(rename = "Reprompt", alias = "reprompt")]
    reprompt: CipherRepromptType,
}

impl SyncResCipher {
    fn to_entry(
        &self,
        folders: &[SyncResFolder],
    ) -> Option<crate::db::Entry> {
        if self.deleted_date.is_some() {
            return None;
        }
        let history =
            self.password_history
                .as_ref()
                .map_or_else(Vec::new, |history| {
                    history
                        .iter()
                        .filter_map(|entry| {
                            // Gets rid of entries with a non-existent
                            // password
                            entry.password.clone().map(|p| {
                                crate::db::HistoryEntry {
                                    last_used_date: entry
                                        .last_used_date
                                        .clone(),
                                    password: p,
                                }
                            })
                        })
                        .collect()
                });

        let (folder, folder_id) =
            self.folder_id.as_ref().map_or((None, None), |folder_id| {
                let mut folder_name = None;
                for folder in folders {
                    if &folder.id == folder_id {
                        folder_name = Some(folder.name.clone());
                    }
                }
                (folder_name, Some(folder_id))
            });
        let data = if let Some(login) = &self.login {
            crate::db::EntryData::Login {
                username: login.username.clone(),
                password: login.password.clone(),
                totp: login.totp.clone(),
                uris: login.uris.as_ref().map_or_else(
                    std::vec::Vec::new,
                    |uris| {
                        uris.iter()
                            .filter_map(|uri| {
                                uri.uri.clone().map(|s| crate::db::Uri {
                                    uri: s,
                                    match_type: uri.match_type,
                                })
                            })
                            .collect()
                    },
                ),
            }
        } else if let Some(card) = &self.card {
            crate::db::EntryData::Card {
                cardholder_name: card.cardholder_name.clone(),
                number: card.number.clone(),
                brand: card.brand.clone(),
                exp_month: card.exp_month.clone(),
                exp_year: card.exp_year.clone(),
                code: card.code.clone(),
            }
        } else if let Some(identity) = &self.identity {
            crate::db::EntryData::Identity {
                title: identity.title.clone(),
                first_name: identity.first_name.clone(),
                middle_name: identity.middle_name.clone(),
                last_name: identity.last_name.clone(),
                address1: identity.address1.clone(),
                address2: identity.address2.clone(),
                address3: identity.address3.clone(),
                city: identity.city.clone(),
                state: identity.state.clone(),
                postal_code: identity.postal_code.clone(),
                country: identity.country.clone(),
                phone: identity.phone.clone(),
                email: identity.email.clone(),
                ssn: identity.ssn.clone(),
                license_number: identity.license_number.clone(),
                passport_number: identity.passport_number.clone(),
                username: identity.username.clone(),
            }
        } else if let Some(_secure_note) = &self.secure_note {
            crate::db::EntryData::SecureNote
        } else if let Some(ssh_key) = &self.ssh_key {
            crate::db::EntryData::SshKey {
                private_key: ssh_key.private_key.clone(),
                public_key: ssh_key.public_key.clone(),
                fingerprint: ssh_key.fingerprint.clone(),
            }
        } else {
            return None;
        };
        let fields = self.fields.as_ref().map_or_else(Vec::new, |fields| {
            fields
                .iter()
                .map(|field| crate::db::Field {
                    ty: field.ty,
                    name: field.name.clone(),
                    value: field.value.clone(),
                    linked_id: field.linked_id,
                })
                .collect()
        });
        Some(crate::db::Entry {
            id: self.id.clone(),
            org_id: self.organization_id.clone(),
            folder,
            folder_id: folder_id.map(std::string::ToString::to_string),
            name: self.name.clone(),
            data,
            fields,
            notes: self.notes.clone(),
            history,
            key: self.key.clone(),
            master_password_reprompt: self.reprompt,
        })
    }
}

#[derive(serde::Deserialize, Debug)]
struct SyncResProfile {
    #[serde(rename = "Key", alias = "key")]
    key: String,
    #[serde(rename = "PrivateKey", alias = "privateKey")]
    private_key: String,
    #[serde(rename = "Organizations", alias = "organizations")]
    organizations: Vec<SyncResProfileOrganization>,
}

#[derive(serde::Deserialize, Debug)]
struct SyncResProfileOrganization {
    #[serde(rename = "Id", alias = "id")]
    id: String,
    #[serde(rename = "Key", alias = "key")]
    key: String,
}

#[derive(serde::Deserialize, Debug, Clone)]
struct SyncResFolder {
    #[serde(rename = "Id", alias = "id")]
    id: String,
    #[serde(rename = "Name", alias = "name")]
    name: String,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherLogin {
    #[serde(rename = "Username", alias = "username")]
    username: Option<String>,
    #[serde(rename = "Password", alias = "password")]
    password: Option<String>,
    #[serde(rename = "Totp", alias = "totp")]
    totp: Option<String>,
    #[serde(rename = "Uris", alias = "uris")]
    uris: Option<Vec<CipherLoginUri>>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherLoginUri {
    #[serde(rename = "Uri", alias = "uri")]
    uri: Option<String>,
    #[serde(rename = "Match", alias = "match")]
    match_type: Option<UriMatchType>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherCard {
    #[serde(rename = "CardholderName", alias = "cardholderName")]
    cardholder_name: Option<String>,
    #[serde(rename = "Number", alias = "number")]
    number: Option<String>,
    #[serde(rename = "Brand", alias = "brand")]
    brand: Option<String>,
    #[serde(rename = "ExpMonth", alias = "expMonth")]
    exp_month: Option<String>,
    #[serde(rename = "ExpYear", alias = "expYear")]
    exp_year: Option<String>,
    #[serde(rename = "Code", alias = "code")]
    code: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherIdentity {
    #[serde(rename = "Title", alias = "title")]
    title: Option<String>,
    #[serde(rename = "FirstName", alias = "firstName")]
    first_name: Option<String>,
    #[serde(rename = "MiddleName", alias = "middleName")]
    middle_name: Option<String>,
    #[serde(rename = "LastName", alias = "lastName")]
    last_name: Option<String>,
    #[serde(rename = "Address1", alias = "address1")]
    address1: Option<String>,
    #[serde(rename = "Address2", alias = "address2")]
    address2: Option<String>,
    #[serde(rename = "Address3", alias = "address3")]
    address3: Option<String>,
    #[serde(rename = "City", alias = "city")]
    city: Option<String>,
    #[serde(rename = "State", alias = "state")]
    state: Option<String>,
    #[serde(rename = "PostalCode", alias = "postalCode")]
    postal_code: Option<String>,
    #[serde(rename = "Country", alias = "country")]
    country: Option<String>,
    #[serde(rename = "Phone", alias = "phone")]
    phone: Option<String>,
    #[serde(rename = "Email", alias = "email")]
    email: Option<String>,
    #[serde(rename = "SSN", alias = "ssn")]
    ssn: Option<String>,
    #[serde(rename = "LicenseNumber", alias = "licenseNumber")]
    license_number: Option<String>,
    #[serde(rename = "PassportNumber", alias = "passportNumber")]
    passport_number: Option<String>,
    #[serde(rename = "Username", alias = "username")]
    username: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherSshKey {
    #[serde(rename = "privateKey", alias = "PrivateKey")]
    private_key: Option<String>,
    #[serde(rename = "publicKey", alias = "PublicKey")]
    public_key: Option<String>,
    // the server only knows it as keyFingerprint
    #[serde(rename = "keyFingerprint", alias = "Fingerprint")]
    fingerprint: Option<String>,
}

#[derive(
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
)]
#[repr(u16)]
pub enum FieldType {
    Text = 0,
    Hidden = 1,
    Boolean = 2,
    Linked = 3,
}

#[derive(
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
)]
#[repr(u16)]
pub enum LinkedIdType {
    LoginUsername = 100,
    LoginPassword = 101,
    CardCardholderName = 300,
    CardExpMonth = 301,
    CardExpYear = 302,
    CardCode = 303,
    CardBrand = 304,
    CardNumber = 305,
    IdentityTitle = 400,
    IdentityMiddleName = 401,
    IdentityAddress1 = 402,
    IdentityAddress2 = 403,
    IdentityAddress3 = 404,
    IdentityCity = 405,
    IdentityState = 406,
    IdentityPostalCode = 407,
    IdentityCountry = 408,
    IdentityCompany = 409,
    IdentityEmail = 410,
    IdentityPhone = 411,
    IdentitySsn = 412,
    IdentityUsername = 413,
    IdentityPassportNumber = 414,
    IdentityLicenseNumber = 415,
    IdentityFirstName = 416,
    IdentityLastName = 417,
    IdentityFullName = 418,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherField {
    #[serde(rename = "Type", alias = "type")]
    ty: Option<FieldType>,
    #[serde(rename = "Name", alias = "name")]
    name: Option<String>,
    #[serde(rename = "Value", alias = "value")]
    value: Option<String>,
    #[serde(rename = "LinkedId", alias = "linkedId")]
    linked_id: Option<LinkedIdType>,
}

// this is just a name and some notes, both of which are already on the cipher
// object
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherSecureNote {}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct SyncResPasswordHistory {
    #[serde(rename = "LastUsedDate", alias = "lastUsedDate")]
    last_used_date: String,
    #[serde(rename = "Password", alias = "password")]
    password: Option<String>,
}

#[derive(serde::Serialize, Debug)]
struct CiphersPostReq {
    #[serde(rename = "type")]
    ty: u32, // XXX what are the valid types?
    #[serde(rename = "folderId")]
    folder_id: Option<String>,
    name: String,
    notes: Option<String>,
    login: Option<CipherLogin>,
    card: Option<CipherCard>,
    identity: Option<CipherIdentity>,
    #[serde(rename = "secureNote")]
    secure_note: Option<CipherSecureNote>,
    #[serde(rename = "sshKey", skip_serializing_if = "Option::is_none")]
    ssh_key: Option<CipherSshKey>,
    // vaultwarden refuses requests without it
    #[serde(rename = "encryptedFor")]
    encrypted_for: serde_json::Value,
}

/// The encrypted values that `rbw edit` can change, before and after. A value
/// that stays the same has to be the same cipherstring in both.
#[derive(Debug)]
pub struct CipherEdit {
    pub key: Option<String>,
    pub old_password: Option<String>,
    pub old_notes: Option<String>,
    pub password: Option<String>,
    pub notes: Option<String>,
}

/// A change to one custom field, with everything encrypted.
#[derive(Debug)]
pub struct FieldEdit {
    pub key: Option<String>,
    /// All fields of the local copy, as name and value.
    pub old_fields: Vec<(Option<String>, Option<String>)>,
    pub change: FieldChange,
    /// What to remember in the password history, if anything.
    pub history: Option<String>,
}

/// The indexes are positions in `FieldEdit::old_fields`.
#[derive(Debug)]
pub enum FieldChange {
    /// Adds a hidden field.
    Add {
        name: String,
        value: String,
    },
    Set {
        index: usize,
        value: String,
    },
    Remove {
        index: usize,
    },
}

#[derive(serde::Deserialize, Debug)]
struct FoldersRes {
    #[serde(rename = "Data", alias = "data")]
    data: Vec<FoldersResData>,
}

#[derive(serde::Deserialize, Debug)]
struct FoldersResData {
    #[serde(rename = "Id", alias = "id")]
    id: String,
    #[serde(rename = "Name", alias = "name")]
    name: String,
}

#[derive(serde::Serialize, Debug)]
struct FoldersPostReq {
    name: String,
}

// Used for the Bitwarden-Client-Name header. Accepted values:
// https://github.com/bitwarden/server/blob/main/src/Core/Enums/BitwardenClient.cs
const BITWARDEN_CLIENT: &str = "cli";

// DeviceType.LinuxDesktop, as per Bitwarden API device types.
const DEVICE_TYPE: u8 = 8;
const AUTH_REQUEST_SEND_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(5);
const AUTH_REQUEST_POLL_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(3);
const AUTH_REQUEST_POLL_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(10);

#[derive(Debug)]
pub struct Client {
    base_url: String,
    identity_url: String,
    ui_url: String,
    client_cert_path: Option<std::path::PathBuf>,
}

impl Client {
    pub fn new(
        base_url: &str,
        identity_url: &str,
        ui_url: &str,
        client_cert_path: Option<&std::path::Path>,
    ) -> Self {
        Self {
            base_url: base_url.to_string(),
            identity_url: identity_url.to_string(),
            ui_url: ui_url.to_string(),
            client_cert_path: client_cert_path
                .map(std::path::Path::to_path_buf),
        }
    }

    async fn reqwest_client(&self) -> Result<reqwest::Client> {
        let mut default_headers = axum::http::HeaderMap::new();
        default_headers.insert(
            "Bitwarden-Client-Name",
            axum::http::HeaderValue::from_static(BITWARDEN_CLIENT),
        );
        default_headers.insert(
            "Bitwarden-Client-Version",
            axum::http::HeaderValue::from_static(env!("CARGO_PKG_VERSION")),
        );
        default_headers.append(
            "Device-Type",
            // unwrap is safe here because DEVICE_TYPE is a number and digits
            // are valid ASCII
            axum::http::HeaderValue::from_str(&DEVICE_TYPE.to_string())
                .unwrap(),
        );
        let user_agent = format!(
            "{}/{}",
            env!("CARGO_PKG_NAME"),
            env!("CARGO_PKG_VERSION")
        );
        if let Some(client_cert_path) = self.client_cert_path.as_ref() {
            let mut buf = Vec::new();
            let mut f = tokio::fs::File::open(client_cert_path)
                .await
                .map_err(|e| Error::LoadClientCert {
                    source: e,
                    file: client_cert_path.clone(),
                })?;
            f.read_to_end(&mut buf).await.map_err(|e| {
                Error::LoadClientCert {
                    source: e,
                    file: client_cert_path.clone(),
                }
            })?;
            let pem = reqwest::Identity::from_pem(&buf)
                .map_err(|e| Error::CreateReqwestClient { source: e })?;
            Ok(reqwest::Client::builder()
                .user_agent(user_agent)
                .identity(pem)
                .default_headers(default_headers)
                .build()
                .map_err(|e| Error::CreateReqwestClient { source: e })?)
        } else {
            Ok(reqwest::Client::builder()
                .user_agent(user_agent)
                .default_headers(default_headers)
                .build()
                .map_err(|e| Error::CreateReqwestClient { source: e })?)
        }
    }

    pub async fn prelogin(
        &self,
        email: &str,
    ) -> Result<(KdfType, u32, Option<u32>, Option<u32>)> {
        let prelogin = PreloginReq {
            email: email.to_string(),
        };
        let client = self.reqwest_client().await?;
        let res = client
            .post(self.identity_url("/accounts/prelogin"))
            .json(&prelogin)
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;
        let prelogin_res: PreloginRes = res.json_with_path().await?;
        Ok((
            prelogin_res.kdf,
            prelogin_res.kdf_iterations,
            prelogin_res.kdf_memory,
            prelogin_res.kdf_parallelism,
        ))
    }

    pub async fn register(
        &self,
        email: &str,
        device_id: &str,
        apikey: &crate::locked::ApiKey,
    ) -> Result<()> {
        let connect_req = ConnectTokenReq {
            auth: ConnectTokenAuth::ClientCredentials(
                ConnectTokenClientCredentials {
                    username: email.to_string(),
                    client_secret: String::from_utf8(
                        apikey.client_secret().to_vec(),
                    )
                    .unwrap(),
                },
            ),
            grant_type: "client_credentials".to_string(),
            scope: "api".to_string(),
            // XXX unwraps here are not necessarily safe
            client_id: String::from_utf8(apikey.client_id().to_vec())
                .unwrap(),
            device_type: u32::from(DEVICE_TYPE),
            device_identifier: device_id.to_string(),
            device_name: "rbw".to_string(),
            device_push_token: String::new(),
            two_factor_token: None,
            two_factor_provider: None,
        };
        let client = self.reqwest_client().await?;
        let res = client
            .post(self.identity_url("/connect/token"))
            .form(&connect_req)
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;
        if res.status() == reqwest::StatusCode::OK {
            Ok(())
        } else {
            let code = res.status().as_u16();
            match res.text().await {
                Ok(body) => match body.clone().json_with_path() {
                    Ok(json) => Err(classify_login_error(&json, code)),
                    Err(e) => {
                        log::warn!("{e}: {body}");
                        Err(Error::RequestFailed { status: code })
                    }
                },
                Err(e) => {
                    log::warn!("failed to read response body: {e}");
                    Err(Error::RequestFailed { status: code })
                }
            }
        }
    }

    pub async fn login(
        &self,
        email: &str,
        sso_id: Option<&str>,
        device_id: &str,
        password_hash: &crate::locked::PasswordHash,
        two_factor_token: Option<&str>,
        two_factor_provider: Option<TwoFactorProviderType>,
    ) -> Result<(String, String, String)> {
        let connect_req = match sso_id {
            Some(sso_id) => {
                let (sso_code, sso_code_verifier, callback_url) =
                    self.obtain_sso_code(sso_id).await?;

                ConnectTokenReq {
                    auth: ConnectTokenAuth::AuthCode(ConnectTokenAuthCode {
                        code: sso_code,
                        code_verifier: sso_code_verifier,
                        redirect_uri: callback_url,
                    }),
                    grant_type: "authorization_code".to_string(),
                    scope: "api offline_access".to_string(),
                    client_id: "cli".to_string(),
                    device_type: u32::from(DEVICE_TYPE),
                    device_identifier: device_id.to_string(),
                    device_name: "rbw".to_string(),
                    device_push_token: String::new(),
                    two_factor_token: two_factor_token
                        .map(std::string::ToString::to_string),
                    two_factor_provider: two_factor_provider
                        .map(|ty| ty as u32),
                }
            }
            None => ConnectTokenReq {
                auth: ConnectTokenAuth::Password(ConnectTokenPassword {
                    username: email.to_string(),
                    password: crate::base64::encode(password_hash.hash()),
                }),

                grant_type: "password".to_string(),
                scope: "api offline_access".to_string(),
                client_id: "cli".to_string(),
                device_type: 8,
                device_identifier: device_id.to_string(),
                device_name: "rbw".to_string(),
                device_push_token: String::new(),
                two_factor_token: two_factor_token
                    .map(std::string::ToString::to_string),
                two_factor_provider: two_factor_provider.map(|ty| ty as u32),
            },
        };

        let client = self.reqwest_client().await?;
        let res = client
            .post(self.identity_url("/connect/token"))
            .form(&connect_req)
            .header(
                "auth-email",
                crate::base64::encode_url_safe_no_pad(email),
            )
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;

        if res.status() == reqwest::StatusCode::OK {
            let connect_res: ConnectTokenRes = res.json_with_path().await?;
            Ok((
                connect_res.access_token,
                connect_res.refresh_token,
                connect_res.key,
            ))
        } else {
            let code = res.status().as_u16();
            match res.text().await {
                Ok(body) => match body.clone().json_with_path() {
                    Ok(json) => Err(classify_login_error(&json, code)),
                    Err(e) => {
                        log::warn!("{e}: {body}");
                        Err(Error::RequestFailed { status: code })
                    }
                },
                Err(e) => {
                    log::warn!("failed to read response body: {e}");
                    Err(Error::RequestFailed { status: code })
                }
            }
        }
    }

    pub async fn send_email_login(
        &self,
        email: &str,
        device_id: &str,
        sso_email_2fa_session_token: &str,
    ) -> Result<()> {
        let send_email_login_req = SendEmailLoginReq {
            email: email.to_string(),
            device_identifier: device_id.to_string(),
            sso_email_2fa_session_token: sso_email_2fa_session_token
                .to_string(),
        };

        let client = self.reqwest_client().await?;
        let res = client
            .post(self.api_url("/two-factor/send-email-login"))
            .json(&send_email_login_req)
            .header(
                "auth-email",
                crate::base64::encode_url_safe_no_pad(email),
            )
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;

        if res.status() == reqwest::StatusCode::OK {
            Ok(())
        } else {
            let code = res.status().as_u16();
            log::warn!("{code}: {:?}", res.text().await);
            Err(Error::RequestFailed { status: code })
        }
    }

    /// Returns the id of the request.
    pub async fn send_auth_request(
        &self,
        email: &str,
        device_id: &str,
        public_key: &str,
        access_code: &str,
    ) -> Result<String> {
        let req = AuthRequestReq {
            email: email.to_string(),
            public_key: public_key.to_string(),
            device_identifier: device_id.to_string(),
            access_code: access_code.to_string(),
            // AuthenticateAndUnlock, the one that the official clients use
            ty: 0,
        };
        let client = self.reqwest_client().await?;
        let res = client
            .post(self.api_url("/auth-requests/"))
            .header("Device-Identifier", device_id)
            // the user can't type the password before this is done
            .timeout(AUTH_REQUEST_SEND_TIMEOUT)
            .json(&req)
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;
        if !res.status().is_success() {
            let code = res.status().as_u16();
            log::warn!("{code}: {:?}", res.text().await);
            return Err(Error::RequestFailed { status: code });
        }
        let res: AuthRequestRes = res.json_with_path().await?;
        Ok(res.id)
    }

    /// Returns the encrypted vault key once the request is approved. Doesn't
    /// give up on its own as long as the request is open.
    pub async fn wait_for_auth_request(
        &self,
        id: &str,
        access_code: &str,
    ) -> Result<String> {
        let client = self.reqwest_client().await?;
        let url = self.api_url(&format!(
            "/auth-requests/{}/response?code={}",
            urlencoding::encode(id),
            urlencoding::encode(access_code)
        ));
        loop {
            tokio::time::sleep(AUTH_REQUEST_POLL_INTERVAL).await;
            let res = match client
                .get(&url)
                .timeout(AUTH_REQUEST_POLL_TIMEOUT)
                .send()
                .await
            {
                Ok(res) => res,
                // the network may come back. without the url, which has the
                // access code
                Err(e) => {
                    log::debug!("{}", e.without_url());
                    continue;
                }
            };
            let status = res.status();
            if status.is_server_error()
                || status == reqwest::StatusCode::TOO_MANY_REQUESTS
            {
                continue;
            }
            // vaultwarden deletes a request that is denied
            if status == reqwest::StatusCode::NOT_FOUND {
                return Err(Error::AuthRequestDenied);
            }
            if !status.is_success() {
                return Err(Error::RequestFailed {
                    status: status.as_u16(),
                });
            }
            let res: AuthRequestRes = res.json_with_path().await?;
            match (res.request_approved, res.key) {
                (Some(true), Some(key)) => return Ok(key),
                (Some(true), None) => return Err(Error::AuthRequestKey),
                (Some(false), _) => return Err(Error::AuthRequestDenied),
                (None, _) => {}
            }
        }
    }

    async fn obtain_sso_code(
        &self,
        sso_id: &str,
    ) -> Result<(String, String, String)> {
        let state =
            rand::distr::Alphanumeric.sample_string(&mut rand::rng(), 64);
        let sso_code_verifier =
            rand::distr::Alphanumeric.sample_string(&mut rand::rng(), 64);

        let mut hasher = sha2::Sha256::new();
        hasher.update(sso_code_verifier.clone());
        let code_challenge =
            crate::base64::encode_url_safe_no_pad(hasher.finalize());

        let port = find_free_port(8065, 8070).await?;

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .map_err(|e| Error::CreateSSOCallbackServer { err: e })?;

        let callback_server =
            start_sso_callback_server(listener, state.as_str());

        let callback_url =
            "http://localhost:".to_string() + port.to_string().as_str();

        open::that(
            self.ui_url.clone()
                + "/#/sso?clientId="
                + "cli"
                + "&redirectUri="
                + urlencoding::encode(callback_url.as_str())
                    .into_owned()
                    .as_str()
                + "&state="
                + state.as_str()
                + "&codeChallenge="
                + code_challenge.as_str()
                + "&identifier="
                + sso_id,
        )
        .map_err(|e| Error::FailedToOpenWebBrowser { err: e })?;
        // TODO: probably it'd be better to display the URL in the console if the automatic
        // open operation fails, instead of failing the whole process? E.g. docker container
        // case

        let sso_code = callback_server.await?;

        Ok((sso_code, sso_code_verifier, callback_url))
    }

    pub async fn sync(
        &self,
        access_token: &str,
    ) -> Result<(
        String,
        String,
        std::collections::HashMap<String, String>,
        Vec<crate::db::Entry>,
    )> {
        let client = self.reqwest_client().await?;
        let res = client
            .get(self.api_url("/sync"))
            .header("Authorization", format!("Bearer {access_token}"))
            // This is necessary for vaultwarden to include the ssh keys in the response
            .header("Bitwarden-Client-Version", "2024.12.0")
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => {
                let sync_res: SyncRes = res.json_with_path().await?;
                let folders = sync_res.folders.clone();
                let ciphers = sync_res
                    .ciphers
                    .iter()
                    .filter_map(|cipher| cipher.to_entry(&folders))
                    .collect();
                let org_keys = sync_res
                    .profile
                    .organizations
                    .iter()
                    .map(|org| (org.id.clone(), org.key.clone()))
                    .collect();
                Ok((
                    sync_res.profile.key,
                    sync_res.profile.private_key,
                    org_keys,
                    ciphers,
                ))
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(Error::RequestFailed {
                status: res.status().as_u16(),
            }),
        }
    }

    pub fn add(
        &self,
        access_token: &str,
        name: &str,
        data: &crate::db::EntryData,
        notes: Option<&str>,
        folder_id: Option<&str>,
    ) -> Result<()> {
        let mut req = CiphersPostReq {
            ty: 1,
            folder_id: folder_id.map(std::string::ToString::to_string),
            name: name.to_string(),
            notes: notes.map(std::string::ToString::to_string),
            login: None,
            card: None,
            identity: None,
            secure_note: None,
            ssh_key: None,
            encrypted_for: self.user_id(access_token)?,
        };
        match data {
            crate::db::EntryData::Login {
                username,
                password,
                totp,
                uris,
            } => {
                let uris = if uris.is_empty() {
                    None
                } else {
                    Some(
                        uris.iter()
                            .map(|s| CipherLoginUri {
                                uri: Some(s.uri.clone()),
                                match_type: s.match_type,
                            })
                            .collect(),
                    )
                };
                req.login = Some(CipherLogin {
                    username: username.clone(),
                    password: password.clone(),
                    totp: totp.clone(),
                    uris,
                });
            }
            crate::db::EntryData::Card {
                cardholder_name,
                number,
                brand,
                exp_month,
                exp_year,
                code,
            } => {
                req.card = Some(CipherCard {
                    cardholder_name: cardholder_name.clone(),
                    number: number.clone(),
                    brand: brand.clone(),
                    exp_month: exp_month.clone(),
                    exp_year: exp_year.clone(),
                    code: code.clone(),
                });
            }
            crate::db::EntryData::Identity {
                title,
                first_name,
                middle_name,
                last_name,
                address1,
                address2,
                address3,
                city,
                state,
                postal_code,
                country,
                phone,
                email,
                ssn,
                license_number,
                passport_number,
                username,
            } => {
                req.identity = Some(CipherIdentity {
                    title: title.clone(),
                    first_name: first_name.clone(),
                    middle_name: middle_name.clone(),
                    last_name: last_name.clone(),
                    address1: address1.clone(),
                    address2: address2.clone(),
                    address3: address3.clone(),
                    city: city.clone(),
                    state: state.clone(),
                    postal_code: postal_code.clone(),
                    country: country.clone(),
                    phone: phone.clone(),
                    email: email.clone(),
                    ssn: ssn.clone(),
                    license_number: license_number.clone(),
                    passport_number: passport_number.clone(),
                    username: username.clone(),
                });
            }
            crate::db::EntryData::SecureNote => {
                req.secure_note = Some(CipherSecureNote {});
            }
            crate::db::EntryData::SshKey {
                private_key,
                public_key,
                fingerprint,
            } => {
                req.ty = 5;
                req.ssh_key = Some(CipherSshKey {
                    private_key: private_key.clone(),
                    public_key: public_key.clone(),
                    fingerprint: fingerprint.clone(),
                });
            }
        }
        let client = reqwest::blocking::Client::new();
        let res = client
            .post(self.api_url("/ciphers"))
            .header("Authorization", format!("Bearer {access_token}"))
            .json(&req)
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => Ok(()),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(Error::RequestFailed {
                status: res.status().as_u16(),
            }),
        }
    }

    pub fn edit(
        &self,
        access_token: &str,
        id: &str,
        edit: &CipherEdit,
    ) -> Result<()> {
        self.update_cipher(access_token, id, |cipher| {
            apply_edit(cipher, edit)
        })?;
        Ok(())
    }

    pub fn edit_field(
        &self,
        access_token: &str,
        id: &str,
        edit: &FieldEdit,
    ) -> Result<()> {
        self.update_cipher(access_token, id, |cipher| {
            apply_field_edit(cipher, edit)
        })?;
        Ok(())
    }

    pub fn remove(&self, access_token: &str, id: &str) -> Result<()> {
        let client = reqwest::blocking::Client::new();
        let res = client
            // to the trash, from where the official clients can restore it
            .put(self.api_url(&format!("/ciphers/{id}/delete")))
            .header("Authorization", format!("Bearer {access_token}"))
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => Ok(()),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(Error::RequestFailed {
                status: res.status().as_u16(),
            }),
        }
    }

    /// Returns false if it was already on.
    pub fn enable_reprompt(
        &self,
        access_token: &str,
        id: &str,
    ) -> Result<bool> {
        self.update_cipher(access_token, id, enable_reprompt)
    }

    /// Returns false if there was nothing to change.
    ///
    /// Works on the json as the server sent it and not on `db::Entry`, which
    /// doesn't have everything: saving that would erase passkeys, for example.
    fn update_cipher(
        &self,
        access_token: &str,
        id: &str,
        change: impl FnOnce(&mut JsonMap) -> Result<bool>,
    ) -> Result<bool> {
        let path = format!("/ciphers/{id}");
        let mut cipher = self.get_json(access_token, &path)?;
        // without these, the entry is in a format that this code doesn't know
        if !["name", "revisionDate"].iter().all(|name| {
            cipher.get(*name).is_some_and(serde_json::Value::is_string)
        }) {
            return Err(Error::EntryNotSupported {
                reason: "the server sent it in an unknown format".to_string(),
            });
        }
        if !change(&mut cipher)? {
            return Ok(false);
        }
        let req = update_req(&cipher, self.user_id(access_token)?);

        let client = reqwest::blocking::Client::new();
        let res = client
            .put(self.api_url(&path))
            .header("Authorization", format!("Bearer {access_token}"))
            .json(&req)
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => {}
            reqwest::StatusCode::UNAUTHORIZED => {
                return Err(Error::RequestUnauthorized);
            }
            _ => {
                return Err(Error::RequestFailed {
                    status: res.status().as_u16(),
                });
            }
        }

        check_saved(&cipher, &self.get_json(access_token, &path)?)?;
        Ok(true)
    }

    fn user_id(&self, access_token: &str) -> Result<serde_json::Value> {
        let profile = self.get_json(access_token, "/accounts/profile")?;
        Ok(profile.get("id").cloned().unwrap_or_default())
    }

    fn get_json(&self, access_token: &str, path: &str) -> Result<JsonMap> {
        let client = reqwest::blocking::Client::new();
        let res = client
            .get(self.api_url(path))
            .header("Authorization", format!("Bearer {access_token}"))
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => res.json_with_path(),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(Error::RequestFailed {
                status: res.status().as_u16(),
            }),
        }
    }

    pub fn folders(
        &self,
        access_token: &str,
    ) -> Result<Vec<(String, String)>> {
        let client = reqwest::blocking::Client::new();
        let res = client
            .get(self.api_url("/folders"))
            .header("Authorization", format!("Bearer {access_token}"))
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => {
                let folders_res: FoldersRes = res.json_with_path()?;
                Ok(folders_res
                    .data
                    .iter()
                    .map(|folder| (folder.id.clone(), folder.name.clone()))
                    .collect())
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(Error::RequestFailed {
                status: res.status().as_u16(),
            }),
        }
    }

    pub fn create_folder(
        &self,
        access_token: &str,
        name: &str,
    ) -> Result<String> {
        let req = FoldersPostReq {
            name: name.to_string(),
        };
        let client = reqwest::blocking::Client::new();
        let res = client
            .post(self.api_url("/folders"))
            .header("Authorization", format!("Bearer {access_token}"))
            .json(&req)
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => {
                let folders_res: FoldersResData = res.json_with_path()?;
                Ok(folders_res.id)
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(Error::RequestFailed {
                status: res.status().as_u16(),
            }),
        }
    }

    pub fn exchange_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<String> {
        let connect_req = ConnectRefreshTokenReq {
            grant_type: "refresh_token".to_string(),
            client_id: "cli".to_string(),
            refresh_token: refresh_token.to_string(),
        };
        let client = reqwest::blocking::Client::new();
        let res = client
            .post(self.identity_url("/connect/token"))
            .form(&connect_req)
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        let connect_res: ConnectRefreshTokenRes = res.json_with_path()?;
        Ok(connect_res.access_token)
    }

    pub async fn exchange_refresh_token_async(
        &self,
        refresh_token: &str,
    ) -> Result<String> {
        let connect_req = ConnectRefreshTokenReq {
            grant_type: "refresh_token".to_string(),
            client_id: "cli".to_string(),
            refresh_token: refresh_token.to_string(),
        };
        let client = self.reqwest_client().await?;
        let res = client
            .post(self.identity_url("/connect/token"))
            .form(&connect_req)
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;
        let connect_res: ConnectRefreshTokenRes =
            res.json_with_path().await?;
        Ok(connect_res.access_token)
    }

    fn api_url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    fn identity_url(&self, path: &str) -> String {
        format!("{}{}", self.identity_url, path)
    }
}

type JsonMap = serde_json::Map<String, serde_json::Value>;

fn enable_reprompt(cipher: &mut JsonMap) -> Result<bool> {
    match cipher.get("reprompt").and_then(serde_json::Value::as_u64) {
        Some(0) => {
            cipher.insert("reprompt".to_string(), 1.into());
            Ok(true)
        }
        Some(_) => Ok(false),
        None => Err(Error::EntryNotSupported {
            reason: "the server didn't send the setting".to_string(),
        }),
    }
}

fn apply_edit(cipher: &mut JsonMap, edit: &CipherEdit) -> Result<bool> {
    let login = cipher.get("login");
    let current = [
        cipher.get("key"),
        cipher.get("notes"),
        login.and_then(|login| login.get("password")),
    ]
    .map(|value| value.and_then(serde_json::Value::as_str));
    // the new values were made from the local copy: with another key they
    // would be unreadable, and a newer password would be lost
    if current
        != [
            edit.key.as_deref(),
            edit.old_notes.as_deref(),
            edit.old_password.as_deref(),
        ]
    {
        return Err(Error::EntryOutdated);
    }

    if edit.notes == edit.old_notes && edit.password == edit.old_password {
        return Ok(false);
    }
    if edit.notes != edit.old_notes {
        cipher.insert("notes".to_string(), edit.notes.clone().into());
    }
    if edit.password != edit.old_password {
        let Some(login) = cipher
            .get_mut("login")
            .and_then(serde_json::Value::as_object_mut)
        else {
            return Err(Error::EntryNotSupported {
                reason: "it can't have a password".to_string(),
            });
        };
        let now =
            humantime::format_rfc3339_micros(std::time::SystemTime::now())
                .to_string();
        login.insert("password".to_string(), edit.password.clone().into());
        login.insert("passwordRevisionDate".to_string(), now.clone().into());
        if let Some(old_password) = &edit.old_password {
            add_to_history(cipher, old_password, &now);
        }
    }
    Ok(true)
}

fn add_to_history(cipher: &mut JsonMap, password: &str, now: &str) {
    let entry = serde_json::json!({
        "lastUsedDate": now,
        "password": password,
    });
    match cipher
        .get_mut("passwordHistory")
        .and_then(serde_json::Value::as_array_mut)
    {
        Some(history) => history.insert(0, entry),
        None => {
            cipher.insert("passwordHistory".to_string(), vec![entry].into());
        }
    }
}

fn apply_field_edit(cipher: &mut JsonMap, edit: &FieldEdit) -> Result<bool> {
    let mut fields = match cipher.get("fields") {
        None | Some(serde_json::Value::Null) => vec![],
        Some(serde_json::Value::Array(fields)) => fields.clone(),
        Some(_) => {
            return Err(Error::EntryNotSupported {
                reason: "the server sent its fields in an unknown format"
                    .to_string(),
            });
        }
    };
    let text = |field: &serde_json::Value, name: &str| {
        field
            .get(name)
            .and_then(serde_json::Value::as_str)
            .map(std::string::ToString::to_string)
    };
    // the index is only right for the fields of the local copy, and only
    // there is it known that a new field doesn't exist yet
    let current: Vec<_> = fields
        .iter()
        .map(|field| (text(field, "name"), text(field, "value")))
        .collect();
    if cipher.get("key").and_then(serde_json::Value::as_str)
        != edit.key.as_deref()
        || current != edit.old_fields
    {
        return Err(Error::EntryOutdated);
    }

    match &edit.change {
        FieldChange::Add { name, value } => {
            fields.push(serde_json::json!({
                "type": FieldType::Hidden,
                "name": name,
                "value": value,
                "linkedId": null,
            }));
        }
        FieldChange::Set { index, value } => {
            let Some(field) = fields
                .get_mut(*index)
                .and_then(serde_json::Value::as_object_mut)
            else {
                return Err(Error::EntryOutdated);
            };
            field.insert("value".to_string(), value.clone().into());
        }
        FieldChange::Remove { index } => {
            if *index >= fields.len() {
                return Err(Error::EntryOutdated);
            }
            fields.remove(*index);
        }
    }
    cipher.insert("fields".to_string(), fields.into());
    if let Some(history) = &edit.history {
        let now =
            humantime::format_rfc3339_micros(std::time::SystemTime::now())
                .to_string();
        add_to_history(cipher, history, &now);
    }
    Ok(true)
}

fn update_req(cipher: &JsonMap, user_id: serde_json::Value) -> JsonMap {
    let mut req = cipher.clone();
    // vaultwarden refuses requests without it
    req.insert("encryptedFor".to_string(), user_id);
    // lets the server refuse if the entry was changed in the meantime
    if let Some(revision_date) = cipher.get("revisionDate") {
        req.insert(
            "lastKnownRevisionDate".to_string(),
            revision_date.clone(),
        );
    }
    // requests have these in a different format than responses. The server
    // keeps attachments that are not mentioned.
    req.remove("attachments");
    req.remove("data");
    // a copy of the first of the uris, which some servers would add again
    if let Some(login) = req
        .get_mut("login")
        .and_then(serde_json::Value::as_object_mut)
    {
        if login.get("uris").is_some_and(serde_json::Value::is_array) {
            login.remove("uri");
        }
    }
    req
}

fn check_saved(expected: &JsonMap, stored: &JsonMap) -> Result<()> {
    let comparable = |cipher: &JsonMap| {
        let mut cipher = cipher.clone();
        cipher.remove("revisionDate");
        cipher.remove("data");
        // servers can store an empty list as null
        if cipher
            .get("fields")
            .and_then(serde_json::Value::as_array)
            .is_some_and(Vec::is_empty)
        {
            cipher.insert("fields".to_string(), serde_json::Value::Null);
        }
        // the download links are different in every response, and servers
        // write dates with a different precision
        for (list, name) in
            [("attachments", "url"), ("passwordHistory", "lastUsedDate")]
        {
            for item in cipher
                .get_mut(list)
                .and_then(serde_json::Value::as_array_mut)
                .into_iter()
                .flatten()
                .filter_map(serde_json::Value::as_object_mut)
            {
                item.remove(name);
            }
        }
        if let Some(login) = cipher
            .get_mut("login")
            .and_then(serde_json::Value::as_object_mut)
        {
            login.remove("passwordRevisionDate");
        }
        cipher
    };
    let (expected, stored) = (comparable(expected), comparable(stored));
    let fields: std::collections::BTreeSet<&str> = expected
        .keys()
        .chain(stored.keys())
        .filter(|name| expected.get(*name) != stored.get(*name))
        .map(String::as_str)
        .collect();
    if fields.is_empty() {
        Ok(())
    } else {
        Err(Error::EntryNotSaved {
            fields: fields.into_iter().collect::<Vec<_>>().join(", "),
        })
    }
}

async fn find_free_port(bottom: u16, top: u16) -> Result<u16> {
    for port in bottom..top {
        if tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .is_ok()
        {
            return Ok(port);
        }
    }

    Err(Error::FailedToFindFreePort {
        range: format!("({bottom}..{top})"),
    })
}

#[derive(Clone)]
struct SSOHandlerState {
    state: String,
    sender: tokio::sync::mpsc::Sender<Result<String>>,
}

async fn start_sso_callback_server(
    listener: tokio::net::TcpListener,
    state: &str,
) -> Result<String> {
    let (shut_sender, shut_receiver) = tokio::sync::mpsc::channel(1);
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);

    let sso_handler_state = std::sync::Arc::new(SSOHandlerState {
        state: state.to_string(),
        sender: shut_sender,
    });

    let app = axum::Router::new()
        .route("/", axum::routing::get(handle_sso_callback))
        .with_state(sso_handler_state);

    axum::serve(listener, app)
        .with_graceful_shutdown(sso_server_graceful_shutdown(
            sender,
            shut_receiver,
        ))
        .await
        .map_err(|e| Error::FailedToProcessSSOCallback {
            msg: e.to_string(),
        })?;

    receiver.recv().await.unwrap()
}

async fn sso_server_graceful_shutdown(
    sender: tokio::sync::mpsc::Sender<Result<String>>,
    mut receiver: tokio::sync::mpsc::Receiver<Result<String>>,
) {
    sender.send(receiver.recv().await.unwrap()).await.unwrap();
}

async fn handle_sso_callback(
    axum::extract::State(state): axum::extract::State<
        std::sync::Arc<SSOHandlerState>,
    >,
    axum::extract::Query(params): axum::extract::Query<
        std::collections::HashMap<String, String>,
    >,
) -> axum::http::Response<String> {
    match sso_query_code(&params, state.state.as_str()) {
        Ok(sso_code) => {
            state.sender.send(Ok(sso_code)).await.unwrap();

            axum::http::Response::builder().status(axum::http::StatusCode::OK).
            body(
                "<html><head><title>Success | rbw</title></head><body> \
                  <h1>Successfully authenticated with rbw</h1> \
                  <p>You may now close this tab and return to the terminal.</p> \
                  </body></html>".to_string()).unwrap()
        }
        Err(e) => {
            state.sender.send(Err(e)).await.unwrap();

            axum::http::Response::builder().status(axum::http::StatusCode::BAD_REQUEST).
            body(
                "<html><head><title>Failed | rbw</title></head><body> \
                  <h1>Something went wrong logging into the rbw</h1> \
                  <p>You may now close this tab and return to the terminal.</p> \
                  </body></html>".to_string()).unwrap()
        }
    }
}

fn sso_query_code(
    params: &std::collections::HashMap<String, String>,
    state: &str,
) -> Result<String> {
    let sso_code =
        params
            .get("code")
            .ok_or(Error::FailedToProcessSSOCallback {
                msg: "Could not obtain code from the URL".to_string(),
            })?;

    let received_state =
        params
            .get("state")
            .ok_or(Error::FailedToProcessSSOCallback {
                msg: "Could not obtain state from the URL".to_string(),
            })?;

    if received_state.split("_identifier=").next().unwrap() != state {
        return Err(Error::FailedToProcessSSOCallback {
            msg: format!("SSO callback states do not match, sent: {state}, received: {received_state}"),
        });
    }

    Ok(sso_code.clone())
}

fn classify_login_error(error_res: &ConnectErrorRes, code: u16) -> Error {
    let error_desc = error_res.error_description.clone();
    let error_desc = error_desc.as_deref();
    match error_res.error.as_str() {
        "invalid_grant" => match error_desc {
            Some("invalid_username_or_password") => {
                if let Some(error_model) = error_res.error_model.as_ref() {
                    let message = error_model.message.as_str().to_string();
                    return Error::IncorrectPassword { message };
                }
            }
            Some("Two factor required.") => {
                if let Some(providers) =
                    error_res.two_factor_providers.as_ref()
                {
                    return Error::TwoFactorRequired {
                        providers: providers.clone(),
                        sso_email_2fa_session_token: error_res
                            .sso_email_2fa_session_token
                            .clone(),
                    };
                }
            }
            Some("Captcha required.") => {
                return Error::RegistrationRequired;
            }
            _ => {}
        },
        "invalid_client" => {
            return Error::IncorrectApiKey;
        }
        "" => {
            // bitwarden_rs returns an empty error and error_description for
            // this case, for some reason
            if error_desc.is_none() || error_desc == Some("") {
                if let Some(error_model) = error_res.error_model.as_ref() {
                    let message = error_model.message.as_str().to_string();
                    match message.as_str() {
                        "Username or password is incorrect. Try again"
                        | "TOTP code is not a number" => {
                            return Error::IncorrectPassword { message };
                        }
                        s => {
                            if s.starts_with(
                                "Invalid TOTP code! Server time: ",
                            ) {
                                return Error::IncorrectPassword { message };
                            }
                        }
                    }
                }
            }
        }
        _ => {}
    }

    log::warn!("unexpected error received during login: {error_res:?}");
    Error::RequestFailed { status: code }
}

#[cfg(test)]
mod test {
    use super::*;
    use serde_json::{json, Value};
    use std::io::{BufRead as _, Read as _, Write as _};

    const ID: &str = "8c5cdf2a-7b8f-4c53-b3f0-0f4d0b0f6f55";
    const USER_ID: &str = "1f0a3c52-40a1-4c0b-9d3e-5a5f0c1b2d3e";

    fn cipher() -> Value {
        json!({
            "object": "cipherDetails",
            "id": ID,
            "type": 1,
            "revisionDate": "2026-01-02T03:04:05.000000Z",
            "reprompt": 0,
            "organizationId": null,
            "folderId": "folder",
            "favorite": true,
            "archivedDate": "2026-02-02T03:04:05.000000Z",
            "key": "2.entry-key",
            "name": "2.name",
            "notes": "2.notes",
            "fields": [{"type": 1, "name": "2.f", "value": "2.v"}],
            "passwordHistory": null,
            "attachments": [{"id": "a", "key": "2.a", "url": "link 0"}],
            "login": {
                "username": "2.user",
                "password": "2.password",
                "uri": "2.uri",
                "uris": [{"uri": "2.uri", "match": null}],
                "fido2Credentials": [{"keyValue": "2.passkey"}],
                "fieldFromTheFuture": "2.future"
            },
            "sshKey": null
        })
    }

    // Stores entries like vaultwarden: what a request leaves out is lost,
    // except for attachments.
    fn serve(
        mut stored: Value,
        damage: fn(&mut Value),
    ) -> (Client, std::sync::mpsc::Receiver<Option<Value>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for (count, stream) in listener.incoming().enumerate() {
                let mut stream = stream.unwrap();
                let mut reader =
                    std::io::BufReader::new(stream.try_clone().unwrap());
                let mut head = String::new();
                while !head.ends_with("\r\n\r\n") {
                    assert_ne!(reader.read_line(&mut head).unwrap(), 0);
                }
                let head = head.to_lowercase();
                let profile = head.contains(" /accounts/profile ");
                assert!(
                    profile || head.contains(&format!(" /ciphers/{ID} "))
                );

                let mut status = "200 OK";
                let body = if head.starts_with("put ") {
                    let len = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length: "))
                        .unwrap();
                    let mut buf = vec![0; len.parse().unwrap()];
                    reader.read_exact(&mut buf).unwrap();
                    let req: Value = serde_json::from_slice(&buf).unwrap();
                    if req["encryptedFor"] != USER_ID {
                        status = "422 Unprocessable Entity";
                    }
                    for (name, value) in stored.as_object_mut().unwrap() {
                        if name != "attachments" {
                            *value =
                                req.get(name).cloned().unwrap_or(Value::Null);
                        }
                    }
                    stored["revisionDate"] = json!("new");
                    if stored["login"]["uris"].is_array() {
                        stored["login"]["uri"] =
                            stored["login"]["uris"][0]["uri"].clone();
                    }
                    damage(&mut stored);
                    Some(req)
                } else {
                    None
                };
                if stored["attachments"].is_array() {
                    stored["attachments"][0]["url"] =
                        json!(format!("link {count}"));
                }
                if !head.contains("authorization: bearer good\r\n") {
                    status = "401 Unauthorized";
                }
                let res = if profile {
                    json!({"id": USER_ID, "key": "2.user-key"}).to_string()
                } else {
                    stored.to_string()
                };
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{res}",
                    res.len()
                )
                .unwrap();
                if tx.send(body).is_err() {
                    return;
                }
            }
        });
        (Client::new(&url, &url, &url, None), rx)
    }

    // Answers one request for the user id, then accepts one new entry.
    fn serve_new() -> (Client, std::sync::mpsc::Receiver<Value>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(2) {
                let mut stream = stream.unwrap();
                let mut reader =
                    std::io::BufReader::new(stream.try_clone().unwrap());
                let mut head = String::new();
                while !head.ends_with("\r\n\r\n") {
                    assert_ne!(reader.read_line(&mut head).unwrap(), 0);
                }
                let head = head.to_lowercase();
                if head.starts_with("post /ciphers ") {
                    let len = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length: "))
                        .unwrap();
                    let mut buf = vec![0; len.parse().unwrap()];
                    reader.read_exact(&mut buf).unwrap();
                    tx.send(serde_json::from_slice(&buf).unwrap()).unwrap();
                }
                let res = json!({"id": USER_ID}).to_string();
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{res}",
                    res.len()
                )
                .unwrap();
            }
        });
        (Client::new(&url, &url, &url, None), rx)
    }

    #[test]
    fn add_sends_an_ssh_key() {
        let data = crate::db::EntryData::SshKey {
            private_key: Some("2.private".to_string()),
            public_key: Some("2.public".to_string()),
            fingerprint: Some("2.fingerprint".to_string()),
        };
        let (client, requests) = serve_new();
        client.add("good", "2.name", &data, None, None).unwrap();
        let req = requests.recv().unwrap();
        assert_eq!(req["type"], 5);
        assert_eq!(req["name"], "2.name");
        assert_eq!(req["encryptedFor"], USER_ID);
        assert_eq!(req["login"], Value::Null);
        assert_eq!(
            req["sshKey"],
            json!({
                "privateKey": "2.private",
                "publicKey": "2.public",
                "keyFingerprint": "2.fingerprint"
            })
        );
    }

    #[test]
    fn add_leaves_ssh_out_of_a_login() {
        let data = crate::db::EntryData::Login {
            username: None,
            password: Some("2.password".to_string()),
            totp: None,
            uris: vec![],
        };
        let (client, requests) = serve_new();
        client.add("good", "2.name", &data, None, None).unwrap();
        let req = requests.recv().unwrap();
        assert_eq!(req["type"], 1);
        assert!(req.get("sshKey").is_none());
    }

    #[test]
    fn reads_an_ssh_key_in_either_spelling() {
        for names in [
            ["privateKey", "publicKey", "keyFingerprint"],
            ["PrivateKey", "PublicKey", "Fingerprint"],
        ] {
            let key: CipherSshKey = serde_json::from_value(
                json!({names[0]: "a", names[1]: "b", names[2]: "c"}),
            )
            .unwrap();
            assert_eq!(key.private_key.as_deref(), Some("a"));
            assert_eq!(key.public_key.as_deref(), Some("b"));
            assert_eq!(key.fingerprint.as_deref(), Some("c"));
        }
    }

    #[test]
    fn enable_reprompt_changes_nothing_else() {
        let (client, requests) = serve(cipher(), |_| {});
        assert!(client.enable_reprompt("good", ID).unwrap());

        let requests: Vec<_> = requests.try_iter().flatten().collect();
        let mut expected = cipher();
        expected["reprompt"] = json!(1);
        expected["lastKnownRevisionDate"] = cipher()["revisionDate"].clone();
        expected["encryptedFor"] = json!(USER_ID);
        expected.as_object_mut().unwrap().remove("attachments");
        expected["login"].as_object_mut().unwrap().remove("uri");
        assert_eq!(requests, [expected]);

        // the second time, there is nothing to do
        assert!(!client.enable_reprompt("good", ID).unwrap());
    }

    #[test]
    fn enable_reprompt_notices_damage() {
        let cases: [(fn(&mut Value), &str); 3] = [
            (
                |c| {
                    c["login"]
                        .as_object_mut()
                        .unwrap()
                        .remove("fido2Credentials");
                },
                "(login)",
            ),
            (|c| c["key"] = Value::Null, "(key)"),
            (|c| c["reprompt"] = json!(0), "(reprompt)"),
        ];
        for (damage, message) in cases {
            let (client, _requests) = serve(cipher(), damage);
            let err = client.enable_reprompt("good", ID).unwrap_err();
            assert!(err.to_string().contains(message), "{err}");
        }
    }

    #[test]
    fn enable_reprompt_sends_nothing_for_unsupported_entries() {
        let cases = [
            ("name", Value::Null),
            ("reprompt", Value::Null),
            ("revisionDate", Value::Null),
        ];
        for (name, value) in cases {
            let mut cipher = cipher();
            cipher[name] = value;
            let (client, requests) = serve(cipher, |_| {});
            assert!(matches!(
                client.enable_reprompt("good", ID),
                Err(Error::EntryNotSupported { .. })
            ));
            assert!(requests.try_iter().all(|body| body.is_none()));
        }
    }

    fn edit() -> CipherEdit {
        CipherEdit {
            key: Some("2.entry-key".to_string()),
            old_password: Some("2.password".to_string()),
            old_notes: Some("2.notes".to_string()),
            password: Some("2.password".to_string()),
            notes: Some("2.notes".to_string()),
        }
    }

    #[test]
    fn edit_changes_only_password_and_notes() {
        let (client, requests) = serve(cipher(), |_| {});
        client.edit("good", ID, &edit()).unwrap();
        assert_eq!(requests.try_iter().flatten().count(), 0);

        let change = CipherEdit {
            password: Some("2.new".to_string()),
            notes: None,
            ..edit()
        };
        client.edit("good", ID, &change).unwrap();
        let req = requests.try_iter().flatten().next().unwrap();
        let date = req["login"]["passwordRevisionDate"].clone();
        assert!(date.is_string());
        let mut expected = cipher();
        expected["notes"] = Value::Null;
        expected["login"]["password"] = json!("2.new");
        expected["login"]["passwordRevisionDate"] = date.clone();
        expected["passwordHistory"] =
            json!([{"lastUsedDate": date, "password": "2.password"}]);
        expected["lastKnownRevisionDate"] = cipher()["revisionDate"].clone();
        expected["encryptedFor"] = json!(USER_ID);
        expected.as_object_mut().unwrap().remove("attachments");
        expected["login"].as_object_mut().unwrap().remove("uri");
        assert_eq!(req, expected);
    }

    #[test]
    fn edit_refuses_an_outdated_copy() {
        let outdated = [
            CipherEdit {
                key: None,
                ..edit()
            },
            CipherEdit {
                old_password: Some("2.older".to_string()),
                ..edit()
            },
            CipherEdit {
                old_notes: None,
                ..edit()
            },
        ];
        for edit in outdated {
            let (client, requests) = serve(cipher(), |_| {});
            assert!(matches!(
                client.edit("good", ID, &edit),
                Err(Error::EntryOutdated)
            ));
            assert_eq!(requests.try_iter().flatten().count(), 0);
        }
    }

    fn cipher_with_fields() -> Value {
        let mut cipher = cipher();
        cipher["fields"] = json!([
            {"type": 0, "name": "2.n0", "value": "2.v0", "linkedId": null},
            {"type": 1, "name": "2.n1", "value": "2.v1", "linkedId": null},
        ]);
        cipher
    }

    fn field_edit() -> FieldEdit {
        let field = |name: &str, value: &str| {
            (Some(name.to_string()), Some(value.to_string()))
        };
        FieldEdit {
            key: Some("2.entry-key".to_string()),
            old_fields: vec![field("2.n0", "2.v0"), field("2.n1", "2.v1")],
            change: FieldChange::Set {
                index: 1,
                value: "2.new".to_string(),
            },
            history: Some("2.old".to_string()),
        }
    }

    #[test]
    fn edit_field_changes_only_that_field() {
        let (client, requests) = serve(cipher_with_fields(), |_| {});
        client.edit_field("good", ID, &field_edit()).unwrap();
        let req = requests.try_iter().flatten().next().unwrap();
        let mut expected = cipher_with_fields();
        expected["fields"][1]["value"] = json!("2.new");
        assert_eq!(req["passwordHistory"][0]["password"], json!("2.old"));
        expected["passwordHistory"] = req["passwordHistory"].clone();
        expected["lastKnownRevisionDate"] = cipher()["revisionDate"].clone();
        expected["encryptedFor"] = json!(USER_ID);
        expected.as_object_mut().unwrap().remove("attachments");
        expected["login"].as_object_mut().unwrap().remove("uri");
        assert_eq!(req, expected);
    }

    #[test]
    fn edit_field_adds_a_hidden_field() {
        let added = json!({
            "type": 1, "name": "2.name", "value": "2.new", "linkedId": null
        });
        let add = FieldEdit {
            change: FieldChange::Add {
                name: "2.name".to_string(),
                value: "2.new".to_string(),
            },
            history: None,
            ..field_edit()
        };
        let (client, requests) = serve(cipher_with_fields(), |_| {});
        client.edit_field("good", ID, &add).unwrap();
        let req = requests.try_iter().flatten().next().unwrap();
        let mut fields = cipher_with_fields()["fields"].clone();
        fields.as_array_mut().unwrap().push(added.clone());
        assert_eq!(req["fields"], fields);

        let mut cipher = cipher();
        cipher["fields"] = Value::Null;
        let (client, requests) = serve(cipher, |_| {});
        let first = FieldEdit {
            old_fields: vec![],
            ..add
        };
        client.edit_field("good", ID, &first).unwrap();
        let req = requests.try_iter().flatten().next().unwrap();
        assert_eq!(req["fields"], json!([added]));
    }

    #[test]
    fn edit_field_removes_only_that_field() {
        let remove = FieldEdit {
            change: FieldChange::Remove { index: 0 },
            history: None,
            ..field_edit()
        };
        let (client, requests) = serve(cipher_with_fields(), |_| {});
        client.edit_field("good", ID, &remove).unwrap();
        let req = requests.try_iter().flatten().next().unwrap();
        let mut expected = cipher_with_fields();
        expected["fields"].as_array_mut().unwrap().remove(0);
        expected["lastKnownRevisionDate"] = cipher()["revisionDate"].clone();
        expected["encryptedFor"] = json!(USER_ID);
        expected.as_object_mut().unwrap().remove("attachments");
        expected["login"].as_object_mut().unwrap().remove("uri");
        assert_eq!(req, expected);
    }

    #[test]
    fn edit_field_removes_the_last_field() {
        let remove = FieldEdit {
            old_fields: vec![(
                Some("2.f".to_string()),
                Some("2.v".to_string()),
            )],
            change: FieldChange::Remove { index: 0 },
            ..field_edit()
        };
        let keep: fn(&mut Value) = |_| {};
        for store in [keep, |c| c["fields"] = Value::Null] {
            let (client, requests) = serve(cipher(), store);
            client.edit_field("good", ID, &remove).unwrap();
            let req = requests.try_iter().flatten().next().unwrap();
            assert_eq!(req["fields"], json!([]));
            assert_eq!(req["passwordHistory"][0]["password"], "2.old");
        }
    }

    #[test]
    fn edit_field_notices_a_field_that_was_not_removed() {
        let remove = FieldEdit {
            change: FieldChange::Remove { index: 1 },
            ..field_edit()
        };
        let (client, _requests) = serve(cipher_with_fields(), |c| {
            c["fields"] = cipher_with_fields()["fields"].clone();
        });
        let err = client.edit_field("good", ID, &remove).unwrap_err();
        assert!(err.to_string().contains("(fields)"), "{err}");
    }

    #[test]
    fn edit_field_refuses_an_outdated_copy() {
        let mut other_value = field_edit();
        other_value.old_fields[0].1 = Some("2.older".to_string());
        let mut unknown_field = field_edit();
        unknown_field.old_fields.pop();
        unknown_field.change = FieldChange::Remove { index: 0 };
        let outdated = [
            other_value,
            unknown_field,
            FieldEdit {
                key: None,
                ..field_edit()
            },
        ];
        for edit in outdated {
            let (client, requests) = serve(cipher_with_fields(), |_| {});
            assert!(matches!(
                client.edit_field("good", ID, &edit),
                Err(Error::EntryOutdated)
            ));
            assert_eq!(requests.try_iter().flatten().count(), 0);
        }
    }

    #[test]
    fn edit_field_notices_a_lost_field() {
        let (client, _requests) = serve(cipher_with_fields(), |c| {
            c["fields"].as_array_mut().unwrap().pop();
        });
        let err = client.edit_field("good", ID, &field_edit()).unwrap_err();
        assert!(err.to_string().contains("(fields)"), "{err}");
    }

    #[test]
    fn enable_reprompt_reports_an_expired_token() {
        let (client, _requests) = serve(cipher(), |_| {});
        assert!(matches!(
            client.enable_reprompt("old", ID),
            Err(Error::RequestUnauthorized)
        ));
    }
}

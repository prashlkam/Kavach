use thiserror::Error;

/// Errors returned by `kavach-core`.
///
/// Nothing in this enum ever carries a secret value or a passphrase — error
/// text reaches logs and terminals, so it may only name keys and paths.
#[derive(Debug, Error)]
pub enum Error {
    #[error("no vault found in this directory or any parent; run `kavach init` first")]
    VaultNotFound,

    #[error("a vault already exists at {0}")]
    VaultExists(String),

    #[error("vault is corrupt or has been tampered with")]
    Corrupt,

    #[error("not a Kavach vault (bad magic bytes)")]
    BadMagic,

    #[error("vault uses format version {found}, but this build understands up to {supported}; upgrade Kavach")]
    UnsupportedVersion { found: u8, supported: u8 },

    #[error("unsupported cipher {0:?} in vault header")]
    UnsupportedCipher(String),

    #[error("unsupported key-derivation algorithm {0:?} in vault header")]
    UnsupportedKdf(String),

    #[error("incorrect passphrase")]
    BadPassphrase,

    #[error("this vault has no passphrase wrap; unlock it with an identity key instead")]
    NoPassphraseWrap,

    #[error("no such key: {0}")]
    NoSuchKey(String),

    #[error("key already exists: {0} (pass --overwrite to replace it)")]
    KeyExists(String),

    #[error("invalid key name {0:?}: must start with a letter or underscore and contain only letters, digits, and underscores")]
    InvalidKeyName(String),

    #[error("invalid .env syntax on line {line}: {reason}")]
    DotenvParse { line: usize, reason: String },

    #[error("vault header is malformed: {0}")]
    MalformedHeader(String),

    #[error("decrypted vault body is not valid Kavach data (wrong key, or a bug)")]
    MalformedBody,

    #[error("io error on {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub(crate) fn io(path: impl AsRef<std::path::Path>, source: std::io::Error) -> Self {
        Error::Io {
            path: path.as_ref().display().to_string(),
            source,
        }
    }

    /// Stable process exit code for this error. The CLI is the only caller,
    /// but the mapping lives here so every front end agrees.
    pub fn exit_code(&self) -> i32 {
        match self {
            Error::VaultNotFound => 2,
            Error::VaultExists(_) => 3,
            Error::BadPassphrase | Error::NoPassphraseWrap => 4,
            Error::NoSuchKey(_) => 5,
            Error::KeyExists(_) | Error::InvalidKeyName(_) => 6,
            Error::Corrupt
            | Error::BadMagic
            | Error::MalformedHeader(_)
            | Error::MalformedBody
            | Error::UnsupportedVersion { .. }
            | Error::UnsupportedCipher(_)
            | Error::UnsupportedKdf(_) => 7,
            Error::DotenvParse { .. } => 8,
            Error::Io { .. } => 1,
        }
    }
}

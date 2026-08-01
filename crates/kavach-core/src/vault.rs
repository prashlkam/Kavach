//! Vault open / mutate / save.
//!
//! Nothing in this module prints, prompts, or exits. That boundary is what lets
//! the CLI, the desktop app, and the CI action share one implementation instead
//! of shelling out to each other.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{self, KdfParams, Key, NONCE_LEN, SALT_LEN};
use crate::error::{Error, Result};
use crate::format::{self, Header, KdfHeader, Wrap};
use crate::fsutil;
use crate::manifest::Manifest;

pub const VAULT_DIR: &str = ".kavach";
pub const VAULT_FILE: &str = "vault.enc";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Secret {
    pub value: String,
    pub created_at: String,
    pub updated_at: String,
    pub version: u32,
}

/// Wipe secret values as they go out of scope rather than leaving them for the
/// allocator to hand to the next caller. This is the concrete benefit Rust buys
/// over the original Node design, where GC-managed strings cannot be scrubbed.
impl Drop for Secret {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Body {
    #[serde(default)]
    secrets: BTreeMap<String, Secret>,
}

/// Metadata about one key. Never contains the value.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyInfo {
    pub name: String,
    pub created_at: String,
    pub updated_at: String,
    pub version: u32,
}

pub fn now_rfc3339() -> String {
    use time::format_description::well_known::Rfc3339;
    time::OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

/// Keys become environment variable names, so they are constrained to what a
/// shell can actually represent.
pub fn validate_key_name(name: &str) -> Result<()> {
    let mut chars = name.chars();
    let ok = match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {
            chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        }
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidKeyName(name.to_string()))
    }
}

/// A vault that has been read from disk but not decrypted.
pub struct LockedVault {
    dir: PathBuf,
    container: format::Container,
}

impl LockedVault {
    /// `dir` is the `.kavach` directory itself.
    pub fn open(dir: &Path) -> Result<Self> {
        let path = dir.join(VAULT_FILE);
        let bytes = std::fs::read(&path).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => Error::VaultNotFound,
            _ => Error::io(&path, e),
        })?;
        let container = format::decode(&bytes)?;
        Ok(LockedVault {
            dir: dir.to_path_buf(),
            container,
        })
    }

    pub fn header(&self) -> &Header {
        &self.container.header
    }

    pub fn vault_id(&self) -> &str {
        &self.container.header.vault_id
    }

    /// Derive the KEK and try every passphrase wrap. All passphrase wraps share
    /// the header salt, so the expensive Argon2id step runs exactly once.
    pub fn unlock(self, passphrase: &[u8]) -> Result<Vault> {
        let header = &self.container.header;
        let params = header.kdf.params()?;
        let salt = header.kdf.salt_bytes()?;
        if salt.len() != SALT_LEN {
            return Err(Error::MalformedHeader(format!(
                "salt must be {SALT_LEN} bytes, found {}",
                salt.len()
            )));
        }

        if header.passphrase_wraps().next().is_none() {
            return Err(Error::NoPassphraseWrap);
        }

        let kek = crypto::derive_kek(passphrase, &salt, params)?;

        let mut dek: Option<Key> = None;
        for (_id, nonce_b64, wrapped_b64) in header.passphrase_wraps() {
            let nonce = decode_nonce(nonce_b64)?;
            let wrapped = B64
                .decode(wrapped_b64)
                .map_err(|_| Error::MalformedHeader("wrap is not valid base64".into()))?;
            if let Ok(k) = crypto::unwrap_dek(&kek, &nonce, &wrapped) {
                dek = Some(k);
                break;
            }
        }
        let dek = dek.ok_or(Error::BadPassphrase)?;
        self.unlock_with_dek(dek)
    }

    /// Unlock with a DEK recovered from a cached session (Phase 2) rather than a
    /// passphrase. A failure here is corruption, not a bad passphrase — the key
    /// already proved itself when it was cached.
    pub fn unlock_with_dek(self, dek: Key) -> Result<Vault> {
        let plaintext = crypto::open(
            &dek,
            &self.container.nonce,
            &self.container.ciphertext,
            &self.container.aad,
            Error::Corrupt,
        )?;

        let body: Body =
            serde_json::from_slice(&plaintext).map_err(|_| Error::MalformedBody)?;

        Ok(Vault {
            dir: self.dir,
            header: self.container.header,
            dek,
            body,
        })
    }
}

fn decode_nonce(b64: &str) -> Result<[u8; NONCE_LEN]> {
    let raw = B64
        .decode(b64)
        .map_err(|_| Error::MalformedHeader("nonce is not valid base64".into()))?;
    if raw.len() != NONCE_LEN {
        return Err(Error::MalformedHeader(format!(
            "nonce must be {NONCE_LEN} bytes, found {}",
            raw.len()
        )));
    }
    let mut n = [0u8; NONCE_LEN];
    n.copy_from_slice(&raw);
    Ok(n)
}

/// An unlocked vault. Holds the DEK and the decrypted body in memory; both are
/// wiped on drop.
pub struct Vault {
    dir: PathBuf,
    header: Header,
    dek: Key,
    body: Body,
}

impl Vault {
    /// Create a brand new vault. `dir` is the `.kavach` directory to create.
    pub fn create(dir: &Path, passphrase: &[u8], params: KdfParams) -> Result<Vault> {
        if dir.join(VAULT_FILE).exists() {
            return Err(Error::VaultExists(dir.display().to_string()));
        }
        fsutil::create_private_dir(dir)?;

        let salt = crypto::random_salt();
        let dek = crypto::random_key();
        let kek = crypto::derive_kek(passphrase, &salt, params)?;
        let (nonce, wrapped) = crypto::wrap_dek(&kek, &dek)?;

        let now = now_rfc3339();
        let header = Header {
            v: format::FORMAT_VERSION,
            vault_id: ulid::Ulid::generate().to_string(),
            cipher: format::CIPHER.to_string(),
            kdf: KdfHeader::new(params, &salt),
            wraps: vec![Wrap::Passphrase {
                id: "pass-0".to_string(),
                nonce: B64.encode(nonce),
                wrapped: B64.encode(&wrapped),
            }],
            created_at: now.clone(),
            updated_at: now,
        };

        let mut vault = Vault {
            dir: dir.to_path_buf(),
            header,
            dek,
            body: Body::default(),
        };
        vault.save()?;
        Ok(vault)
    }

    pub fn vault_id(&self) -> &str {
        &self.header.vault_id
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The data-encryption key, for handing to a session cache. Callers must not
    /// write it anywhere a passphrase would not be acceptable.
    pub fn dek(&self) -> &Key {
        &self.dek
    }

    pub fn get(&self, key: &str) -> Result<&str> {
        self.body
            .secrets
            .get(key)
            .map(|s| s.value.as_str())
            .ok_or_else(|| Error::NoSuchKey(key.to_string()))
    }

    pub fn contains(&self, key: &str) -> bool {
        self.body.secrets.contains_key(key)
    }

    pub fn set(&mut self, key: &str, value: &str, overwrite: bool) -> Result<()> {
        validate_key_name(key)?;
        let now = now_rfc3339();
        match self.body.secrets.get_mut(key) {
            Some(existing) => {
                if !overwrite {
                    return Err(Error::KeyExists(key.to_string()));
                }
                existing.value.zeroize();
                existing.value = value.to_string();
                existing.updated_at = now;
                existing.version += 1;
            }
            None => {
                self.body.secrets.insert(
                    key.to_string(),
                    Secret {
                        value: value.to_string(),
                        created_at: now.clone(),
                        updated_at: now,
                        version: 1,
                    },
                );
            }
        }
        Ok(())
    }

    pub fn remove(&mut self, key: &str) -> Result<()> {
        self.body
            .secrets
            .remove(key)
            .map(|_| ())
            .ok_or_else(|| Error::NoSuchKey(key.to_string()))
    }

    /// Key metadata, sorted by name. Never includes values.
    pub fn keys(&self) -> Vec<KeyInfo> {
        self.body
            .secrets
            .iter()
            .map(|(name, s)| KeyInfo {
                name: name.clone(),
                created_at: s.created_at.clone(),
                updated_at: s.updated_at.clone(),
                version: s.version,
            })
            .collect()
    }

    pub fn len(&self) -> usize {
        self.body.secrets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.body.secrets.is_empty()
    }

    /// Name/value pairs for injection into a child process environment.
    pub fn env_pairs(&self) -> Vec<(String, String)> {
        self.body
            .secrets
            .iter()
            .map(|(k, s)| (k.clone(), s.value.clone()))
            .collect()
    }

    /// Re-derive the KEK from a new passphrase and re-wrap the DEK. The body is
    /// not touched, so this is O(1) in the number of secrets.
    pub fn rotate_passphrase(&mut self, new_passphrase: &[u8], params: KdfParams) -> Result<()> {
        let salt = crypto::random_salt();
        let kek = crypto::derive_kek(new_passphrase, &salt, params)?;
        let (nonce, wrapped) = crypto::wrap_dek(&kek, &self.dek)?;

        self.header.kdf = KdfHeader::new(params, &salt);
        // Replace every passphrase wrap; non-passphrase wraps (Phase 3
        // recipients) are untouched because they wrap the same unchanged DEK.
        self.header.wraps.retain(|w| !matches!(w, Wrap::Passphrase { .. }));
        self.header.wraps.push(Wrap::Passphrase {
            id: "pass-0".to_string(),
            nonce: B64.encode(nonce),
            wrapped: B64.encode(&wrapped),
        });
        self.save()
    }

    /// Serialize, encrypt, and write the vault plus its manifest cache.
    pub fn save(&mut self) -> Result<()> {
        self.header.updated_at = now_rfc3339();

        // The prefix we hand to the AEAD must be byte-identical to the one we
        // write to disk, so build it exactly once and use it for both.
        let header_bytes = format::serialize_header(&self.header)?;
        let prefix = format::build_prefix(&header_bytes);

        let plaintext = Zeroizing::new(
            serde_json::to_vec(&self.body).map_err(|_| Error::MalformedBody)?,
        );
        let nonce = crypto::random_nonce();
        let ciphertext = crypto::seal(&self.dek, &nonce, &plaintext, &prefix)?;

        let bytes = format::encode_with_prefix(&prefix, &nonce, &ciphertext);
        fsutil::create_private_dir(&self.dir)?;
        fsutil::atomic_write(&self.dir.join(VAULT_FILE), &bytes, 0o600)?;

        let manifest = Manifest::build(&self.header.vault_id, &self.keys(), now_rfc3339());
        manifest.write(&self.dir)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> KdfParams {
        KdfParams::insecure_for_tests()
    }

    #[test]
    fn create_set_save_reopen() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join(VAULT_DIR);

        let mut v = Vault::create(&dir, b"hunter2", params()).unwrap();
        v.set("DB_PASSWORD", "s3cr3t", false).unwrap();
        v.set("API_KEY", "abc123", false).unwrap();
        v.save().unwrap();
        let id = v.vault_id().to_string();
        drop(v);

        let v2 = LockedVault::open(&dir).unwrap().unlock(b"hunter2").unwrap();
        assert_eq!(v2.vault_id(), id);
        assert_eq!(v2.get("DB_PASSWORD").unwrap(), "s3cr3t");
        assert_eq!(v2.get("API_KEY").unwrap(), "abc123");
        assert_eq!(v2.len(), 2);
    }

    #[test]
    fn wrong_passphrase_is_reported_as_such() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join(VAULT_DIR);
        Vault::create(&dir, b"right", params()).unwrap();

        // `Vault` intentionally has no `Debug`, so match on the error side only.
        match LockedVault::open(&dir).unwrap().unlock(b"wrong").err() {
            Some(Error::BadPassphrase) => {}
            other => panic!("expected BadPassphrase, got {other:?}"),
        }
    }

    #[test]
    fn a_single_flipped_byte_anywhere_fails_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join(VAULT_DIR);
        let mut v = Vault::create(&dir, b"pw", params()).unwrap();
        v.set("K", "V", false).unwrap();
        v.save().unwrap();
        drop(v);

        let path = dir.join(VAULT_FILE);
        let original = std::fs::read(&path).unwrap();

        // Sample offsets across magic, version, header, nonce, and ciphertext.
        let offsets: Vec<usize> = (0..original.len()).step_by(7).collect();
        for off in offsets {
            let mut corrupted = original.clone();
            corrupted[off] ^= 0x01;
            std::fs::write(&path, &corrupted).unwrap();

            let result = LockedVault::open(&dir).and_then(|lv| lv.unlock(b"pw"));
            assert!(
                result.is_err(),
                "flipping byte {off} was not detected"
            );
        }
        std::fs::write(&path, &original).unwrap();
        assert!(LockedVault::open(&dir).unwrap().unlock(b"pw").is_ok());
    }

    #[test]
    fn set_without_overwrite_refuses_to_clobber() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join(VAULT_DIR);
        let mut v = Vault::create(&dir, b"pw", params()).unwrap();
        v.set("K", "one", false).unwrap();
        assert!(matches!(v.set("K", "two", false), Err(Error::KeyExists(_))));
        v.set("K", "two", true).unwrap();
        assert_eq!(v.get("K").unwrap(), "two");
        assert_eq!(v.keys()[0].version, 2);
    }

    #[test]
    fn rotate_passphrase_keeps_secrets_and_invalidates_old_passphrase() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join(VAULT_DIR);
        let mut v = Vault::create(&dir, b"old", params()).unwrap();
        v.set("K", "V", false).unwrap();
        v.rotate_passphrase(b"new", params()).unwrap();
        drop(v);

        assert!(LockedVault::open(&dir).unwrap().unlock(b"old").is_err());
        let v2 = LockedVault::open(&dir).unwrap().unlock(b"new").unwrap();
        assert_eq!(v2.get("K").unwrap(), "V");
    }

    #[test]
    fn dek_unlock_path_matches_passphrase_path() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join(VAULT_DIR);
        let mut v = Vault::create(&dir, b"pw", params()).unwrap();
        v.set("K", "V", false).unwrap();
        v.save().unwrap();
        let dek = v.dek().clone();
        drop(v);

        let v2 = LockedVault::open(&dir).unwrap().unlock_with_dek(dek).unwrap();
        assert_eq!(v2.get("K").unwrap(), "V");
    }

    #[test]
    fn manifest_never_contains_values() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join(VAULT_DIR);
        let mut v = Vault::create(&dir, b"pw", params()).unwrap();
        v.set("DB_PASSWORD", "extremely-secret-value", false).unwrap();
        v.save().unwrap();

        let raw = std::fs::read_to_string(dir.join("manifest.json")).unwrap();
        assert!(raw.contains("DB_PASSWORD"));
        assert!(!raw.contains("extremely-secret-value"));
    }

    #[test]
    fn vault_file_never_contains_plaintext_values() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join(VAULT_DIR);
        let mut v = Vault::create(&dir, b"pw", params()).unwrap();
        v.set("DB_PASSWORD", "extremely-secret-value", false).unwrap();
        v.save().unwrap();

        let raw = std::fs::read(dir.join(VAULT_FILE)).unwrap();
        let needle = b"extremely-secret-value";
        assert!(
            !raw.windows(needle.len()).any(|w| w == needle),
            "plaintext value found in vault.enc"
        );
        // The key name is also inside the encrypted body.
        let name = b"DB_PASSWORD";
        assert!(!raw.windows(name.len()).any(|w| w == name));
    }

    #[test]
    fn key_name_validation() {
        assert!(validate_key_name("DB_PASSWORD").is_ok());
        assert!(validate_key_name("_private").is_ok());
        assert!(validate_key_name("a1").is_ok());
        assert!(validate_key_name("1abc").is_err());
        assert!(validate_key_name("has-dash").is_err());
        assert!(validate_key_name("has space").is_err());
        assert!(validate_key_name("").is_err());
        assert!(validate_key_name("has=equals").is_err());
    }

    #[test]
    fn double_init_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join(VAULT_DIR);
        Vault::create(&dir, b"pw", params()).unwrap();
        assert!(matches!(
            Vault::create(&dir, b"pw", params()),
            Err(Error::VaultExists(_))
        ));
    }
}

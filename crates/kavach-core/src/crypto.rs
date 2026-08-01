//! The only module in Kavach that touches cryptographic primitives.
//!
//! Design notes:
//! - AEAD is XChaCha20-Poly1305. Its 24-byte nonce means random nonces are safe
//!   without any counter or state, which is why it is used here instead of the
//!   AES-256-GCM named in the original proposal.
//! - Key material is always `Zeroizing`, so it is wiped on drop and the compiler
//!   is not permitted to elide the wipe.
//! - Nothing here reads or writes files, prompts, or prints.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const SALT_LEN: usize = 16;

/// A 32-byte symmetric key (KEK or DEK), wiped on drop.
pub type Key = Zeroizing<[u8; KEY_LEN]>;

/// Argon2id cost parameters. Stored in the vault header so a vault created with
/// weak parameters can be upgraded in place by re-wrapping, and so a vault
/// created on a strong machine still opens on a weak one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Memory cost in KiB.
    pub m_cost: u32,
    /// Iterations.
    pub t_cost: u32,
    /// Degree of parallelism.
    pub p_cost: u32,
}

impl Default for KdfParams {
    /// 128 MiB / 3 passes / 4 lanes.
    ///
    /// Deliberately expensive: this is the work factor an attacker with the
    /// vault file has to pay per passphrase guess. It costs the legitimate user
    /// one unlock per session, which is what the session cache exists to amortize.
    fn default() -> Self {
        KdfParams {
            m_cost: 128 * 1024,
            t_cost: 3,
            p_cost: 4,
        }
    }
}

impl KdfParams {
    /// Fast parameters for tests only. Never write these to a real vault.
    #[doc(hidden)]
    pub fn insecure_for_tests() -> Self {
        KdfParams {
            m_cost: 8,
            t_cost: 1,
            p_cost: 1,
        }
    }
}

/// Fill a fixed-size buffer from the OS CSPRNG.
///
/// A failure here means the system entropy source is broken; there is no
/// sensible fallback, so it panics rather than producing predictable keys.
pub fn random<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).expect("OS random number generator unavailable");
    buf
}

pub fn random_key() -> Key {
    Zeroizing::new(random::<KEY_LEN>())
}

pub fn random_nonce() -> [u8; NONCE_LEN] {
    random::<NONCE_LEN>()
}

pub fn random_salt() -> [u8; SALT_LEN] {
    random::<SALT_LEN>()
}

/// Derive a key-encryption key from a passphrase with Argon2id.
pub fn derive_kek(passphrase: &[u8], salt: &[u8], params: KdfParams) -> Result<Key> {
    let p = Params::new(
        params.m_cost,
        params.t_cost,
        params.p_cost,
        Some(KEY_LEN),
    )
    .map_err(|e| Error::MalformedHeader(format!("invalid Argon2 parameters: {e}")))?;

    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let mut out: Key = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(passphrase, salt, out.as_mut())
        .map_err(|e| Error::MalformedHeader(format!("key derivation failed: {e}")))?;
    Ok(out)
}

/// Encrypt `plaintext` under `key`, binding `aad` into the authentication tag.
///
/// Callers pass the vault header bytes as `aad`, which is what makes header
/// tampering (downgrading KDF parameters, deleting a wrap) fail the open.
pub fn seal(key: &Key, nonce: &[u8; NONCE_LEN], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref())
        .map_err(|_| Error::MalformedBody)?;
    cipher
        .encrypt(XNonce::from_slice(nonce), Payload { msg: plaintext, aad })
        .map_err(|_| Error::MalformedBody)
}

/// Decrypt and verify. `on_failure` distinguishes "wrong passphrase" from
/// "corrupt vault" — cryptographically both are the same tag mismatch, but they
/// mean very different things to a user, and only the caller knows which layer
/// it is unwrapping.
pub fn open(
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
    aad: &[u8],
    on_failure: Error,
) -> Result<Zeroizing<Vec<u8>>> {
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref())
        .map_err(|_| Error::MalformedBody)?;
    let pt = cipher
        .decrypt(XNonce::from_slice(nonce), Payload { msg: ciphertext, aad })
        .map_err(|_| on_failure)?;
    Ok(Zeroizing::new(pt))
}

/// Wrap a DEK under a KEK. Returns (nonce, wrapped).
pub fn wrap_dek(kek: &Key, dek: &Key) -> Result<([u8; NONCE_LEN], Vec<u8>)> {
    let nonce = random_nonce();
    let wrapped = seal(kek, &nonce, dek.as_ref(), b"kavach-dek-wrap-v1")?;
    Ok((nonce, wrapped))
}

/// Unwrap a DEK. A tag mismatch here means the passphrase was wrong.
pub fn unwrap_dek(kek: &Key, nonce: &[u8; NONCE_LEN], wrapped: &[u8]) -> Result<Key> {
    let pt = open(kek, nonce, wrapped, b"kavach-dek-wrap-v1", Error::BadPassphrase)?;
    if pt.len() != KEY_LEN {
        return Err(Error::Corrupt);
    }
    let mut dek: Key = Zeroizing::new([0u8; KEY_LEN]);
    dek.copy_from_slice(&pt);
    Ok(dek)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_round_trip() {
        let key = random_key();
        let nonce = random_nonce();
        let ct = seal(&key, &nonce, b"hello", b"aad").unwrap();
        let pt = open(&key, &nonce, &ct, b"aad", Error::Corrupt).unwrap();
        assert_eq!(&pt[..], b"hello");
    }

    #[test]
    fn wrong_aad_fails() {
        let key = random_key();
        let nonce = random_nonce();
        let ct = seal(&key, &nonce, b"hello", b"aad").unwrap();
        assert!(open(&key, &nonce, &ct, b"different", Error::Corrupt).is_err());
    }

    #[test]
    fn flipped_ciphertext_byte_fails() {
        let key = random_key();
        let nonce = random_nonce();
        let mut ct = seal(&key, &nonce, b"hello", b"aad").unwrap();
        ct[0] ^= 1;
        assert!(open(&key, &nonce, &ct, b"aad", Error::Corrupt).is_err());
    }

    #[test]
    fn dek_wrap_round_trip() {
        let kek = random_key();
        let dek = random_key();
        let (nonce, wrapped) = wrap_dek(&kek, &dek).unwrap();
        let out = unwrap_dek(&kek, &nonce, &wrapped).unwrap();
        assert_eq!(dek.as_ref(), out.as_ref());
    }

    #[test]
    fn wrong_kek_reports_bad_passphrase() {
        let kek = random_key();
        let other = random_key();
        let dek = random_key();
        let (nonce, wrapped) = wrap_dek(&kek, &dek).unwrap();
        match unwrap_dek(&other, &nonce, &wrapped) {
            Err(Error::BadPassphrase) => {}
            other => panic!("expected BadPassphrase, got {other:?}"),
        }
    }

    #[test]
    fn kdf_is_deterministic_and_salt_dependent() {
        let p = KdfParams::insecure_for_tests();
        let salt = [7u8; SALT_LEN];
        let a = derive_kek(b"correct horse", &salt, p).unwrap();
        let b = derive_kek(b"correct horse", &salt, p).unwrap();
        assert_eq!(a.as_ref(), b.as_ref());

        let c = derive_kek(b"correct horse", &[8u8; SALT_LEN], p).unwrap();
        assert_ne!(a.as_ref(), c.as_ref());

        let d = derive_kek(b"wrong horse", &salt, p).unwrap();
        assert_ne!(a.as_ref(), d.as_ref());
    }
}

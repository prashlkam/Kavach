//! The `.kavach/vault.enc` binary container.
//!
//! ```text
//! offset   size    field
//! 0        7       magic  b"KAVACH\x1f"
//! 7        1       format version (u8)
//! 8        4       header length (u32 LE)
//! 12       hlen    header (UTF-8 JSON)      <- passed verbatim as AEAD associated data
//! 12+hlen  24      nonce
//! ...      rest    ciphertext || 16-byte Poly1305 tag
//! ```
//!
//! Everything before the nonce — magic, version byte, length prefix, and header
//! JSON — is cleartext but *authenticated*: the whole prefix is fed to the AEAD
//! as associated data. Editing the KDF cost, swapping the salt, deleting a
//! recipient wrap, or downgrading the version byte all make the body fail to
//! open rather than silently succeeding.
//!
//! Authenticating the *whole* prefix rather than just the JSON matters: the
//! version byte lives outside the JSON, so header-only AAD would let an attacker
//! flip it undetected.
//!
//! `decode` therefore returns the prefix's **raw bytes**, not a re-serialization.
//! Round-tripping through serde could reorder keys or change whitespace, and the
//! AAD would no longer match what was signed.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::crypto::{KdfParams, NONCE_LEN, SALT_LEN};
use crate::error::{Error, Result};

pub const MAGIC: &[u8; 7] = b"KAVACH\x1f";
pub const FORMAT_VERSION: u8 = 1;
pub const CIPHER: &str = "xchacha20poly1305";
pub const KDF_ALG: &str = "argon2id";

/// Refuse absurd header lengths before allocating.
const MAX_HEADER_LEN: u32 = 1 << 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfHeader {
    pub alg: String,
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    /// base64
    pub salt: String,
}

impl KdfHeader {
    pub fn new(params: KdfParams, salt: &[u8; SALT_LEN]) -> Self {
        KdfHeader {
            alg: KDF_ALG.to_string(),
            m_cost: params.m_cost,
            t_cost: params.t_cost,
            p_cost: params.p_cost,
            salt: B64.encode(salt),
        }
    }

    pub fn params(&self) -> Result<KdfParams> {
        if self.alg != KDF_ALG {
            return Err(Error::UnsupportedKdf(self.alg.clone()));
        }
        Ok(KdfParams {
            m_cost: self.m_cost,
            t_cost: self.t_cost,
            p_cost: self.p_cost,
        })
    }

    pub fn salt_bytes(&self) -> Result<Vec<u8>> {
        B64.decode(&self.salt)
            .map_err(|_| Error::MalformedHeader("salt is not valid base64".into()))
    }
}

/// One way of getting at the DEK. A vault always has at least one.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Wrap {
    /// DEK sealed under an Argon2id-derived KEK.
    Passphrase {
        id: String,
        /// base64
        nonce: String,
        /// base64
        wrapped: String,
    },
    /// Phase 3: DEK sealed to an age X25519 recipient. Parsed and preserved by
    /// this build so that a shared vault round-trips losslessly through an
    /// older client, but not yet usable for unlocking.
    Age {
        id: String,
        recipient: String,
        /// base64
        wrapped: String,
    },
}

impl Wrap {
    pub fn id(&self) -> &str {
        match self {
            Wrap::Passphrase { id, .. } | Wrap::Age { id, .. } => id,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Header {
    pub v: u8,
    pub vault_id: String,
    pub cipher: String,
    pub kdf: KdfHeader,
    pub wraps: Vec<Wrap>,
    pub created_at: String,
    pub updated_at: String,
}

impl Header {
    pub fn check_supported(&self) -> Result<()> {
        if self.v > FORMAT_VERSION {
            return Err(Error::UnsupportedVersion {
                found: self.v,
                supported: FORMAT_VERSION,
            });
        }
        if self.cipher != CIPHER {
            return Err(Error::UnsupportedCipher(self.cipher.clone()));
        }
        Ok(())
    }

    pub fn passphrase_wraps(&self) -> impl Iterator<Item = (&String, &String, &String)> {
        self.wraps.iter().filter_map(|w| match w {
            Wrap::Passphrase { id, nonce, wrapped } => Some((id, nonce, wrapped)),
            _ => None,
        })
    }
}

/// A decoded container. `aad` is the exact on-disk prefix, kept because it — not
/// the parsed struct — is the AEAD associated data.
pub struct Container {
    pub header: Header,
    pub aad: Vec<u8>,
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

/// Build the authenticated prefix: magic || version || len || header JSON.
///
/// The same function produces the bytes that are written to disk and the bytes
/// handed to the AEAD, so the two can never drift apart.
pub fn build_prefix(header_bytes: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(12 + header_bytes.len());
    p.extend_from_slice(MAGIC);
    p.push(FORMAT_VERSION);
    p.extend_from_slice(&(header_bytes.len() as u32).to_le_bytes());
    p.extend_from_slice(header_bytes);
    p
}

pub fn encode_with_prefix(prefix: &[u8], nonce: &[u8; NONCE_LEN], ciphertext: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(prefix.len() + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(prefix);
    out.extend_from_slice(nonce);
    out.extend_from_slice(ciphertext);
    out
}

pub fn serialize_header(header: &Header) -> Result<Vec<u8>> {
    serde_json::to_vec(header)
        .map_err(|e| Error::MalformedHeader(format!("could not serialize header: {e}")))
}

pub fn decode(bytes: &[u8]) -> Result<Container> {
    if bytes.len() < 12 {
        return Err(Error::BadMagic);
    }
    if &bytes[..7] != MAGIC {
        return Err(Error::BadMagic);
    }
    let version = bytes[7];
    if version > FORMAT_VERSION {
        return Err(Error::UnsupportedVersion {
            found: version,
            supported: FORMAT_VERSION,
        });
    }

    let hlen = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if hlen > MAX_HEADER_LEN {
        return Err(Error::MalformedHeader(format!(
            "header length {hlen} exceeds the {MAX_HEADER_LEN}-byte limit"
        )));
    }
    let hlen = hlen as usize;

    let header_end = 12usize
        .checked_add(hlen)
        .ok_or_else(|| Error::MalformedHeader("header length overflows".into()))?;
    if bytes.len() < header_end + NONCE_LEN {
        return Err(Error::Corrupt);
    }

    let header_bytes = &bytes[12..header_end];
    let header: Header = serde_json::from_slice(header_bytes)
        .map_err(|e| Error::MalformedHeader(e.to_string()))?;
    header.check_supported()?;

    // The framing version and the header's own version field must agree.
    // Tampering with either is already caught by the AEAD, but disagreeing
    // values mean the file is malformed regardless of the key.
    if header.v != version {
        return Err(Error::MalformedHeader(format!(
            "framing version {version} disagrees with header version {}",
            header.v
        )));
    }

    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&bytes[header_end..header_end + NONCE_LEN]);
    let ciphertext = bytes[header_end + NONCE_LEN..].to_vec();
    if ciphertext.len() < 16 {
        return Err(Error::Corrupt);
    }

    Ok(Container {
        header,
        aad: bytes[..header_end].to_vec(),
        nonce,
        ciphertext,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto;

    fn sample_header() -> Header {
        Header {
            v: FORMAT_VERSION,
            vault_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
            cipher: CIPHER.into(),
            kdf: KdfHeader::new(KdfParams::default(), &[1u8; SALT_LEN]),
            wraps: vec![Wrap::Passphrase {
                id: "pass-0".into(),
                nonce: B64.encode([2u8; NONCE_LEN]),
                wrapped: B64.encode([3u8; 48]),
            }],
            created_at: "2026-08-01T00:00:00Z".into(),
            updated_at: "2026-08-01T00:00:00Z".into(),
        }
    }

    fn encode_sample(h: &Header, nonce: &[u8; NONCE_LEN], ct: &[u8]) -> Vec<u8> {
        let hb = serialize_header(h).unwrap();
        encode_with_prefix(&build_prefix(&hb), nonce, ct)
    }

    #[test]
    fn round_trip() {
        let h = sample_header();
        let nonce = [9u8; NONCE_LEN];
        let ct = vec![4u8; 64];
        let bytes = encode_sample(&h, &nonce, &ct);
        let c = decode(&bytes).unwrap();
        assert_eq!(c.header.vault_id, h.vault_id);
        assert_eq!(c.nonce, nonce);
        assert_eq!(c.ciphertext, ct);
    }

    #[test]
    fn aad_is_the_exact_on_disk_prefix() {
        let h = sample_header();
        let bytes = encode_sample(&h, &[0u8; NONCE_LEN], &[0u8; 32]);
        let c = decode(&bytes).unwrap();
        assert_eq!(&bytes[..c.aad.len()], &c.aad[..]);
        // The prefix must cover magic, version, and length — not just the JSON.
        assert_eq!(&c.aad[..7], MAGIC);
        assert_eq!(c.aad[7], FORMAT_VERSION);
    }

    #[test]
    fn rejects_bad_magic() {
        let mut bytes = encode_sample(&sample_header(), &[0u8; NONCE_LEN], &[0u8; 32]);
        bytes[0] = b'X';
        assert!(matches!(decode(&bytes), Err(Error::BadMagic)));
    }

    #[test]
    fn rejects_future_version() {
        let mut bytes = encode_sample(&sample_header(), &[0u8; NONCE_LEN], &[0u8; 32]);
        bytes[7] = 99;
        assert!(matches!(
            decode(&bytes),
            Err(Error::UnsupportedVersion { found: 99, .. })
        ));
    }

    /// A downgrade of the framing version byte must not slip through. It sits
    /// outside the header JSON, so only whole-prefix authentication catches it.
    #[test]
    fn rejects_framing_version_downgrade() {
        let mut bytes = encode_sample(&sample_header(), &[0u8; NONCE_LEN], &[0u8; 32]);
        bytes[7] = 0;
        assert!(matches!(decode(&bytes), Err(Error::MalformedHeader(_))));
    }

    #[test]
    fn rejects_truncated_file() {
        let bytes = encode_sample(&sample_header(), &[0u8; NONCE_LEN], &[0u8; 32]);
        for cut in [0, 5, 11, 13, 20] {
            let truncated = &bytes[..cut.min(bytes.len())];
            assert!(decode(truncated).is_err(), "expected error at cut {cut}");
        }
    }

    #[test]
    fn absurd_header_length_is_rejected_without_allocating() {
        let mut bytes = encode_sample(&sample_header(), &[0u8; NONCE_LEN], &[0u8; 32]);
        bytes[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(decode(&bytes), Err(Error::MalformedHeader(_))));
    }

    /// Tampering with the header must break the body's authentication tag.
    #[test]
    fn header_is_authenticated() {
        let key = crypto::random_key();
        let mut h = sample_header();
        let prefix = build_prefix(&serialize_header(&h).unwrap());
        let nonce = crypto::random_nonce();
        let ct = crypto::seal(&key, &nonce, b"body", &prefix).unwrap();

        // Attacker downgrades the KDF cost from the real default to something
        // brute-forceable. Note the sample header must NOT already use this
        // value, or the test would compare a header against itself.
        assert_ne!(h.kdf.m_cost, 8);
        h.kdf.m_cost = 8;
        let tampered = build_prefix(&serialize_header(&h).unwrap());
        assert!(crypto::open(&key, &nonce, &ct, &tampered, Error::Corrupt).is_err());
    }
}

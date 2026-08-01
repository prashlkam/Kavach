//! The unencrypted `.kavach/manifest.json` cache.
//!
//! This exists so `kavach list` can show key names without an unlock. It is
//! **untrusted**: it is not authenticated, so anything with write access to the
//! project can add, remove, or rename entries in it. Two consequences are load
//! bearing and are documented in `docs/THREAT-MODEL.md`:
//!
//! 1. Key *names* are not confidential.
//! 2. Nothing security-relevant may ever be decided from this file. The
//!    authoritative key list lives inside the encrypted body; after an unlock,
//!    [`Manifest::diverges_from`] reports disagreement so the CLI can warn.
//!
//! Value lengths are deliberately not stored — they leak more than names do.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::vault::KeyInfo;

pub const MANIFEST_FILE: &str = "manifest.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestKey {
    pub name: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub vault_id: String,
    pub generated_at: String,
    pub keys: Vec<ManifestKey>,
}

impl Manifest {
    pub fn build(vault_id: &str, keys: &[KeyInfo], generated_at: String) -> Self {
        Manifest {
            vault_id: vault_id.to_string(),
            generated_at,
            keys: keys
                .iter()
                .map(|k| ManifestKey {
                    name: k.name.clone(),
                    updated_at: k.updated_at.clone(),
                })
                .collect(),
        }
    }

    pub fn load(dir: &Path) -> Result<Self> {
        let path = dir.join(MANIFEST_FILE);
        let bytes = std::fs::read(&path).map_err(|e| Error::io(&path, e))?;
        serde_json::from_slice(&bytes).map_err(|e| {
            Error::MalformedHeader(format!("manifest.json is not valid JSON: {e}"))
        })
    }

    pub fn write(&self, dir: &Path) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| Error::MalformedHeader(e.to_string()))?;
        crate::fsutil::atomic_write(&dir.join(MANIFEST_FILE), &bytes, 0o644)
    }

    /// Key names present in the manifest but not in the authoritative body, and
    /// vice versa. Empty means the cache is honest.
    pub fn diverges_from(&self, truth: &[KeyInfo]) -> Option<(Vec<String>, Vec<String>)> {
        let mine: std::collections::BTreeSet<&str> =
            self.keys.iter().map(|k| k.name.as_str()).collect();
        let theirs: std::collections::BTreeSet<&str> =
            truth.iter().map(|k| k.name.as_str()).collect();

        let only_in_manifest: Vec<String> =
            mine.difference(&theirs).map(|s| s.to_string()).collect();
        let only_in_vault: Vec<String> =
            theirs.difference(&mine).map(|s| s.to_string()).collect();

        if only_in_manifest.is_empty() && only_in_vault.is_empty() {
            None
        } else {
            Some((only_in_manifest, only_in_vault))
        }
    }
}

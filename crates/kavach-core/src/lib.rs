//! Kavach core — the vault format, crypto, and storage.
//!
//! This crate is the single implementation shared by the CLI, the desktop app,
//! and (Phase 4) the CI action. To keep that true it must never print, prompt,
//! or exit: it returns [`Error`] values and lets each front end decide how to
//! present them.

#![forbid(unsafe_code)]

pub mod crypto;
pub mod discovery;
pub mod dotenv;
pub mod error;
pub mod format;
pub(crate) mod fsutil;
pub mod manifest;
pub mod vault;

pub use crypto::KdfParams;
pub use error::{Error, Result};
pub use manifest::Manifest;
pub use vault::{KeyInfo, LockedVault, Vault, VAULT_DIR, VAULT_FILE};

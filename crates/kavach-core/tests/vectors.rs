//! Frozen format vectors.
//!
//! `tests/vectors/` holds real encrypted vaults produced by past versions of
//! Kavach. Every build must still open all of them. This is the single test that
//! stops a release from bricking somebody's secrets: unit tests round-trip the
//! current code against itself and would happily pass if the format silently
//! changed, but these files cannot change.
//!
//! **Never regenerate a committed vector to make a failing test pass.** A
//! failure here means either a real compatibility break, or a deliberate format
//! change that needs a new version byte and a *new* vector alongside the old one.
//!
//! To add a vector for a new format version, run:
//!
//! ```text
//! cargo test -p kavach-core --test vectors -- --ignored regenerate
//! ```
//!
//! and commit the file it writes.

use std::path::{Path, PathBuf};

use kavach_core::{KdfParams, LockedVault, Vault};

/// The vectors use deliberately weak KDF parameters so the suite stays fast.
/// Format compatibility is what is under test here, not work factor — and the
/// parameters live in each file's own header, so this cannot affect real vaults.
const VECTOR_PASSPHRASE: &[u8] = b"vector passphrase";

fn vectors_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors")
}

/// Copy a frozen vector into a scratch directory and open it there, so the test
/// can never modify the committed file.
fn open_vector(name: &str) -> Vault {
    let src = vectors_dir().join(name);
    assert!(
        src.exists(),
        "missing format vector {}. It must be committed, not generated on demand.",
        src.display()
    );

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join(".kavach");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::copy(&src, dir.join("vault.enc")).unwrap();

    let vault = LockedVault::open(&dir)
        .unwrap_or_else(|e| panic!("could not read vector {name}: {e}"))
        .unlock(VECTOR_PASSPHRASE)
        .unwrap_or_else(|e| panic!("could not unlock vector {name}: {e}"));

    // Keep the temp dir alive until after the unlock.
    std::mem::forget(tmp);
    vault
}

#[test]
fn v1_basic_vector_still_opens() {
    let vault = open_vector("v1/basic.enc");

    assert_eq!(vault.get("DB_PASSWORD").unwrap(), "hunter2");
    assert_eq!(vault.get("API_KEY").unwrap(), "sk-test-0123456789");
    assert_eq!(
        vault.get("MULTILINE").unwrap(),
        "-----BEGIN KEY-----\nabc\ndef\n-----END KEY-----"
    );
    assert_eq!(vault.get("EMPTY").unwrap(), "");
    assert_eq!(vault.get("UNICODE").unwrap(), "पासवर्ड — ✓");
    assert_eq!(vault.len(), 5);
}

#[test]
fn v1_basic_vector_rejects_the_wrong_passphrase() {
    let src = vectors_dir().join("v1/basic.enc");
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join(".kavach");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::copy(&src, dir.join("vault.enc")).unwrap();

    assert!(LockedVault::open(&dir).unwrap().unlock(b"wrong").is_err());
}

/// Writes `tests/vectors/v1/basic.enc`. Ignored by default — run it only when
/// introducing a *new* format version, and never to repair a failing vector.
#[test]
#[ignore = "regenerates a committed format vector; run deliberately"]
fn regenerate_v1_vector() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join(".kavach");

    let mut vault = Vault::create(
        &dir,
        VECTOR_PASSPHRASE,
        KdfParams::insecure_for_tests(),
    )
    .unwrap();
    vault.set("DB_PASSWORD", "hunter2", false).unwrap();
    vault.set("API_KEY", "sk-test-0123456789", false).unwrap();
    vault
        .set(
            "MULTILINE",
            "-----BEGIN KEY-----\nabc\ndef\n-----END KEY-----",
            false,
        )
        .unwrap();
    vault.set("EMPTY", "", false).unwrap();
    vault.set("UNICODE", "पासवर्ड — ✓", false).unwrap();
    vault.save().unwrap();

    let out = vectors_dir().join("v1");
    std::fs::create_dir_all(&out).unwrap();
    let dest = out.join("basic.enc");
    std::fs::copy(dir.join("vault.enc"), &dest).unwrap();
    eprintln!("wrote {}", dest.display());
}

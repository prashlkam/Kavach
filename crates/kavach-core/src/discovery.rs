//! Finding the vault that applies to the current directory.

use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::vault::{VAULT_DIR, VAULT_FILE};

pub const VAULT_ENV_OVERRIDE: &str = "KAVACH_VAULT";

/// Walk up from `start` looking for a `.kavach/vault.enc`.
///
/// The search stops at the first directory containing `.git`, so a project
/// without its own vault never silently picks up one belonging to a parent
/// directory outside the repository.
pub fn find_vault_dir(start: &Path) -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os(VAULT_ENV_OVERRIDE) {
        let p = PathBuf::from(explicit);
        return p.join(VAULT_FILE).exists().then_some(p);
    }

    let mut cur = Some(start);
    while let Some(dir) = cur {
        let candidate = dir.join(VAULT_DIR);
        if candidate.join(VAULT_FILE).exists() {
            return Some(candidate);
        }
        if dir.join(".git").exists() {
            return None;
        }
        cur = dir.parent();
    }
    None
}

pub fn require_vault_dir(start: &Path) -> Result<PathBuf> {
    find_vault_dir(start).ok_or(Error::VaultNotFound)
}

/// Where `kavach init` should place a new vault: always the current directory.
pub fn vault_dir_for_init(cwd: &Path) -> PathBuf {
    cwd.join(VAULT_DIR)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_vault_in_a_parent_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join(VAULT_DIR)).unwrap();
        std::fs::write(root.join(VAULT_DIR).join(VAULT_FILE), b"x").unwrap();

        let nested = root.join("a/b/c");
        std::fs::create_dir_all(&nested).unwrap();

        assert_eq!(
            find_vault_dir(&nested).unwrap().canonicalize().unwrap(),
            root.join(VAULT_DIR).canonicalize().unwrap()
        );
    }

    #[test]
    fn stops_at_a_git_boundary() {
        let tmp = tempfile::tempdir().unwrap();
        let outer = tmp.path();
        std::fs::create_dir_all(outer.join(VAULT_DIR)).unwrap();
        std::fs::write(outer.join(VAULT_DIR).join(VAULT_FILE), b"x").unwrap();

        let repo = outer.join("repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        let nested = repo.join("src");
        std::fs::create_dir_all(&nested).unwrap();

        assert!(
            find_vault_dir(&nested).is_none(),
            "must not leak a parent vault across a repository boundary"
        );
    }

    #[test]
    fn finds_vault_at_repo_root_from_a_subdirectory() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(repo.join(VAULT_DIR)).unwrap();
        std::fs::write(repo.join(VAULT_DIR).join(VAULT_FILE), b"x").unwrap();
        let nested = repo.join("src/deep");
        std::fs::create_dir_all(&nested).unwrap();

        assert!(find_vault_dir(&nested).is_some());
    }

    #[test]
    fn returns_none_when_there_is_no_vault() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(find_vault_dir(tmp.path()).is_none());
    }
}

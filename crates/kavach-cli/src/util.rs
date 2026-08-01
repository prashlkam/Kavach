use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use zeroize::Zeroizing;

pub const PASSPHRASE_ENV: &str = "KAVACH_PASSPHRASE";

/// Resolve the vault passphrase.
///
/// Order: `KAVACH_PASSPHRASE` (for CI), then an interactive no-echo prompt.
/// There is deliberately no "read it from stdin" fallback — `kavach run` hands
/// stdin to the child process, and silently consuming it would break
/// interactive commands in ways that are very hard to debug.
pub fn read_passphrase(prompt: &str) -> Result<Zeroizing<String>> {
    if let Ok(p) = std::env::var(PASSPHRASE_ENV) {
        if std::io::stdin().is_terminal() {
            eprintln!(
                "kavach: warning: using {PASSPHRASE_ENV} from the environment. \
                 That variable is intended for CI; on a workstation it leaves your \
                 passphrase in the environment of every child process."
            );
        }
        return Ok(Zeroizing::new(p));
    }

    if !std::io::stdin().is_terminal() {
        bail!(
            "no passphrase available: stdin is not a terminal, so Kavach cannot prompt. \
             Set {PASSPHRASE_ENV} for non-interactive use."
        );
    }

    let p = rpassword::prompt_password(prompt).context("could not read passphrase")?;
    Ok(Zeroizing::new(p))
}

/// Prompt twice and require a match. Used only by `init` and `rotate`.
pub fn read_new_passphrase() -> Result<Zeroizing<String>> {
    if let Ok(p) = std::env::var(PASSPHRASE_ENV) {
        return Ok(Zeroizing::new(p));
    }
    if !std::io::stdin().is_terminal() {
        bail!(
            "no passphrase available: stdin is not a terminal. \
             Set {PASSPHRASE_ENV} for non-interactive use."
        );
    }
    let first = Zeroizing::new(
        rpassword::prompt_password("Choose a passphrase: ").context("could not read passphrase")?,
    );
    if first.trim().is_empty() {
        bail!("passphrase must not be empty");
    }
    let second = Zeroizing::new(
        rpassword::prompt_password("Confirm passphrase: ").context("could not read passphrase")?,
    );
    if first.as_str() != second.as_str() {
        bail!("passphrases did not match");
    }
    Ok(first)
}

/// Read a secret value from stdin, dropping exactly one trailing newline so
/// `echo -n` and `echo` behave the same.
pub fn read_value_from_stdin() -> Result<Zeroizing<String>> {
    let mut buf = String::new();
    std::io::stdin()
        .read_to_string(&mut buf)
        .context("could not read value from stdin")?;
    if buf.ends_with('\n') {
        buf.pop();
        if buf.ends_with('\r') {
            buf.pop();
        }
    }
    Ok(Zeroizing::new(buf))
}

/// Nearest ancestor containing `.git`, else the starting directory.
pub fn project_root(start: &Path) -> PathBuf {
    let mut cur = Some(start);
    while let Some(dir) = cur {
        if dir.join(".git").exists() {
            return dir.to_path_buf();
        }
        cur = dir.parent();
    }
    start.to_path_buf()
}

/// Append entries to the project `.gitignore` if they are not already listed.
/// Returns the entries that were actually added.
pub fn ensure_gitignored(root: &Path, entries: &[&str]) -> Result<Vec<String>> {
    let path = root.join(".gitignore");
    let existing = std::fs::read_to_string(&path).unwrap_or_default();
    let listed: std::collections::HashSet<&str> =
        existing.lines().map(|l| l.trim()).collect();

    let missing: Vec<&str> = entries
        .iter()
        .copied()
        .filter(|e| !listed.contains(*e))
        .collect();
    if missing.is_empty() {
        return Ok(Vec::new());
    }

    let mut out = existing.clone();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    if !out.contains("# Kavach") {
        out.push_str("\n# Kavach — never commit plaintext secrets\n");
    }
    for e in &missing {
        out.push_str(e);
        out.push('\n');
    }
    std::fs::write(&path, out)
        .with_context(|| format!("could not update {}", path.display()))?;

    Ok(missing.into_iter().map(|s| s.to_string()).collect())
}

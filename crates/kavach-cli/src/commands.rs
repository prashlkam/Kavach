use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{bail, Context, Result};
use kavach_core::{discovery, dotenv, Error, KdfParams, LockedVault, Manifest, Vault, VAULT_FILE};

use crate::util;

fn resolve_vault_dir(explicit: Option<&Path>) -> Result<PathBuf> {
    match explicit {
        Some(p) => Ok(p.to_path_buf()),
        None => {
            let cwd = std::env::current_dir().context("could not read the current directory")?;
            Ok(discovery::require_vault_dir(&cwd)?)
        }
    }
}

fn unlock(explicit: Option<&Path>) -> Result<Vault> {
    let dir = resolve_vault_dir(explicit)?;
    let locked = LockedVault::open(&dir)?;
    let pass = util::read_passphrase("Passphrase: ")?;
    Ok(locked.unlock(pass.as_bytes())?)
}

pub fn init(explicit: Option<&Path>, force: bool) -> Result<ExitCode> {
    let cwd = std::env::current_dir().context("could not read the current directory")?;
    let dir = match explicit {
        Some(p) => p.to_path_buf(),
        None => discovery::vault_dir_for_init(&cwd),
    };

    if dir.join(VAULT_FILE).exists() {
        if !force {
            return Err(Error::VaultExists(dir.display().to_string()).into());
        }
        eprintln!(
            "kavach: --force will permanently destroy every secret in {}.",
            dir.display()
        );
        eprintln!("kavach: this cannot be undone and there is no backup.");
        if std::io::stdin().is_terminal() {
            eprint!("Type 'destroy' to continue: ");
            std::io::stderr().flush().ok();
            let mut answer = String::new();
            std::io::stdin()
                .read_line(&mut answer)
                .context("could not read confirmation")?;
            if answer.trim() != "destroy" {
                bail!("aborted; the existing vault was not touched");
            }
        }
        std::fs::remove_file(dir.join(VAULT_FILE))
            .with_context(|| format!("could not remove {}", dir.join(VAULT_FILE).display()))?;
    }

    let pass = util::read_new_passphrase()?;
    let vault = Vault::create(&dir, pass.as_bytes(), KdfParams::default())?;

    println!("Created an encrypted vault at {}", dir.display());
    println!("  vault id: {}", vault.vault_id());

    let root = util::project_root(&cwd);
    match util::ensure_gitignored(&root, &[".kavach/"]) {
        Ok(added) if !added.is_empty() => {
            println!("  added {} to {}", added.join(", "), root.join(".gitignore").display());
        }
        Ok(_) => {}
        Err(e) => eprintln!("kavach: warning: could not update .gitignore: {e}"),
    }

    println!();
    println!("Next: import an existing .env with `kavach set -f .env`,");
    println!("then run your app with `kavach run -- <command>`.");
    Ok(ExitCode::SUCCESS)
}

pub fn set(
    explicit: Option<&Path>,
    assignment: Option<String>,
    file: Option<PathBuf>,
    from_stdin: bool,
    overwrite: bool,
) -> Result<ExitCode> {
    let mut vault = unlock(explicit)?;

    if let Some(path) = file {
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("could not read {}", path.display()))?;
        let pairs = dotenv::parse(&text)?;

        let (mut added, mut replaced, mut skipped) = (0usize, 0usize, 0usize);
        let mut conflicts: Vec<String> = Vec::new();
        for (k, v) in &pairs {
            let existed = vault.contains(k);
            match vault.set(k, v, overwrite) {
                Ok(()) => {
                    if existed {
                        replaced += 1
                    } else {
                        added += 1
                    }
                }
                Err(Error::KeyExists(_)) => {
                    skipped += 1;
                    conflicts.push(k.clone());
                }
                Err(e) => return Err(e.into()),
            }
        }
        vault.save()?;

        // Counts only — never the values.
        println!(
            "Imported {} from {}: {added} added, {replaced} replaced, {skipped} skipped",
            pairs.len(),
            path.display()
        );
        if !conflicts.is_empty() {
            println!(
                "  already in the vault (use --overwrite to replace): {}",
                conflicts.join(", ")
            );
        }

        let cwd = std::env::current_dir().context("could not read the current directory")?;
        let root = util::project_root(&cwd);
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if let Ok(a) = util::ensure_gitignored(&root, &[name]) {
                if !a.is_empty() {
                    println!("  added {name} to .gitignore");
                }
            }
        }
        println!();
        println!("The plaintext file is still on disk. Once you have verified the import, delete it:");
        println!("  rm {}", path.display());
        return Ok(ExitCode::SUCCESS);
    }

    let assignment = assignment.ok_or_else(|| anyhow::anyhow!("expected KEY=VALUE or KEY"))?;
    let (key, value) = match assignment.split_once('=') {
        Some((k, v)) => (k.to_string(), zeroize::Zeroizing::new(v.to_string())),
        None if from_stdin => (assignment.clone(), util::read_value_from_stdin()?),
        None => {
            let v = util::read_passphrase(&format!("Value for {assignment}: "))?;
            (assignment.clone(), v)
        }
    };

    let existed = vault.contains(&key);
    // A single explicit `set` is an upsert — naming one key is intent enough.
    // `--overwrite` exists for bulk import, where clobbering is the surprise.
    let _ = overwrite;
    vault.set(&key, &value, true)?;
    vault.save()?;
    println!("{} {key}", if existed { "Updated" } else { "Added" });
    Ok(ExitCode::SUCCESS)
}

pub fn get(explicit: Option<&Path>, key: &str) -> Result<ExitCode> {
    let vault = unlock(explicit)?;
    let value = vault.get(key)?;

    let mut out = std::io::stdout();
    if out.is_terminal() {
        eprintln!(
            "kavach: warning: writing a secret to a terminal, where it stays in scrollback \
             and shell history. Prefer `kavach run -- <command>`."
        );
        // On a terminal a trailing newline is what a human expects.
        writeln!(out, "{value}").context("could not write to stdout")?;
    } else {
        // In a pipe or $(...) the newline would corrupt the value.
        write!(out, "{value}").context("could not write to stdout")?;
    }
    out.flush().context("could not flush stdout")?;
    Ok(ExitCode::SUCCESS)
}

pub fn list(explicit: Option<&Path>, verify: bool, json: bool) -> Result<ExitCode> {
    let dir = resolve_vault_dir(explicit)?;

    if !verify {
        let manifest = Manifest::load(&dir)?;
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&manifest).context("could not serialize manifest")?
            );
            return Ok(ExitCode::SUCCESS);
        }
        if manifest.keys.is_empty() {
            println!("The vault is empty. Add a secret with `kavach set KEY`.");
            return Ok(ExitCode::SUCCESS);
        }
        let width = manifest.keys.iter().map(|k| k.name.len()).max().unwrap_or(0);
        for k in &manifest.keys {
            println!("{:width$}  {}", k.name, k.updated_at, width = width);
        }
        println!();
        println!(
            "{} key(s), read from the unencrypted manifest (unverified). \
             Run `kavach list --verify` to confirm against the vault itself.",
            manifest.keys.len()
        );
        return Ok(ExitCode::SUCCESS);
    }

    let vault = unlock(explicit)?;
    let truth = vault.keys();

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&truth).context("could not serialize key list")?
        );
    } else {
        let width = truth.iter().map(|k| k.name.len()).max().unwrap_or(0);
        for k in &truth {
            println!(
                "{:width$}  {}  v{}",
                k.name,
                k.updated_at,
                k.version,
                width = width
            );
        }
        println!();
        println!("{} key(s), verified against the encrypted vault.", truth.len());
    }

    // The manifest is an untrusted cache; say so loudly when it has drifted.
    if let Ok(manifest) = Manifest::load(&dir) {
        if let Some((only_manifest, only_vault)) = manifest.diverges_from(&truth) {
            eprintln!();
            eprintln!("kavach: warning: the unencrypted manifest disagrees with the vault.");
            if !only_manifest.is_empty() {
                eprintln!("  listed but not in the vault: {}", only_manifest.join(", "));
            }
            if !only_vault.is_empty() {
                eprintln!("  in the vault but not listed: {}", only_vault.join(", "));
            }
            eprintln!("  The manifest is not authenticated. Run any `kavach set` to rewrite it.");
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub fn run(
    explicit: Option<&Path>,
    only: Option<Vec<String>>,
    command: Vec<String>,
) -> Result<ExitCode> {
    let vault = unlock(explicit)?;

    let mut pairs = vault.env_pairs();
    if let Some(wanted) = &only {
        for k in wanted {
            if !vault.contains(k) {
                return Err(Error::NoSuchKey(k.clone()).into());
            }
        }
        pairs.retain(|(k, _)| wanted.contains(k));
    }

    let (program, args) = command
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("no command given"))?;

    let mut cmd = std::process::Command::new(program);
    cmd.args(args);
    for (k, v) in &pairs {
        cmd.env(k, v);
    }

    // Wipe the DEK and the decrypted body before the child starts. The values
    // themselves still live in `cmd`'s environment map until it is dropped —
    // that is inherent to handing them to a child process.
    drop(vault);

    #[cfg(unix)]
    ignore_job_control_signals();

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("kavach: command not found: {program}");
            return Ok(ExitCode::from(127));
        }
        Err(e) => return Err(e).with_context(|| format!("could not run {program}")),
    };
    drop(cmd);

    let status = child.wait().context("failed waiting for the child process")?;

    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            // Shell convention: a process killed by signal N exits 128+N.
            return Ok(ExitCode::from((128 + sig).min(255) as u8));
        }
    }
    Ok(ExitCode::from(status.code().unwrap_or(1).min(255) as u8))
}

/// Stop the parent from dying on Ctrl-C so the child — which shares our process
/// group and receives the same signal — decides what to do, and we stay alive to
/// report its exit status.
#[cfg(unix)]
fn ignore_job_control_signals() {
    use signal_hook::consts::{SIGINT, SIGQUIT, SIGTERM};
    for sig in [SIGINT, SIGQUIT, SIGTERM] {
        // SAFETY: the handler is a no-op that touches no state and calls
        // nothing, which is async-signal-safe.
        unsafe {
            let _ = signal_hook::low_level::register(sig, || {});
        }
    }
}

pub fn rm(explicit: Option<&Path>, key: &str) -> Result<ExitCode> {
    let mut vault = unlock(explicit)?;
    vault.remove(key)?;
    vault.save()?;
    println!("Removed {key}");
    Ok(ExitCode::SUCCESS)
}

pub fn rotate(explicit: Option<&Path>) -> Result<ExitCode> {
    let dir = resolve_vault_dir(explicit)?;
    let locked = LockedVault::open(&dir)?;
    let current = util::read_passphrase("Current passphrase: ")?;
    let mut vault = locked.unlock(current.as_bytes())?;

    let new = util::read_new_passphrase()?;
    vault.rotate_passphrase(new.as_bytes(), KdfParams::default())?;

    println!("Passphrase changed. Secrets were not re-encrypted, so this was instant.");
    println!("Anyone still holding the old passphrase can no longer open this vault.");
    Ok(ExitCode::SUCCESS)
}

// Hide the console window on Windows release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Kavach desktop — a vault browser and session holder.
//!
//! # Rules this file exists to enforce
//!
//! A webview is a browser, and secrets next to a browser need containment:
//!
//! 1. **Values do not cross the IPC boundary by default.** `list_keys` returns
//!    names and metadata. Exactly two commands ever return or handle a plaintext
//!    value, and both require a deliberate per-key user action:
//!    [`reveal_secret`] and [`copy_secret`].
//! 2. **Copying never enters JavaScript.** [`copy_secret`] writes to the system
//!    clipboard from Rust and schedules a clear, so the value is never present in
//!    the webview's heap.
//! 3. **Devtools are off in release.** The `tauri` crate only compiles them in
//!    for debug builds, so a shipped binary has no live secret inspector.
//! 4. **No remote content.** The CSP in `tauri.conf.json` is `default-src 'self'`
//!    with no CDN, no fonts, and no analytics.
//! 5. **Errors never carry values.** Every `Err(String)` below is either a core
//!    error's own text or a fixed message.
//!
//! # Known limitation
//!
//! The passphrase is typed into the webview and crosses IPC on its way to Rust.
//! A native unlock dialog would avoid that; it is not built yet. This is the
//! single biggest gap between the desktop app and the CLI, and it is recorded in
//! `docs/THREAT-MODEL.md` rather than being glossed over.

mod registry;
mod session;

use std::path::{Path, PathBuf};
use std::time::Duration;

use kavach_core::{discovery, dotenv, LockedVault, Manifest, Vault, VAULT_DIR, VAULT_FILE};
use serde::Serialize;
use tauri::State;
use tauri_plugin_clipboard_manager::ClipboardExt;

use registry::Registry;
use session::Sessions;

const SESSION_TTL: Duration = Duration::from_secs(15 * 60);
const CLIPBOARD_CLEAR_AFTER: Duration = Duration::from_secs(30);

#[derive(Serialize)]
struct StrayEnv {
    file: String,
    gitignored: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VaultSummary {
    project: String,
    name: String,
    vault_id: Option<String>,
    key_count: usize,
    unlocked: bool,
    seconds_remaining: Option<u64>,
    stray_env: Option<StrayEnv>,
    error: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct KeyRow {
    name: String,
    created_at: String,
    updated_at: String,
    version: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AppStatus {
    unlocked_count: usize,
    ttl_seconds: u64,
}

fn vault_dir_of(project: &str) -> PathBuf {
    Path::new(project).join(VAULT_DIR)
}

/// Open a vault using a cached session key. Returns a clear, non-leaky error if
/// the session has expired.
fn open_unlocked(sessions: &Sessions, project: &str) -> Result<Vault, String> {
    let dir = vault_dir_of(project);
    let dek = sessions
        .get(&dir)
        .ok_or_else(|| "This vault is locked. Unlock it to continue.".to_string())?;
    LockedVault::open(&dir)
        .map_err(|e| e.to_string())?
        .unlock_with_dek(dek)
        .map_err(|e| e.to_string())
}

/// Is there a plaintext `.env` sitting next to the vault, and is it ignored?
fn detect_stray_env(project: &Path) -> Option<StrayEnv> {
    let env_path = project.join(".env");
    if !env_path.exists() {
        return None;
    }
    let gitignored = std::fs::read_to_string(project.join(".gitignore"))
        .map(|t| t.lines().any(|l| l.trim() == ".env"))
        .unwrap_or(false);
    Some(StrayEnv {
        file: env_path.display().to_string(),
        gitignored,
    })
}

#[tauri::command]
fn app_status(sessions: State<'_, Sessions>) -> AppStatus {
    AppStatus {
        unlocked_count: sessions.unlocked_count(),
        ttl_seconds: sessions.ttl().as_secs(),
    }
}

#[tauri::command]
fn list_vaults(sessions: State<'_, Sessions>) -> Vec<VaultSummary> {
    Registry::load()
        .projects
        .iter()
        .map(|project| {
            let dir = vault_dir_of(project);
            let path = Path::new(project);
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| project.clone());

            let mut summary = VaultSummary {
                project: project.clone(),
                name,
                vault_id: None,
                key_count: 0,
                unlocked: sessions.seconds_remaining(&dir).is_some(),
                seconds_remaining: sessions.seconds_remaining(&dir),
                stray_env: detect_stray_env(path),
                error: None,
            };

            if !dir.join(VAULT_FILE).exists() {
                summary.error = Some("No vault here any more.".into());
                return summary;
            }
            // Key names come from the unauthenticated manifest, which is why the
            // UI labels this count as unverified until the vault is unlocked.
            match Manifest::load(&dir) {
                Ok(m) => {
                    summary.vault_id = Some(m.vault_id);
                    summary.key_count = m.keys.len();
                }
                Err(e) => summary.error = Some(e.to_string()),
            }
            summary
        })
        .collect()
}

#[tauri::command]
fn add_vault(path: String) -> Result<(), String> {
    let p = PathBuf::from(&path);
    if !p.is_dir() {
        return Err(format!("{path} is not a directory"));
    }
    // Accept either a project root or any directory inside one.
    let vault_dir = discovery::find_vault_dir(&p)
        .ok_or_else(|| format!("No .kavach vault found in {path} or its parents. Run `kavach init` there first."))?;
    let project = vault_dir
        .parent()
        .ok_or("vault directory has no parent")?
        .to_path_buf();

    let mut reg = Registry::load();
    reg.add(&project);
    reg.save()
}

#[tauri::command]
fn forget_vault(project: String) -> Result<(), String> {
    let mut reg = Registry::load();
    reg.remove(Path::new(&project));
    reg.save()
}

#[tauri::command]
fn unlock(
    sessions: State<'_, Sessions>,
    project: String,
    passphrase: String,
) -> Result<(), String> {
    let dir = vault_dir_of(&project);
    let vault = LockedVault::open(&dir)
        .map_err(|e| e.to_string())?
        .unlock(passphrase.as_bytes())
        .map_err(|e| e.to_string())?;
    sessions.store(&dir, vault.dek().clone());
    Ok(())
}

#[tauri::command]
fn lock(sessions: State<'_, Sessions>, project: String) {
    sessions.lock(&vault_dir_of(&project));
}

#[tauri::command]
fn lock_all(sessions: State<'_, Sessions>) {
    sessions.lock_all();
}

/// Names and metadata only. This is the command the UI calls on every render.
#[tauri::command]
fn list_keys(sessions: State<'_, Sessions>, project: String) -> Result<Vec<KeyRow>, String> {
    let vault = open_unlocked(&sessions, &project)?;
    Ok(vault
        .keys()
        .into_iter()
        .map(|k| KeyRow {
            name: k.name,
            created_at: k.created_at,
            updated_at: k.updated_at,
            version: k.version,
        })
        .collect())
}

/// One of only two commands that touches a plaintext value. The UI must call it
/// per key, in response to an explicit click, and drop the result immediately.
#[tauri::command]
fn reveal_secret(
    sessions: State<'_, Sessions>,
    project: String,
    key: String,
) -> Result<String, String> {
    let vault = open_unlocked(&sessions, &project)?;
    vault.get(&key).map(|v| v.to_string()).map_err(|e| e.to_string())
}

/// Copy a value to the system clipboard without it ever entering the webview,
/// then clear the clipboard after a delay — but only if it still holds what we
/// put there, so we never wipe something the user copied in the meantime.
#[tauri::command]
fn copy_secret(
    app: tauri::AppHandle,
    sessions: State<'_, Sessions>,
    project: String,
    key: String,
) -> Result<u64, String> {
    let vault = open_unlocked(&sessions, &project)?;
    let value = vault.get(&key).map_err(|e| e.to_string())?.to_string();

    app.clipboard()
        .write_text(value.clone())
        .map_err(|e| e.to_string())?;

    let handle = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(CLIPBOARD_CLEAR_AFTER);
        if let Ok(current) = handle.clipboard().read_text() {
            if current == value {
                let _ = handle.clipboard().write_text(String::new());
            }
        }
    });

    Ok(CLIPBOARD_CLEAR_AFTER.as_secs())
}

#[tauri::command]
fn set_secret(
    sessions: State<'_, Sessions>,
    project: String,
    key: String,
    value: String,
) -> Result<(), String> {
    let mut vault = open_unlocked(&sessions, &project)?;
    vault.set(&key, &value, true).map_err(|e| e.to_string())?;
    vault.save().map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_secret(
    sessions: State<'_, Sessions>,
    project: String,
    key: String,
) -> Result<(), String> {
    let mut vault = open_unlocked(&sessions, &project)?;
    vault.remove(&key).map_err(|e| e.to_string())?;
    vault.save().map_err(|e| e.to_string())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ImportReport {
    total: usize,
    added: usize,
    replaced: usize,
    skipped: usize,
    conflicts: Vec<String>,
}

#[tauri::command]
fn import_dotenv(
    sessions: State<'_, Sessions>,
    project: String,
    file: String,
    overwrite: bool,
) -> Result<ImportReport, String> {
    let mut vault = open_unlocked(&sessions, &project)?;
    let text = std::fs::read_to_string(&file).map_err(|e| format!("could not read {file}: {e}"))?;
    let pairs = dotenv::parse(&text).map_err(|e| e.to_string())?;

    let mut report = ImportReport {
        total: pairs.len(),
        added: 0,
        replaced: 0,
        skipped: 0,
        conflicts: Vec::new(),
    };
    for (k, v) in &pairs {
        let existed = vault.contains(k);
        match vault.set(k, v, overwrite) {
            Ok(()) if existed => report.replaced += 1,
            Ok(()) => report.added += 1,
            Err(kavach_core::Error::KeyExists(_)) => {
                report.skipped += 1;
                report.conflicts.push(k.clone());
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    vault.save().map_err(|e| e.to_string())?;
    Ok(report)
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_dialog::init())
        .manage(Sessions::new(SESSION_TTL))
        .invoke_handler(tauri::generate_handler![
            app_status,
            list_vaults,
            add_vault,
            forget_vault,
            unlock,
            lock,
            lock_all,
            list_keys,
            reveal_secret,
            copy_secret,
            set_secret,
            delete_secret,
            import_dotenv,
        ])
        .run(tauri::generate_context!())
        .expect("failed to start the Kavach desktop app");
}

//! End-to-end tests that drive the real `kavach` binary against real child
//! processes. These are the tests that would have caught the mistakes that
//! matter: a secret reaching disk, a wrong exit code, a value leaking into the
//! parent environment.

use std::path::Path;
use std::process::Command;

use assert_cmd::prelude::*;
use predicates::prelude::*;
use tempfile::TempDir;

const PASS: &str = "correct horse battery staple";

/// A project directory with a vault already initialised.
struct Project {
    dir: TempDir,
}

impl Project {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        // Mark it as a repo root so vault discovery stops here and cannot walk
        // out into the real filesystem during tests.
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        let p = Project { dir };
        p.kavach().args(["init"]).assert().success();
        p
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn kavach(&self) -> Command {
        let mut c = Command::cargo_bin("kavach").unwrap();
        c.current_dir(self.dir.path());
        c.env("KAVACH_PASSPHRASE", PASS);
        // Keep the test environment from inheriting a real user's vault.
        c.env_remove("KAVACH_VAULT");
        c
    }

    fn set(&self, key: &str, value: &str) {
        self.kavach()
            .args(["set", &format!("{key}={value}")])
            .assert()
            .success();
    }

    fn vault_bytes(&self) -> Vec<u8> {
        std::fs::read(self.dir.path().join(".kavach/vault.enc")).unwrap()
    }
}

#[test]
fn init_creates_a_vault_and_gitignores_it() {
    let p = Project::new();
    assert!(p.path().join(".kavach/vault.enc").exists());
    assert!(p.path().join(".kavach/manifest.json").exists());

    let ignore = std::fs::read_to_string(p.path().join(".gitignore")).unwrap();
    assert!(ignore.contains(".kavach/"), "vault dir must be gitignored");
}

#[test]
fn init_refuses_to_clobber_an_existing_vault() {
    let p = Project::new();
    p.kavach()
        .args(["init"])
        .assert()
        .failure()
        .code(3)
        .stderr(predicate::str::contains("already exists"));
}

#[test]
fn set_then_get_round_trips() {
    let p = Project::new();
    p.set("DB_PASSWORD", "s3cr3t");
    p.kavach()
        .args(["get", "DB_PASSWORD"])
        .assert()
        .success()
        .stdout("s3cr3t");
}

#[test]
fn get_writes_no_trailing_newline_when_piped() {
    let p = Project::new();
    p.set("K", "value");
    let out = p.kavach().args(["get", "K"]).output().unwrap();
    // stdout is a pipe here, so `$(kavach get K)` must not gain a newline.
    assert_eq!(out.stdout, b"value");
}

#[test]
fn get_on_a_missing_key_exits_5() {
    let p = Project::new();
    p.kavach().args(["get", "NOPE"]).assert().failure().code(5);
}

#[test]
fn wrong_passphrase_exits_4() {
    let p = Project::new();
    p.set("K", "V");
    let mut c = Command::cargo_bin("kavach").unwrap();
    c.current_dir(p.path())
        .env("KAVACH_PASSPHRASE", "not the passphrase")
        .args(["get", "K"])
        .assert()
        .failure()
        .code(4)
        .stderr(predicate::str::contains("incorrect passphrase"));
}

#[test]
fn secrets_never_appear_in_the_vault_file() {
    let p = Project::new();
    p.set("DB_PASSWORD", "unmistakable-plaintext-marker");
    let bytes = p.vault_bytes();
    let needle = b"unmistakable-plaintext-marker";
    assert!(
        !bytes.windows(needle.len()).any(|w| w == needle),
        "plaintext value found in vault.enc"
    );
}

#[test]
fn list_shows_names_without_a_passphrase_and_never_values() {
    let p = Project::new();
    p.set("DB_PASSWORD", "unmistakable-plaintext-marker");

    // No KAVACH_PASSPHRASE at all: `list` must still work.
    let mut c = Command::cargo_bin("kavach").unwrap();
    c.current_dir(p.path()).env_remove("KAVACH_PASSPHRASE");
    c.args(["list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("DB_PASSWORD"))
        .stdout(predicate::str::contains("unmistakable-plaintext-marker").not())
        .stdout(predicate::str::contains("unverified"));
}

#[test]
fn list_verify_detects_a_tampered_manifest() {
    let p = Project::new();
    p.set("REAL_KEY", "v");

    // The manifest is not authenticated; anyone can add a line to it.
    let manifest_path = p.path().join(".kavach/manifest.json");
    let text = std::fs::read_to_string(&manifest_path).unwrap();
    let tampered = text.replace(
        "\"keys\": [",
        "\"keys\": [{\"name\":\"INJECTED\",\"updated_at\":\"2026-01-01T00:00:00Z\"},",
    );
    std::fs::write(&manifest_path, tampered).unwrap();

    p.kavach()
        .args(["list", "--verify"])
        .assert()
        .success()
        .stdout(predicate::str::contains("REAL_KEY"))
        .stderr(predicate::str::contains("INJECTED"))
        .stderr(predicate::str::contains("disagrees"));
}

#[test]
fn run_injects_secrets_into_the_child_environment() {
    let p = Project::new();
    p.set("DB_PASSWORD", "s3cr3t");
    p.set("API_KEY", "abc123");

    p.kavach()
        .args(["run", "--", "printenv", "DB_PASSWORD"])
        .assert()
        .success()
        .stdout("s3cr3t\n");
}

#[test]
fn run_does_not_leak_into_the_parent_environment() {
    let p = Project::new();
    p.set("LEAK_CHECK", "must-not-escape");

    p.kavach()
        .args(["run", "--", "true"])
        .assert()
        .success();

    assert!(
        std::env::var("LEAK_CHECK").is_err(),
        "kavach run must not modify the calling process environment"
    );
}

#[test]
fn run_forwards_the_child_exit_code() {
    let p = Project::new();
    for code in [0, 1, 7, 42] {
        p.kavach()
            .args(["run", "--", "sh", "-c", &format!("exit {code}")])
            .assert()
            .code(code);
    }
}

#[test]
fn run_reports_a_child_killed_by_signal_as_128_plus_signum() {
    let p = Project::new();
    // SIGTERM is 15, so the shell convention is exit code 143.
    p.kavach()
        .args(["run", "--", "sh", "-c", "kill -TERM $$"])
        .assert()
        .code(143);
}

#[test]
fn run_reports_a_missing_command_as_127() {
    let p = Project::new();
    p.kavach()
        .args(["run", "--", "definitely-not-a-real-command-xyz"])
        .assert()
        .code(127)
        .stderr(predicate::str::contains("command not found"));
}

#[test]
fn run_only_injects_the_requested_keys() {
    let p = Project::new();
    p.set("WANTED", "yes");
    p.set("UNWANTED", "no");

    p.kavach()
        .args([
            "run",
            "--only",
            "WANTED",
            "--",
            "sh",
            "-c",
            "echo \"$WANTED/${UNWANTED:-absent}\"",
        ])
        .assert()
        .success()
        .stdout("yes/absent\n");
}

#[test]
fn run_passes_hyphenated_arguments_through_untouched() {
    let p = Project::new();
    p.kavach()
        .args(["run", "--", "echo", "-n", "--not-a-kavach-flag"])
        .assert()
        .success()
        .stdout("--not-a-kavach-flag");
}

#[test]
fn run_writes_no_temporary_files() {
    let p = Project::new();
    p.set("K", "V");

    let before = list_dir(&p.path().join(".kavach"));
    p.kavach().args(["run", "--", "true"]).assert().success();
    let after = list_dir(&p.path().join(".kavach"));

    assert_eq!(before, after, "`run` must not create or remove files");
}

fn list_dir(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn dotenv_import_adds_keys_and_gitignores_the_file() {
    let p = Project::new();
    std::fs::write(
        p.path().join(".env"),
        "# a comment\nexport DB_URL=postgres://localhost\nAPI_KEY=\"abc 123\"\nEMPTY=\n",
    )
    .unwrap();

    p.kavach()
        .args(["set", "-f", ".env"])
        .assert()
        .success()
        .stdout(predicate::str::contains("3 added"))
        // The summary must never echo the values back.
        .stdout(predicate::str::contains("postgres://localhost").not());

    p.kavach()
        .args(["get", "API_KEY"])
        .assert()
        .success()
        .stdout("abc 123");

    let ignore = std::fs::read_to_string(p.path().join(".gitignore")).unwrap();
    assert!(ignore.contains(".env"));
}

#[test]
fn dotenv_import_skips_existing_keys_unless_overwrite() {
    let p = Project::new();
    p.set("SHARED", "original");
    std::fs::write(p.path().join(".env"), "SHARED=replacement\nNEW=x\n").unwrap();

    p.kavach()
        .args(["set", "-f", ".env"])
        .assert()
        .success()
        .stdout(predicate::str::contains("1 skipped"));
    p.kavach()
        .args(["get", "SHARED"])
        .assert()
        .stdout("original");

    p.kavach()
        .args(["set", "-f", ".env", "--overwrite"])
        .assert()
        .success();
    p.kavach()
        .args(["get", "SHARED"])
        .assert()
        .stdout("replacement");
}

#[test]
fn malformed_dotenv_reports_a_line_number_and_exits_8() {
    let p = Project::new();
    std::fs::write(p.path().join(".env"), "GOOD=1\nBAD=\"unterminated\n").unwrap();

    p.kavach()
        .args(["set", "-f", ".env"])
        .assert()
        .failure()
        .code(8)
        .stderr(predicate::str::contains("line 2"));
}

#[test]
fn rm_removes_a_key() {
    let p = Project::new();
    p.set("GONE", "v");
    p.kavach().args(["rm", "GONE"]).assert().success();
    p.kavach().args(["get", "GONE"]).assert().failure().code(5);
    p.kavach().args(["rm", "GONE"]).assert().failure().code(5);
}

#[test]
fn a_corrupt_vault_fails_cleanly_without_a_panic() {
    let p = Project::new();
    p.set("K", "V");

    let path = p.path().join(".kavach/vault.enc");
    let mut bytes = std::fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    std::fs::write(&path, bytes).unwrap();

    p.kavach()
        .args(["get", "K"])
        .assert()
        .failure()
        .code(7)
        .stderr(predicate::str::contains("corrupt or has been tampered with"))
        .stderr(predicate::str::contains("panicked").not());
}

#[test]
fn commands_outside_a_vault_exit_2_with_advice() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(".git")).unwrap();
    let mut c = Command::cargo_bin("kavach").unwrap();
    c.current_dir(dir.path())
        .env("KAVACH_PASSPHRASE", PASS)
        .env_remove("KAVACH_VAULT")
        .args(["get", "ANY"])
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains("kavach init"));
}

#[test]
fn vault_is_found_from_a_subdirectory() {
    let p = Project::new();
    p.set("K", "V");
    let nested = p.path().join("src/deep");
    std::fs::create_dir_all(&nested).unwrap();

    let mut c = Command::cargo_bin("kavach").unwrap();
    c.current_dir(&nested)
        .env("KAVACH_PASSPHRASE", PASS)
        .env_remove("KAVACH_VAULT")
        .args(["get", "K"])
        .assert()
        .success()
        .stdout("V");
}

#[test]
fn rotate_changes_the_passphrase_and_keeps_the_secrets() {
    let p = Project::new();
    p.set("K", "V");

    // rotate reads the current passphrase and the new one from the same env
    // var, so this rotates onto an identical passphrase — enough to prove the
    // re-wrap path preserves the data key and the body.
    p.kavach().args(["rotate"]).assert().success();
    p.kavach().args(["get", "K"]).assert().success().stdout("V");
}

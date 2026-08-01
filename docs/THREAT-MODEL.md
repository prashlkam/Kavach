# Kavach threat model

The point of writing this down is so the README can make narrow, true claims
instead of broad, comfortable ones. If you only read one section, read
[What Kavach does not protect against](#what-kavach-does-not-protect-against).

## What Kavach protects against

| Threat | How |
|---|---|
| A `.env` file committed to git | Secrets live in `.kavach/vault.enc`, which is ciphertext. `kavach init` gitignores the vault directory and `kavach set -f` gitignores the imported `.env`. |
| A stolen laptop, a backup, or a cloned disk | The vault is encrypted with XChaCha20-Poly1305 under a key derived by Argon2id (128 MiB, 3 passes, 4 lanes). An attacker with the file must brute-force the passphrase at that cost per guess. |
| Another process casually reading files | There is no plaintext secret file to read. `.kavach/` is mode 0700 and `vault.enc` is 0600. |
| Sending credentials over chat | The vault file is safe to hand over; the passphrase travels separately. (Proper per-recipient sharing is Phase 3.) |
| Silent tampering with the vault | Everything before the nonce — magic, version byte, length prefix, and header JSON — is the AEAD's associated data. Editing the KDF cost, swapping the salt, deleting a wrap, or downgrading the version byte all make the file fail to open rather than silently succeeding. |
| Truncation and corruption | Writes are atomic: temp file, `fsync`, rename, then `fsync` of the directory. A crash mid-write leaves the previous vault intact. |
| Secrets lingering in process memory | Keys and decrypted bodies are `Zeroizing`, so they are wiped on drop and the compiler may not elide the wipe. `Vault` has no `Debug` implementation, so it cannot be accidentally logged. |

## What Kavach does not protect against

These are real and permanent. None of them are bugs to be fixed later.

1. **The command you choose to run.** `kavach run` puts secrets in a child
   process's environment. On Linux any process running as the same user can read
   `/proc/<pid>/environ`. Env injection is not a sandbox. This is equally true of
   Vault, Doppler, and every other tool in this category — the improvement over a
   `.env` file is that exposure lasts for the life of one process instead of
   forever on disk.

2. **A compromised machine.** A keylogger captures the passphrase. Malware
   running as you can read the desktop app's memory or attach a debugger to it.
   Kavach protects data at rest, not a machine that is already lost.

3. **Key names are not confidential.** `.kavach/manifest.json` is unencrypted so
   that `kavach list` works without a passphrase. It is also **unauthenticated**:
   anything with write access can add, rename, or remove entries. Nothing
   security-relevant is ever decided from it — the authoritative key list is
   inside the encrypted body, and `kavach list --verify` reports disagreement.
   Value *lengths* are deliberately not stored, because they leak more than names.

4. **`kavach get` puts a secret on your terminal.** It stays in scrollback, and
   `$(kavach get X)` can reach shell history. The command warns when stdout is a
   TTY. Prefer `kavach run`.

5. **`KAVACH_PASSPHRASE` is for CI only.** On a workstation it puts the
   passphrase in the environment of every child process. Kavach warns when it is
   used interactively.

6. **Memory is wiped, not locked.** Keys are zeroed on drop, but pages are not
   `mlock`ed yet, so under memory pressure a key could reach swap. Encrypted swap
   is the mitigation until this is implemented.

7. **A lost passphrase means lost secrets.** There is no recovery path, no reset,
   and no backdoor. `kavach export --recovery` is planned; it does not exist yet.

8. **`--force` on `init` destroys the vault.** It asks for confirmation on a
   terminal and proceeds without one in scripts.

## The desktop app changes the picture

A webview is a browser, and putting secrets next to one needs containment. The
app is built to these rules:

- **Values do not cross the IPC boundary by default.** The frontend receives key
  names and metadata. Exactly two commands ever touch a plaintext value —
  `reveal_secret` and `copy_secret` — and both require a per-key click. A revealed
  value auto-hides after 15 seconds and is dropped from component state.
- **Copying never enters JavaScript.** The value is written to the clipboard from
  Rust and cleared after 30 seconds, but only if the clipboard still holds what we
  put there.
- **Devtools are absent from release builds.** Tauri compiles them in only for
  debug builds; a shipped binary has no live secret inspector.
- **No remote content.** CSP is `default-src 'self'` with `object-src 'none'` and
  `frame-ancestors 'none'`. No CDN, no remote fonts, no analytics. Every frontend
  dependency would otherwise be code running next to decrypted secrets, so the
  dependency list is deliberately short.
- **Capabilities are default-deny.** `core:default` plus `dialog:allow-open`
  (a native file picker, which grants no read access). No filesystem plugin, no
  shell plugin, no HTTP plugin.
- **Session keys live in the app's own memory**, not the OS keychain, with a
  15-minute idle timeout. Quitting the app locks every vault, and nothing on disk
  can be replayed later.

### Known gap in the desktop app

**The passphrase is typed into the webview and crosses IPC to reach Rust.** A
native unlock dialog would avoid that. It is not built. This is the single
largest difference between the desktop app's exposure and the CLI's, and it is
recorded here rather than glossed over.

## Cryptographic choices

- **AEAD: XChaCha20-Poly1305.** Its 24-byte nonce makes random nonces safe with
  no counter or state to get wrong. AES-256-GCM (named in the original proposal)
  was rejected: its 12-byte nonce forces counter management, and libsodium's
  implementation needs an AES-NI runtime check that fails on some targets.
- **KDF: Argon2id**, 128 MiB / t=3 / p=4, parameters stored in the header so a
  vault can be upgraded in place and still opens on a weaker machine.
- **Two-layer keys.** A random data key (DEK) encrypts the body; the passphrase
  derives a key-encryption key (KEK) that wraps the DEK. Passphrase rotation
  re-wraps the DEK in O(1) without re-encrypting anything, and Phase 3 sharing
  appends a second wrap of the same DEK rather than changing the format.
- **No custom protocol.** Phase 3 will use the `age` crate's X25519 recipients
  rather than a hand-rolled envelope scheme.

## Reporting a vulnerability

See `SECURITY.md`. Please do not open a public issue for a security bug.

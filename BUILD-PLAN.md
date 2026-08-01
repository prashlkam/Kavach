# Kavach — Build Plan (Rust / Tauri)

Derived from `Kavach-Project-Proposal.docx` (Aug 2026), with the stack moved from
TypeScript/Node to Rust, plus a Tauri v2 desktop surface whose frontend uses the Node
ecosystem (Vite + React + TypeScript). This is the engineering plan: concrete formats,
crate boundaries, phase-by-phase tasks with acceptance criteria, and the decisions that
need to be locked before Phase 1 starts.

---

## Build status — 2026-08-01

| Phase | Status |
|---|---|
| 0 — Design & spec | **Done.** `docs/SPEC-VAULT-FORMAT.md`, `docs/THREAT-MODEL.md` |
| 1 — MVP core | **Done.** `init` `set` `get` `list` `run` `rm` `rotate`, `.env` import. 69 tests, incl. a frozen v1 format vector |
| 2 — Keychain & sessions | Not started (the desktop app has an in-process session cache; no OS keychain, no `kavach-agent`) |
| 3 — Team sharing & audit | Not started (the format already parses and preserves `age` wraps) |
| 4 — CI integration | Not started |
| 5 — Tauri desktop app | **Done for the vault-browser slice.** No tray icon, no autostart, no approval prompts |
| 6 — Hardening & release | Not started (no `cargo audit`/`cargo deny` in CI, no fuzzing, no release pipeline) |

Measured on this machine, release build, 128 MiB Argon2id:

| | Budget from §4 | Actual |
|---|---|---|
| Cold unlock + `run` | 300 ms – 1 s | **281 ms** |
| `list` (no unlock) | — | **1 ms** |
| Bare startup | < 250 ms warm | **1 ms** |
| Binary size | — | **1.2 MB** |

This is the §0 claim confirmed: Node + oclif's cold start alone was 150–300 ms, so the
proposal's `<50 ms` target was unreachable there and is comfortable here.

---

## 0. What the stack change costs and buys

The proposal listed Rust as a *"future option… not required for v1"* (§7). Making it v1
changes five things materially. Three are wins, two are new costs that have to be budgeted.

**Wins**

1. **Memory hygiene stops being a caveat.** The Node plan had to admit in its threat model
   that secret values can't be reliably scrubbed — GC copies strings, and there's no way to
   pin or wipe them. In Rust, `zeroize` gives guaranteed non-elided wiping, `secrecy` keeps
   values from being accidentally logged or cloned, and `mlock` (best-effort) keeps the DEK
   out of swap. This is a genuine security improvement, not a stylistic one.
2. **The startup budget problem disappears.** Node + oclif cold start was ~150–300ms and was
   the largest slice of `kavach run` latency. A `clap` binary starts in single-digit
   milliseconds, so the proposal's `<50ms` metric becomes achievable rather than aspirational.
3. **Single static binary.** `x86_64-unknown-linux-musl` gives a zero-runtime-dependency
   Linux binary. No Node install, no native module ABI breakage (which is what killed the
   `keytar` option in the Node plan).

**New costs — these must be planned for, not discovered**

4. **npm-global install goes away as the primary channel.** The proposal chose Node partly
   because it *"matches the existing npm publishing workflow"* (§7). That reason is gone for
   the CLI. Distribution becomes GitHub Releases binaries + `cargo install` +
   Homebrew/Scoop/AUR. An npm wrapper package that downloads the right binary is still
   possible and keeps `npm i -g kavach` working — see §6 — but it is now a shim, not the
   build output. (npm remains a *build-time* dependency for the desktop frontend, which is a
   different thing: it never ships to CLI users.)
5. **Tauri requires code signing to be distributable, which breaks "infrastructure cost:
   none."** An unsigned macOS `.app` is Gatekeeper-blocked; unsigned Windows installers get
   SmartScreen warnings. Notarization needs an Apple Developer account (~$99/yr) and Windows
   Authenticode certs are ~$100–400/yr. **The CLI has none of this problem** — a bare binary
   from GitHub Releases needs no signing. Recommendation in §7.2: ship the CLI signed-free,
   and treat the desktop app's signing cost as a deliberate, separately-approved decision.

**Timeline impact:** ~8–9 weeks part-time becomes **~13–15 weeks**. Rust core work is roughly
at parity with TS (borrow-checker friction offset by not fighting async and native modules),
but the Tauri desktop app is a genuinely new ~3 week phase that did not exist in the proposal.

---

## 1. Crate selection

The Node plan's two crypto corrections carry over with different specifics.

| Need | Crate | Notes |
|---|---|---|
| AEAD | **`chacha20poly1305`** (RustCrypto) → `XChaCha20Poly1305` | 24-byte nonce ⇒ random nonces are safe without a counter. Do **not** use `aes-gcm`: its 12-byte nonce forces counter management, and the proposal's AES-256-GCM choice buys nothing here. |
| KDF | **`argon2`** (RustCrypto), `Algorithm::Argon2id` | Pure Rust, no C dependency. Must be benchmarked in `--release` — a debug build is ~50× slower and will mislead parameter tuning. |
| Zeroing | **`zeroize`** (`Zeroizing<T>`, `ZeroizeOnDrop`) | Compiler cannot elide it. Applies to KEK, DEK, passphrase buffers, and decrypted body. |
| Secret wrapping | **`secrecy`** (`SecretBox`, `ExposeSecret`) | Makes `Debug`/`Display` on a secret a compile error rather than a leak. |
| Swap protection | **`region`** or **`memsec`** for `mlock` | Best-effort only — `RLIMIT_MEMLOCK` is low by default on Linux and mlock is unavailable in some containers. Must not be a hard failure. |
| Phase 3 recipients | **`age`** crate (str4d) | The proposal already names an *"age/sops-style envelope scheme"* (§6). Use the actual `age` crate rather than hand-rolling X25519 sealed boxes — this directly retires the proposal's *"hand-rolled crypto mistakes"* risk (§10). |
| OS keychain | **`keyring`** v3 | macOS Keychain, Windows Credential Manager, Linux Secret Service / kernel keyutils. See §1.1 — the Linux backend choice is a real decision, not a default. |
| CLI | **`clap`** v4, derive API | Replaces oclif. Phase 4 extension points come from cargo workspace crates and git-style `kavach-<name>` external subcommands, not a plugin runtime. |
| Errors | **`thiserror`** in core, **`anyhow`** in the binaries | Core returns typed errors; only the CLI decides exit codes and phrasing. |
| Prompts | **`rpassword`** or `dialoguer` | Must not echo, must handle non-TTY cleanly. |
| Tests | built-in + **`assert_cmd`**, **`predicates`**, **`tempfile`** | `assert_cmd` for real subprocess integration tests. |
| Desktop | **Tauri v2** | See §5. |

**Actually wired up as of the Phase 1 + 5 build:** `chacha20poly1305` 0.10, `argon2` 0.5,
`zeroize` 1.9, `base64`, `serde`, `thiserror`, `ulid`, `time`, `getrandom` in core;
`clap` 4, `anyhow`, `rpassword`, `signal-hook` in the CLI; `tauri` 2.11 with the
clipboard-manager and dialog plugins in the desktop app.

Three from the table above are **not** in the build yet, and the plan should not imply
otherwise: `keyring` (Phase 2), `age` (Phase 3), and `region`/`memsec` for `mlock`. `secrecy`
was dropped — `Zeroizing` plus deliberately withholding `Debug` from `Vault` covers the same
ground with one less dependency, and it is enforced rather than conventional: a test that
tried to `{:?}` a `Vault` failed to compile, which is the intended behaviour.

### 1.1 The Linux keychain decision

`keyring` v3 offers two Linux paths and they behave very differently:

- **`sync-secret-service`** — D-Bus + gnome-keyring/KWallet. Persistent across reboots, but
  pulls in `zbus`, fails on headless boxes and in containers, and prompts for a keyring unlock.
- **`linux-native`** (kernel `keyutils`) — no D-Bus, no daemon, works headless, but keys **do
  not survive a reboot** and session semantics are subtle.

Both are correct for different users. Ship with Secret Service as default, `linux-native`
behind a Cargo feature, and — critically — a **passphrase-only fallback that requires
neither**. The proposal's risk table already calls this out (*"OS keychain APIs behave
inconsistently across platforms"*, §10); this is the concrete mitigation.

---

## 2. Architecture

### 2.1 Two-layer key hierarchy — locked in Phase 0, not Phase 3

The single decision that must be right on day one. Encrypting the body directly with a
passphrase-derived key makes both passphrase rotation and Phase 3 sharing require a full
re-encrypt and a format break.

```
passphrase ──Argon2id(salt, m, t, p)──> KEK ──wraps──> DEK ──XChaCha20-Poly1305──> body
                                                 ▲
age recipient (X25519) ──age::Encryptor─────────┘   (Phase 3: same DEK, extra wrap)
```

- **DEK**: 32 random bytes from `getrandom`, created once at `init`, encrypts the body.
- **KEK**: derived per-unlock. Never persisted.
- **Wraps**: a list. Phase 1 ships one (`passphrase`). Phase 2 adds nothing to the format —
  the keychain caches the *DEK*, not a wrap. Phase 3 appends one `age` wrap per teammate.
  Same format throughout: v1 vaults open in v3 builds unchanged.
- Passphrase rotation = re-derive KEK, re-wrap DEK. Body untouched. O(1), not O(secrets).

### 2.2 Vault file format (v1)

`.kavach/vault.enc`, binary:

```
offset   size    field
0        7       magic  b"KAVACH\x1f"
7        1       format version (u8) = 1
8        4       header length (u32 LE)
12       hlen    header (UTF-8 JSON)          <- passed as AEAD associated data
12+hlen  24      nonce (XChaCha20-Poly1305)
...      rest    ciphertext || 16-byte Poly1305 tag
```

Header JSON — cleartext but **authenticated**, because it is the AAD, so tampering fails the open:

```jsonc
{
  "v": 1,
  "vault_id": "01J…",                  // ULID, stable for the vault's life
  "cipher": "xchacha20poly1305",
  "kdf": { "alg": "argon2id", "m_cost": 262144, "t_cost": 3, "p_cost": 4, "salt": "<b64>" },
  "wraps": [
    { "id": "pass-0", "type": "passphrase", "nonce": "<b64>", "wrapped": "<b64 DEK>" }
    // Phase 3: { "id": "alice", "type": "age", "recipient": "age1…", "wrapped": "<b64>" }
  ],
  "created_at": "…", "updated_at": "…"
}
```

Body (JSON, `Zeroizing<Vec<u8>>` in memory):

```jsonc
{ "secrets": { "DB_PASSWORD": { "value": "…", "created_at": "…", "updated_at": "…", "version": 3 } } }
```

Sidecars in `.kavach/`:
- `manifest.json` — **untrusted cache**: key names + `updated_at` only. No value lengths (they leak). See §0 of the threat model.
- `config.toml` — non-secret prefs: session TTL, keychain backend, agent on/off.
- `audit.log` — Phase 3, append-only JSONL.

**Rule:** every format change bumps the version byte and adds a fixture to
`crates/kavach-core/tests/vectors/`. Vectors are committed, and every future build must still
open all of them. This is the one test that prevents a release that bricks someone's secrets.

### 2.3 Workspace layout

```
kavach/
├── Cargo.toml                  # [workspace]
├── crates/
│   ├── kavach-core/            # THE library. No println!, no process::exit, no prompting.
│   │   ├── src/
│   │   │   ├── crypto.rs       # kdf, aead, wrap/unwrap — only module touching primitives
│   │   │   ├── format.rs       # header encode/decode, magic, version negotiation
│   │   │   ├── vault.rs        # open/save/mutate, atomic writes
│   │   │   ├── manifest.rs     # untrusted cache + divergence detection
│   │   │   ├── dotenv.rs       # parse/serialize .env
│   │   │   ├── discovery.rs    # walk up for .kavach/, honor KAVACH_VAULT
│   │   │   ├── recipients.rs   # Phase 3, age integration
│   │   │   ├── audit.rs        # Phase 3
│   │   │   └── error.rs        # thiserror types
│   │   └── tests/vectors/      # frozen encrypted fixtures — never regenerate
│   ├── kavach-agent/           # Phase 2/3: session daemon, unix socket + named pipe
│   └── kavach-cli/             # clap binary — argument parsing, prompting, output, exit codes
│       └── src/cmd/{init,set,get,list,run,rm,unlock,lock,rotate,export,share,audit}.rs
├── apps/
│   └── kavach-desktop/         # Tauri v2 (Phase 5)
│       ├── src-tauri/          # Rust side: depends on kavach-core directly
│       │   └── capabilities/   # Tauri v2 ACL — locked down, see §5.2
│       └── src/                # frontend
├── actions/github/             # Phase 4 composite action
└── docs/{THREAT-MODEL.md,SPEC-VAULT-FORMAT.md}
```

`kavach-core` must not depend on `clap`, must never print, and must never call
`std::process::exit`. That boundary is what lets the Tauri app and the CI action reuse the
exact same code instead of shelling out to the CLI and parsing its stdout.

---

## 3. Command specifications

| Command | Unlock | Behaviour | Exit |
|---|---|---|---|
| `kavach init [--keychain\|--no-keychain]` | — | Creates `.kavach/`, prompts passphrase twice, generates DEK + salt, writes vault + manifest, appends rules to project `.gitignore`. Refuses if `.kavach/` exists (`--force`). | 0, 3 |
| `kavach set KEY=VALUE` | yes | `KEY` alone → hidden prompt, keeping the value out of shell history. `--stdin` reads from stdin. | 0, 4 |
| `kavach set -f .env [--overwrite]` | yes | Bulk import. Summary only (n added / skipped / conflicting), never values. Adds `.env` to `.gitignore`, prints the `rm .env` command rather than deleting the user's file. | 0 |
| `kavach get KEY` | yes | Value to stdout, **no trailing newline when stdout is not a TTY**. Warns on stderr when it *is* a TTY. | 0, 5 |
| `kavach list [--json]` | no | Names + `updated_at` from the manifest. Never values or lengths. Marks output `(unverified)` when read without unlock. | 0 |
| `kavach run [--] <cmd> [args…]` | yes | Decrypts in memory, spawns child with secrets merged into its env, forwards stdio and SIGINT/SIGTERM, **exits with the child's exact code**, `128+signum` on signal death. | child's |
| `kavach rm KEY` | yes | Removes a key. | 0, 5 |
| `kavach unlock` / `lock` | — | Start/clear the cached session (Phase 2). `lock` always succeeds. `lock --all`. | 0 |
| `kavach rotate [--passphrase]` | yes | Re-derive KEK, re-wrap DEK. Body untouched. | 0 |
| `kavach export --recovery <file>` | yes | DEK wrapped under a freshly generated, shown-once recovery code. Mitigates the proposal's "master passphrase lost" risk (§10). | 0 |
| `kavach keygen` | — | Phase 3. age X25519 identity at `~/.kavach/identity`, mode 0600. | 0 |
| `kavach share --with <age1…>` / `unshare --id` | yes | Phase 3. Append/remove an age wrap. `unshare` warns loudly that revocation is not retroactive and secrets must be rotated. | 0 |
| `kavach audit [--since]` | no | Phase 3. Local JSONL. | 0 |

Global flags: `--vault <path>`, `--json`, `--no-keychain`, `--no-agent`. `KAVACH_PASSPHRASE`
is documented as CI-only and warns on stderr when used on an interactive TTY.

**`kavach run` details that are easy to get wrong and must have tests:**
- Secrets override inherited env vars of the same name — document it; it's the useful direction.
- `--only KEY1,KEY2` for least-privilege injection in CI.
- stdin stays `Stdio::inherit()` or interactive children break.
- Signal forwarding needs `signal-hook` on Unix; on Windows, handle `CTRL_C_EVENT` via a console handler and do not attempt POSIX semantics.
- Windows: build the argument vector properly; never construct a command line by string concatenation.
- Never log the resolved environment, at any verbosity.

---

## 4. Phased plan (CLI)

### Phase 0 — Design & spec · 3–4 days

1. **`docs/SPEC-VAULT-FORMAT.md`** — §2.2 expanded, with a worked hex dump of a 2-secret vault.
2. **`docs/THREAT-MODEL.md`** — the honest one. In scope: `.env` committed to git, secrets at
   rest on a stolen or backed-up disk, casual reads by unrelated processes, plaintext secrets
   in chat. **Explicitly out of scope, stated up front:**
   - A same-user process can read `/proc/<pid>/environ` of a `kavach run` child on Linux. Env injection is not a sandbox.
   - `mlock` is best-effort; under memory pressure or a low `RLIMIT_MEMLOCK`, keys may reach swap.
   - A keychain-cached DEK is readable by anything in the user's login session. That is the price of not re-prompting.
   - Key *names* are not confidential (unencrypted manifest).
   - No protection against a compromised machine, a keylogger, or a malicious child command.
   - **Phase 5 addition:** the desktop app renders in a webview; see §5.2 for what that changes.
   - *Note what Rust does fix versus the Node design:* secret values are zeroed on drop and are compile-time protected from accidental `Debug` printing.
3. **Argon2id parameters:** start at `m_cost = 256 MiB, t_cost = 3, p_cost = 4`. Benchmark in
   `--release` on the target laptop and on the weakest machine you care about; record real
   numbers in the spec. Params live in the header, so they're upgradable per-vault.
4. Freeze the command spec (§3). Check the crates.io + npm name `kavach` for availability.

**Exit criteria:** someone else could write a compatible reader from the spec alone.

### Phase 1 — MVP core · ~2.5 weeks

1. Workspace scaffold: `kavach-core` + `kavach-cli`, `#![forbid(unsafe_code)]` in core,
   clippy with `-D warnings`, rustfmt, CI matrix.
2. `crypto.rs` — `derive_kek`, `generate_dek`, `wrap_dek`/`unwrap_dek`, `seal_body`/`open_body`.
   All keys are `Zeroizing`/`SecretBox`. Unit tests against known-answer vectors.
3. `format.rs` — round-trip tests, plus **the first frozen fixture in `tests/vectors/v1/`**.
4. `vault.rs` — **atomic writes**: write `vault.enc.tmp`, `sync_all()`, then rename. A
   half-written vault is unrecoverable data loss; this is not optional. Same for the manifest.
5. `dotenv.rs` — quoted values, escapes, `export ` prefix, `#` comments, multiline, CRLF, BOM.
   Round-trip property tests (`proptest`) plus a corpus of real-world `.env` files.
6. `discovery.rs` — walk up from cwd, stop at a `.git` boundary or filesystem root.
7. Child spawn: exit codes, signal forwarding, Windows argument handling.
8. Commands: `init`, `set` (single + `-f`), `get`, `list`, `run`, `rm`.
9. Hidden passphrase prompt; `KAVACH_PASSPHRASE` fallback for non-TTY.
10. `assert_cmd` integration tests that spawn real children and assert on their observed env.

**Acceptance criteria**
- `kavach init && kavach set -f .env && kavach run -- printenv DB_PASSWORD` works on macOS, Linux, and Windows.
- One flipped byte anywhere in `vault.enc` (including the header) yields a clean *"vault is corrupt or has been tampered with"* — never a panic, never a stack trace.
- The frozen v1 vector opens.
- No plaintext secret written to disk during `run` — asserted by watching the temp dir and, on Linux, an `strace` spot-check.
- Warm `kavach run` wall clock < 50ms on the cached path (this is the metric that Rust makes real).
- Every command's `--help` is written prose, not derive-generated filler.

### Phase 2 — Keychain, sessions & agent · ~1.5 weeks

1. `keyring` v3 behind a trait with three impls: OS keychain, env-var, and null. Backend
   selection at runtime; **a keychain failure downgrades to a passphrase prompt with a
   warning**, never a hard error.
2. Session: DEK stored under service `kavach`, account `<vault_id>`; expiry in
   `~/.kavach/sessions/<vault_id>.json`. Every read checks expiry first and deletes the stale
   keychain entry. Default TTL 15 min, configurable.
3. **`kavach-agent`** — this is the Rust-enabled upgrade over the Node plan. A small daemon
   holding the DEK in `mlock`ed, `Zeroizing` memory, reachable over a unix socket
   (mode 0600, in `$XDG_RUNTIME_DIR`) or a Windows named pipe with an owner-only DACL. It
   never returns the DEK — clients send a request and receive the decrypted body or an error.
   Strictly better than a keychain-stored DEK, and it becomes the tray app's backend in Phase 5.
   Peer credential check (`SO_PEERCRED` / `getpeereid`) so only the same uid can connect.
4. `unlock` / `lock` commands; `--no-agent` falls back to keychain, then to prompting.
5. Test the no-D-Bus, headless Linux path explicitly — it must fall through cleanly.

**Acceptance:** the second consecutive `kavach run` performs no Argon2id work (assert via a
counter and timing). After TTL expiry the next run re-prompts. `--no-keychain --no-agent`
touches neither. Killing the agent locks the vault immediately.

### Phase 3 — Team sharing + audit · ~2 weeks

1. `kavach keygen` → age X25519 identity, `~/.kavach/identity` mode 0600 (or passphrase-wrapped).
2. `share --with` appends an `age` wrap of the DEK. `unshare --id` removes it, with a loud
   non-retroactive-revocation warning.
3. Unlock order: agent → keychain session → age identity → passphrase.
4. Vault becomes git-committable: drop `vault.enc` from `.gitignore`, document the workflow,
   and handle merge conflicts. It's a binary file, so git can't merge it — document manual
   re-application for Phase 3 and build `kavach merge` (open both sides, union by
   `updated_at`) only if it actually hurts in practice.
5. `audit.rs` — append-only JSONL of `{ts, event, key, pid, command}`. **Never values.**
   Local, gitignored, and labelled honestly: tamper-*evident* at best, not tamper-proof.

**Acceptance:** vault created on machine A, shared to machine B's public key, committed to a
repo, cloned and opened on B with no shared passphrase. Verified on two real machines.

### Phase 4 — CI integration · ~1 week

1. **GitHub Action** as a *composite* action: download the pinned release binary (checksum
   verified), unlock via an age identity from a repo secret, then emit `::add-mask::<value>`
   for **every value before any of them is exported**. Multiline values must be masked line
   by line — GitHub masks per-line.
2. Azure Pipelines: `##vso[task.setvariable variable=X;issecret=true]`.
3. A deliberate leak test: a job that echoes a secret and asserts the log shows `***`.
4. This is now *cheaper* than the Node plan — a static binary means no runtime setup step.

### Phase 5 — Tauri desktop app · ~3 weeks

See §5. This is the phase that did not exist in the proposal.

### Phase 6 — Hardening & release · ~1.5 weeks

1. Self-review against `THREAT-MODEL.md`, item by item.
2. `cargo audit` + `cargo deny` in CI; `Cargo.lock` committed; dependency review.
3. `cargo fuzz` on `format.rs` and `dotenv.rs` — no panics on malformed input.
4. README with the threat model's limits **above the fold**, not buried.
5. Release per §6. `SECURITY.md` with a disclosure address.

---

## 5. The Tauri desktop app

### 5.1 What it is for

Tauri is not needed by the CLI at all, so the app has to justify itself on its own. Three
things it does that a CLI can't, which map onto real gaps in the proposal:

1. **A tray app that is the session agent.** The Phase 2 `kavach-agent` gets a GUI front end:
   lock state at a glance, a global "Lock all vaults" action, and a passphrase prompt in a
   proper window rather than a terminal. This is the natural home for the idle-timeout UX.
2. **Vault browser.** Multiple projects' vaults in one list, key names and metadata, add /
   rename / delete, `.env` import via drag-and-drop. This replaces the proposal's Phase 4
   VS Code extension for the "show lock state, warn about stray `.env`" job, and does it for
   every editor rather than one.
3. **Approval prompts.** When a `kavach run` needs an unlock, the agent can surface a native
   dialog naming the requesting command — closer to how 1Password's desktop integration works,
   and a real usability win over a terminal password prompt inside a build script.

The desktop app depends on `kavach-core` and talks to `kavach-agent`. It must never
re-implement crypto or spawn the CLI and parse stdout.

### 5.2 Tauri security rules — non-negotiable

A webview is a browser, and putting secrets in one is a threat-model regression that has to be
contained deliberately. `docs/THREAT-MODEL.md` gains a desktop section covering:

- **Plaintext values never cross the IPC boundary by default.** The frontend receives key
  names and metadata. A value crosses only on an explicit per-key "reveal" or "copy" action,
  and is cleared from frontend state immediately after.
- **Copy-to-clipboard goes through the Rust side**, with a timed clipboard clear. Never hold
  the value in JS to copy it.
- **Devtools disabled in release builds.** They are a live secret-inspection tool otherwise.
- **Strict CSP, zero remote content.** `default-src 'self'`; no CDN, no remote fonts, no
  analytics, no auto-updating web assets. A supply-chain compromise of any frontend dependency
  would otherwise sit in the same process as decrypted secrets.
- **Tauri v2 capabilities locked to a minimal allowlist** in `src-tauri/capabilities/`. Default
  deny; enable individual commands only. No `shell:allow-execute`, no filesystem scope beyond
  what the vault browser needs.
- **Frontend dependency budget: small, and justified per package.** The stack is Vite +
  React + TypeScript — the Node ecosystem, as chosen. That is a deliberate trade: better
  ergonomics and a frontend anyone can contribute to, against more third-party code sitting
  in the same process as decrypted secrets. It is only acceptable alongside the four rules
  above — no remote content, no plaintext over IPC by default, no devtools in release, and
  clipboard handling in Rust — because those are what stop a compromised npm package from
  reaching a value or exfiltrating one.

  Concretely: React + React-DOM as the only runtime dependencies, `@tauri-apps/api` and
  `@tauri-apps/plugin-dialog` for IPC, and no component library, no CSS framework, no icon
  package, no analytics. The built bundle is ~202 KB (64 KB gzipped). Adding a runtime
  dependency should be a reviewed decision, and `npm audit` belongs in CI (Phase 6).
  Sourcemaps are off in production builds.
- Linux uses WebKitGTK, which behaves differently from WebView2/WKWebView — test on all three,
  don't assume Chromium behaviour.

### 5.3 Phase 5 tasks

1. Tauri v2 scaffold, workspace-integrated, sharing the `kavach-core` dependency.
2. Tray icon + menu (`tauri::tray`), `tauri-plugin-autostart`, `tauri-plugin-single-instance`.
3. Agent IPC client; lock/unlock state and idle countdown surfaced in the tray.
4. Vault browser: list vaults, list keys, add/edit/delete, `.env` drag-and-drop import.
5. Unlock dialog + approval prompt flow.
6. Stray-`.env` detector for registered project directories.
7. Capabilities file reviewed line by line; devtools off in release; CSP verified in a built
   bundle, not just in dev.
8. Signing & notarization — or an explicit decision to ship unsigned with documented
   install instructions (see §7.2).

**Acceptance:** with the tray app running and a vault unlocked, `kavach run` in a terminal
succeeds without prompting. Locking from the tray causes the next `kavach run` to prompt. A
build-bundle inspection confirms no remote origins are reachable and devtools are absent.

---

## 6. Distribution

Ordered by expected use:

1. **GitHub Releases** — prebuilt binaries for `x86_64`/`aarch64` × linux-gnu, linux-musl,
   macOS, Windows. Checksums + a shell/PowerShell install script. This is the primary channel.
2. **`cargo install kavach`** — for people who already have Rust.
3. **`cargo binstall kavach`** — fetches the release binary; near-free to support if release
   asset names follow the convention.
4. **Homebrew tap, Scoop bucket, AUR** — AUR matters here specifically because the dev machine
   is Arch-based; a `kavach-bin` PKGBUILD is a half-hour of work.
5. **npm wrapper (optional)** — a tiny package whose `postinstall` downloads the matching
   binary, preserving `npm i -g kavach` from the proposal. Worth doing only if the npm channel
   is genuinely wanted; it's a shim over the real artifact, and postinstall-downloader packages
   are increasingly distrusted.
6. **Tauri app** — `.dmg`, `.msi`/`.exe`, `.AppImage`/`.deb`, via `tauri build`. Signing per §7.2.

`cargo-dist` (published as `dist`) automates 1, 3, and 4 from a single config, and can also
generate the npm wrapper. **Verify its current maintenance status before committing to it** —
if it looks stale, a hand-written release workflow with `cross` for the matrix is maybe a day
of work and has no third-party dependency.

---

## 7. Open decisions to settle before writing code

1. **Name availability** — `kavach` on crates.io *and* npm (if the wrapper is wanted). Check
   now; it affects the README, the binary name, and every doc.
2. **Does the desktop app ship signed?** Signing costs ~$99/yr (Apple) plus a Windows cert and
   contradicts the proposal's *"Infrastructure cost: none"* (§11). Three options: (a) CLI only
   for v1, desktop deferred until there's a reason to pay; (b) ship the desktop app unsigned
   with documented Gatekeeper/SmartScreen workarounds — acceptable for a developer audience,
   bad for anyone else; (c) pay. **Recommendation: (a).** Ship the CLI first, build the desktop
   app in Phase 5 for personal use and Linux/AppImage distribution, and only pay for signing if
   real users ask for it.
3. **Agent vs. keychain** — the Node plan left this open; Rust settles it. Build the agent
   (§4, Phase 2), keep the keychain as the fallback for when the agent isn't running.
4. **Keep `kavach get`?** It's the one command that puts a plaintext secret on a terminal and
   the one most likely to land in shell history via `$(kavach get X)`. **Recommendation: keep
   it** — scripts need it — but warn on a TTY and document `kavach run` as the default path.
5. **Merge strategy for a git-committed binary vault** (Phase 3). Recommendation: document
   manual resolution first; build `kavach merge` only if it proves painful.
6. **License** — Apache-2.0 (patent grant, friendlier for corporate adoption) vs. MIT.
   Recommendation: **Apache-2.0**, or the Rust-ecosystem-conventional dual MIT/Apache-2.0.
7. **MSRV** — pin one and test it in CI, or track stable. Recommendation: track stable with a
   documented floor; a security tool has no reason to support old toolchains.

---

## 8. Sequenced next steps

1. Settle §7.1 (names), §7.2 (signing — it determines whether Phase 5 is in v1 at all), §7.6 (license).
2. Write `docs/SPEC-VAULT-FORMAT.md` and `docs/THREAT-MODEL.md` (Phase 0).
3. Scaffold the workspace and land `crypto.rs` + `format.rs` with the first frozen vector —
   before any CLI surface exists.
4. Build `init` / `set` / `run` as the first vertical slice; dogfood it on one real project for
   a week before adding `get` / `list` / `rm`.
5. Benchmark Argon2id in `--release` on the real target machine and write the chosen parameters
   into the spec before any vault is created that you care about keeping.

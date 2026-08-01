# Kavach (कवच)

A local, encrypted secrets vault for developers. Rust CLI + Tauri desktop app.

Instead of a plaintext `.env` file, secrets live in an encrypted vault and reach
a process only for the lifetime of that process.

```bash
kavach init                    # create an encrypted vault in this project
kavach set -f .env             # import your existing .env, then delete it
kavach run -- npm start        # run with secrets in the child's environment only
```

Nothing is written to disk in plaintext, and the calling shell's environment is
never touched.

## What it protects — and what it doesn't

**Read this before trusting it with anything.** The full version is
[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

It protects against a `.env` committed to git, a stolen or backed-up disk, and
other processes casually reading files. Vault contents are XChaCha20-Poly1305
under an Argon2id-derived key, and the file is tamper-evident: flipping any byte
makes it fail to open rather than silently succeed.

It does **not** protect against:

- **The command you run.** `kavach run` puts secrets in a child's environment,
  and on Linux a same-user process can read `/proc/<pid>/environ`. Env injection
  is not a sandbox. The gain over `.env` is that exposure lasts one process
  instead of forever on disk. This is equally true of Vault and Doppler.
- **A compromised machine.** Keyloggers and same-user malware defeat it.
- **Key names being secret.** `kavach list` works without a passphrase because
  key *names* sit in an unencrypted, unauthenticated manifest. Values never do.
- **A lost passphrase.** There is no recovery path and no backdoor.

## Status

Phase 1 (MVP) and the desktop app are built and tested. Phases 2–4 from
[BUILD-PLAN.md](BUILD-PLAN.md) — OS keychain sessions, `age`-based team sharing,
CI integration — are not.

| | |
|---|---|
| Built | `init` `set` `get` `list` `run` `rm` `rotate`, `.env` import, desktop vault browser |
| Not built | keychain/agent sessions, `share`/`unshare`, audit log, GitHub Action, recovery export |

## Install

No published release yet. From source:

```bash
cargo build --release -p kavach-cli
```

The binary lands at `target/release/kavach`. It is a single file with no runtime
dependencies.

## Commands

| Command | Unlocks? | Notes |
|---|---|---|
| `kavach init [--force]` | — | `--force` destroys the existing vault; it asks first on a terminal |
| `kavach set KEY=VALUE` | yes | `kavach set KEY` prompts instead, keeping the value out of shell history |
| `kavach set -f .env [--overwrite]` | yes | Prints counts only, never values. Gitignores the file |
| `kavach get KEY` | yes | No trailing newline when piped, so `$(kavach get K)` is exact. Warns on a TTY |
| `kavach list [--verify] [--json]` | no | Names and timestamps only. `--verify` checks the manifest against the vault |
| `kavach run [--only K1,K2] -- <cmd>` | yes | Forwards the child's exact exit code, and `128+signum` on signal death |
| `kavach rm KEY` | yes | |
| `kavach rotate` | yes | Re-wraps the data key; instant regardless of vault size |

Global: `--vault <DIR>`, `--json`. `KAVACH_PASSPHRASE` is for CI and warns when
used interactively.

### Exit codes

`0` ok · `2` no vault · `3` vault exists · `4` bad passphrase · `5` no such key ·
`6` bad key name · `7` corrupt vault · `8` malformed `.env` · `127` command not
found · otherwise the child's own code.

## Desktop app

A vault browser and session holder: unlock once, see key names and lock state
across projects, reveal or copy individual values, import a `.env`, and get
warned about stray plaintext `.env` files.

```bash
cd apps/kavach-desktop
npm install
npm run tauri dev
```

It follows strict rules because a webview is a browser sitting next to
plaintext secrets: values do not cross the IPC boundary unless you click to
reveal one, copy-to-clipboard happens on the Rust side so the value never
enters JavaScript (and clears after 30s), devtools are absent from release
builds, the CSP forbids all remote content, and Tauri capabilities are
default-deny. Session keys live in the app's memory with a 15-minute idle
timeout, so quitting locks everything.

One known gap: the passphrase is typed into the webview and crosses IPC. A
native dialog would avoid that and isn't built yet.

> On some Linux/Mesa setups WebKitGTK logs `Failed to create GBM buffer`. It is
> cosmetic; `WEBKIT_DISABLE_DMABUF_RENDERER=1` silences it.

## Design

Two layers of keys, decided up front rather than retrofitted:

```
passphrase ──Argon2id──> KEK ──wraps──> DEK ──XChaCha20-Poly1305──> vault body
```

A random data key encrypts the body; the passphrase-derived key only wraps it.
Rotation re-wraps in O(1) instead of re-encrypting every secret, and Phase 3
sharing appends a second wrap of the same key without a format break.

- **XChaCha20-Poly1305**, not the AES-256-GCM originally proposed: a 24-byte
  nonce makes random nonces safe with no counter to get wrong.
- **The whole file prefix is authenticated**, not just the header JSON — the
  version byte lives outside the JSON and would otherwise be forgeable.
- **Atomic writes** with a directory `fsync`, because a half-written vault is
  unrecoverable.
- **Keys are `Zeroizing`** and `Vault` has no `Debug`, so a secret cannot be
  wiped late or logged by accident.

Format details: [docs/SPEC-VAULT-FORMAT.md](docs/SPEC-VAULT-FORMAT.md).

## Layout

```
crates/kavach-core     format, crypto, storage — never prints, prompts, or exits
crates/kavach-cli      the `kavach` binary
apps/kavach-desktop    Tauri v2 + Vite + React
```

`kavach-core` is the single implementation shared by every front end, which is
why the desktop app links it directly instead of shelling out to the CLI.

## Development

```bash
cargo test --workspace       # 69 tests
cargo clippy --workspace --all-targets
```

The `.env` parser, the container format, and the corruption paths carry the
tests worth reading. Argon2id is compiled at `opt-level = 3` even in debug builds
so tests aren't crippled by it.

`crates/kavach-core/tests/vectors/` holds real encrypted vaults from past
versions, and every build must still open them. Unit tests round-trip the current
code against itself and would pass happily if the format silently changed; these
files cannot change. Never regenerate one to fix a failing test — that failure is
either a real compatibility break or a format change that needs a new version
byte and a new vector beside the old one.

## License

Apache-2.0.

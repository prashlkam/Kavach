# Kavach vault format, version 1

This is normative. An implementation that follows it can read and write vaults
that the reference implementation accepts. Every future change bumps the version
byte and adds a fixture to `crates/kavach-core/tests/vectors/`, and every build
must continue to open every committed fixture — that rule is what stops a release
from bricking someone's secrets.

## Files

```
.kavach/
├── vault.enc       encrypted secrets              mode 0600
└── manifest.json   untrusted key-name cache       mode 0644
```

The directory is mode 0700.

## Container layout

`vault.enc` is a single binary file:

```
offset    size    field
0         7       magic          b"KAVACH\x1f"
7         1       format version u8, currently 1
8         4       header length  u32, little endian
12        hlen    header         UTF-8 JSON
12+hlen   24      nonce          XChaCha20-Poly1305
36+hlen   rest    ciphertext     body || 16-byte Poly1305 tag
```

### Associated data

**The AEAD associated data is `bytes[0 .. 12+hlen]`** — the magic, the version
byte, the length prefix, and the header JSON, exactly as they appear on disk.

Two consequences, both deliberate:

- Authenticating the *whole* prefix rather than just the JSON is required. The
  version byte lives outside the JSON, so header-only AAD would let an attacker
  flip it undetected.
- A decoder must pass the **raw on-disk bytes** as AAD, never a re-serialization
  of the parsed header. Round-tripping through a JSON library can reorder keys or
  change whitespace, and the AAD would no longer match what was authenticated.

A decoder must also reject a file whose framing version byte disagrees with the
header's `v` field.

## Header

```jsonc
{
  "v": 1,
  "vault_id": "01KYZ5B8YQNEJEPDPX7A7EJ6MM",   // ULID, stable for the vault's life
  "cipher": "xchacha20poly1305",
  "kdf": {
    "alg": "argon2id",
    "m_cost": 131072,      // KiB — 128 MiB
    "t_cost": 3,           // passes
    "p_cost": 4,           // lanes
    "salt": "<base64, 16 bytes>"
  },
  "wraps": [ /* see below */ ],
  "created_at": "2026-08-01T17:18:31.383055471Z",   // RFC 3339
  "updated_at": "2026-08-01T17:18:31.663419251Z"
}
```

All binary fields are standard base64 with padding. KDF parameters live in the
file so a vault created with weak settings can be upgraded in place, and a vault
created on a strong machine still opens on a weak one.

A decoder must reject `hlen > 1 MiB` before allocating.

## Key hierarchy

```
passphrase ──Argon2id(salt, m, t, p)──> KEK ──wraps──> DEK ──AEAD──> body
                                                 ▲
age X25519 recipient ───────────────────────────┘   (version 1 parses, does not yet use)
```

The DEK is 32 random bytes generated once at `init`. It encrypts the body and
never changes. The KEK is derived per unlock and never stored.

`wraps` is a list, which is what makes rotation and sharing cheap:

- Changing the passphrase re-derives a KEK and re-wraps the DEK. The body is
  untouched, so rotation is O(1) rather than O(secrets).
- Sharing (Phase 3) appends a wrap of the same unchanged DEK. Old vaults stay
  readable and the format does not change.

### Wrap variants

```jsonc
// The DEK sealed under the Argon2id-derived KEK.
{ "type": "passphrase", "id": "pass-0", "nonce": "<base64, 24 bytes>", "wrapped": "<base64, 48 bytes>" }

// Phase 3. Version-1 implementations must parse and preserve this variant so a
// shared vault round-trips losslessly through an older client, but need not
// unlock with it.
{ "type": "age", "id": "alice", "recipient": "age1…", "wrapped": "<base64>" }
```

A passphrase wrap is `XChaCha20-Poly1305(key = KEK, nonce, plaintext = DEK,
aad = b"kavach-dek-wrap-v1")`, so wrapped DEKs are 32 + 16 = 48 bytes.

All passphrase wraps share the header salt, so unlocking derives the KEK exactly
once and then tries each wrap. A tag mismatch at the wrap layer means **wrong
passphrase**; a tag mismatch at the body layer means **corrupt or tampered**.
Both are the same cryptographic event but mean very different things to a user,
so implementations should distinguish them.

## Body

The plaintext is UTF-8 JSON:

```jsonc
{
  "secrets": {
    "DB_PASSWORD": {
      "value": "…",
      "created_at": "2026-08-01T17:18:31Z",
      "updated_at": "2026-08-01T17:18:31Z",
      "version": 3
    }
  }
}
```

Key names must match `[A-Za-z_][A-Za-z0-9_]*` — they become environment variable
names. `version` increments on each overwrite.

## Manifest

`manifest.json` is unencrypted and **unauthenticated**:

```jsonc
{
  "vault_id": "01KYZ…",
  "generated_at": "2026-08-01T17:18:31Z",
  "keys": [ { "name": "DB_PASSWORD", "updated_at": "2026-08-01T17:18:31Z" } ]
}
```

It exists so `kavach list` works without a passphrase. Nothing security-relevant
may be decided from it. Value lengths are deliberately absent — they leak more
than names do. See `THREAT-MODEL.md`.

## Durability

Writers must be atomic: write to a temp file in the same directory, `fsync` it,
rename over the target, then `fsync` the directory. Skipping the final directory
sync can lose the rename on a crash even after the data was synced.

## Worked example

A vault holding one secret, produced by the reference implementation:

```
00000000  4b 41 56 41 43 48 1f 01   magic "KAVACH\x1f", version 1
00000008  af 01 00 00               header length = 431
0000000c  7b 22 76 22 3a 31 …       431 bytes of header JSON (shown above)
000001bb  c2 56 95 4e e1 35 26 be   nonce (24 bytes)
          43 8c 20 e9 59 07 87 2c
          9b ef 19 22 03 8a 42 36
000001d3  …                         160 bytes of ciphertext + tag
                                    total file size: 627 bytes
```

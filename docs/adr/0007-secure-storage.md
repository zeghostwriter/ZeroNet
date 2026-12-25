# 0007 — Secrets on disk: 0600 files and Argon2id, no OS keychain yet

- Status: accepted for the file store; keychain not implemented
- Date: 2026-12-05

## Context

The app stores profiles that contain credentials. The desktop window also stores
a PIN for its idle lock. Two different problems: a secret that must be read back
verbatim, and a short numeric code that must only be verified.

## Decision

- Profiles stay in the existing SQLite database, read by both shells.
- `store.rs` is the `SecretStore` seam with a `FileStore`: directory 0700, files
  0600, atomic replace, and keys that cannot traverse paths (`../` and absolute
  paths are rejected, with a test).
- `lock.rs` hashes the PIN with Argon2id and a random salt from the OS RNG,
  through the `argon2` crate — no custom cryptography. `pin_matches` verifies in
  constant time. A four-digit PIN is ten thousand values; a fast hash would make
  the stored value a lookup table away from the PIN, which is why the KDF is
  memory-hard.
- The lock is a shoulder-surfing guard, not disk encryption. The plate says so.

## Consequences

- No OS keychain integration. `keyring` (Secret Service, Keychain, Credential
  Manager) is the intended direction and is **not added**; adding it needs the
  platform libraries in CI and a Linux Secret Service to test against.
- Nothing here protects against an attacker who can read the user's files as the
  user. That is stated rather than implied.

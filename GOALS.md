# secretd — Goals and Status

**Document type:** Canonical goal register and implementation status
**Project:** secretd

This file is the single source of truth for what `secretd` set out to achieve,
what is already implemented, and what remains. It exists so that a human or an
autonomous agent can understand the project's state without re-reading the
entire source tree.

## How to use this file

- **Before starting work**, read this file to see what is already done. Do not
  re-implement an achieved goal unless it is explicitly reopened.
- **When adding a goal**, add it to the appropriate section below with a stable
  ID (`G<n>`), a short title, detail, and a status. Keep IDs stable; append new
  ones rather than renumbering.
- **When completing a goal**, change its status and add evidence (files,
  commands, or tests). Do not mark a goal achieved without an acceptance test.
- **Future work belongs here.** `README.md` gives an overview, `REQUIREMENTS.md`
  defines what must be built, and `DESIGN.md` defines how; this file records
  progress against both.

### Status legend

| Marker | Meaning |
|---|---|
| ✅ Achieved | Implemented and covered by executed tests or verified behavior. |
| 🟡 Partial | Partially implemented, or implemented without full test/review coverage. |
| ⬜ Not achieved | Planned but not implemented. |

## Status summary

| Area | Achieved | Partial | Not achieved |
|---|---|---|---|
| Foundation and architecture | 3 | 0 | 0 |
| Cryptography and key hierarchy | 7 | 0 | 1 |
| Vault and persistence | 6 | 0 | 2 |
| Authentication and profiles | 8 | 0 | 1 |
| Daemon and session | 5 | 0 | 1 |
| IPC and CLI | 5 | 1 | 1 |
| Testing and security validation | 4 | 1 | 3 |
| Future extensions | 0 | 0 | 1 |

---

## 1. Foundation and architecture

### G1 — Module architecture ✅
Separate `crypto`, `vault`, `auth`, `daemon`, `ipc`, and `cli` subsystems with
clear responsibilities and no circular dependencies.
**Evidence:** `src/lib.rs`, the six module directories under `src/`.

### G2 — Maintained dependency policy ✅
Use established, maintained crates rather than hand-written primitives; remove
prototype dependencies that conflict with the design.
**Evidence:** `Cargo.toml` (`argon2`, `chacha20poly1305`, `hkdf`, `sha2`,
`zeroize`, `thiserror`; `serde_json`/`chrono`/`dialoguer` removed).

### G3 — Structured error handling ✅
Per-subsystem error types using `thiserror`; no secret values in error output.
**Evidence:** `CryptoError`, `VaultError`, `AuthError`, `ProtocolError`,
`io::Error` mapping across the modules.

---

## 2. Cryptography and key hierarchy

### G4 — OS CSPRNG key generation ✅
Generate keys, salts, nonces, and vault IDs from the operating-system CSPRNG.
**Evidence:** `src/crypto/mod.rs::random_bytes` (`OsRng`), `src/crypto/keys.rs`.

### G5 — Argon2id password KDF ✅
Derive password-based keys with persisted, validated Argon2id parameters.
**Evidence:** `src/crypto/kdf.rs`; parameters m=19456 KiB, t=2, p=1.

### G6 — HKDF-SHA-256 derivation ✅
Use HKDF-SHA-256 for key derivation where a KDF is required.
**Evidence:** `src/crypto/kdf.rs`.

### G7 — Authenticated encryption ✅
Encrypt with XChaCha20-Poly1305 and reject tampered ciphertext.
**Evidence:** `src/crypto/encryption.rs`; `tests/crypto.rs::aead_round_trip_and_tamper`.

### G8 — Key wrapping and unwrapping ✅
Wrap/unwrap IMK and VEK with authenticated associated data.
**Evidence:** `src/crypto/key_wrapping.rs`; `tests/crypto.rs::key_wrap_round_trip_and_wrong_kek`.

### G9 — n-of-n secret sharing for AND factors ✅
Combine multiple factors within one profile using n-of-n XOR secret sharing.
**Evidence:** `src/crypto/secret_sharing.rs`; `tests/crypto.rs::secret_sharing_requires_all_shares`;
`tests/vault.rs::multi_factor_profile_requires_all_passwords`.

### G10 — Zeroization of sensitive material ✅
Zeroize password buffers, intermediate keys, and decrypted entries; usable
keys are dropped on lock.
**Evidence:** `zeroize`/`Zeroizing` usage in `src/crypto/*`, `src/cli/commands.rs`,
`src/vault/store.rs`.

### G11 — Key rotation and rewrapping ⬜
Rotate the IMK/VEK and rewrap dependent keys, including a master-password
change path. Profile password changes rewrap only the affected profile (✅),
but full IMK/VEK rotation is not exposed.
**Remaining:** rotation operations, master-password change command, tests.
**References:** `REQUIREMENTS.md` §2.6, `DESIGN.md` §3.4.

---

## 3. Vault and persistence

### G12 — Encrypted entry model ✅
Entries with encrypted title, username, password, URL, notes, and arbitrary
key-value attributes.
**Evidence:** `src/vault/entry.rs`, `src/vault/store.rs`.

### G13 — Entry operations ✅
Create, read, edit, delete, search, and list entries, gated on vault lock
state.
**Evidence:** `src/vault/store.rs`; CLI `entry add|get|edit|delete|search|list`;
`tests/vault.rs`.

### G14 — Versioned vault container format ✅
Versioned header, key material, profiles, and encrypted payload with algorithm
identifiers.
**Evidence:** `src/vault/format.rs`, `VAULT_FORMAT_VERSION = 1`.

### G15 — Atomic persistence ✅
Write a private temp file, fsync, rename, and sync the parent directory so an
interrupted write leaves the previous vault intact.
**Evidence:** `src/vault/persistence.rs`; `tests/vault.rs::save_while_locked_is_rejected_and_preserves_entries`.

### G16 — Corruption and tamper detection ✅
Reject tampered ciphertext and corrupt vault data instead of silently accepting
it.
**Evidence:** `tests/vault.rs::tampering_is_detected`,
`corrupt_restore_does_not_destroy_vault`.

### G17 — Encrypted backup and restore ✅
Back up and restore the encrypted vault without plaintext intermediates.
**Evidence:** `src/vault/persistence.rs`; CLI `vault backup|restore`;
`tests/vault.rs::backup_and_restore`.

### G18 — Encrypted on-disk search index ⬜
Search currently runs over decrypted in-memory entries while unlocked. There is
no encrypted search index at rest.
**References:** `README.md` known limitations, `MIGRATION.md` Phase 9.

### G19 — Multiple independent vaults ⬜
Support more than one vault in a daemon instance.
**References:** `DESIGN.md` §19 (future extension).

---

## 4. Authentication and profiles

### G20 — MASTERKEYS to IMK ✅
Derive the Master KEK from MASTERKEYS with Argon2id and use it to unwrap the
IMK.
**Evidence:** `src/auth/master.rs`; `tests/vault.rs::create_unlock_persist_and_wrong_password`.

### G21 — IMK to VEK to entries ✅
The IMK wraps the VEK and the VEK encrypts entries, preserving the hierarchy.
**Evidence:** `src/vault/store.rs`, `src/vault/entry.rs`, `src/crypto/key_wrapping.rs`.

### G22 — Random IMK and VEK ✅
Generate IMK and VEK randomly; never derive them directly from passwords.
**Evidence:** `src/vault/store.rs` initialization path.

### G23 — Independent password profiles recovering the same IMK ✅
Every profile wraps the same IMK with its own salt, parameters, nonce, and tag.
**Evidence:** `src/auth/profile.rs`; `tests/vault.rs::profiles_recover_same_imk_independently`.

### G24 — AND within a profile, OR across profiles ✅
Multiple factors within a profile require all factors; any enabled profile can
unlock.
**Evidence:** `src/auth/profile.rs::create_password_factors`, `unlock`;
`tests/vault.rs::multi_factor_profile_requires_all_passwords`.

### G25 — Profile lifecycle ✅
Add, change password, delete, enable, disable, and revoke profiles.
**Evidence:** `src/vault/store.rs`, CLI `profile add|change-password|delete|enable|disable|list`;
`tests/vault.rs::changing_profile_password_keeps_entries_readable`,
`disabled_profile_cannot_unlock`.

### G26 — Final recovery mechanism protection ✅
Refuse to delete the final usable recovery mechanism.
**Evidence:** `src/vault/store.rs` (`cannot remove the final recovery mechanism`).

### G27 — Profile persistence inside the vault ✅
Persist profiles in the encrypted vault container; never store plaintext
passwords.
**Evidence:** `src/vault/format.rs`, `src/auth/profile.rs`;
`tests/vault.rs::vault_file_does_not_contain_plaintext`.

### G28 — Additional authentication providers ⬜
Fingerprint, Bluetooth, hardware, FIDO2, and TPM providers behind the
`AuthProvider` trait. Only the password provider is implemented.
**Remaining:** implement and test each provider; do not report a provider as
implemented until it is tested.
**References:** `src/auth/providers/mod.rs`, `MIGRATION.md` Phase 8,
`DESIGN.md` §4.6–§4.8.

---

## 5. Daemon and session

### G29 — Daemon and vault state machine ✅
Model daemon lifecycle and vault states (`NotLoaded`/`Locked`/`Unlocked`, etc.)
and gate operations on them.
**Evidence:** `src/daemon/state.rs`, `src/daemon/server.rs`.

### G30 — Inactivity auto-lock and session TTL ✅
Lock automatically after a configurable inactivity period.
**Evidence:** `src/daemon/session.rs` (`is_expired`, `touch`), `server start --session-ttl`.

### G31 — Authentication retry limiting ✅
Bound failed authentication attempts.
**Evidence:** `src/daemon/session.rs` (`can_attempt`, `record_failure`, `record_success`).

### G32 — Lock zeroizes keys and retains profiles ✅
Zeroize IMK/VEK and clear decrypted entries on lock while keeping profiles
available for re-unlock.
**Evidence:** `src/daemon/session.rs`, `src/vault/store.rs`;
`tests/vault.rs::lock_clears_entries`.

### G33 — OS process hardening ✅
Disable core dumps and make the process non-dumpable on Linux.
**Evidence:** `src/daemon/mod.rs::harden_process` (`RLIMIT_CORE`, `PR_SET_DUMPABLE`).

### G34 — Memory locking ⬜
Apply `mlock`/`mlock2` to sensitive regions where permitted, and report when it
is unavailable.
**References:** `REQUIREMENTS.md` §7, `DESIGN.md` §9.3, `MIGRATION.md` Phase 9.

---

## 6. IPC and CLI

### G35 — Versioned protocol with structured errors ✅
`Request { version, request_id, command }` and
`Response { version, request_id, result }` with structured errors.
**Evidence:** `src/ipc/protocol.rs`, `PROTOCOL_VERSION = 1`.

### G36 — Length-prefixed framing with size limits ✅
`u32` big-endian length prefix, 16 MiB maximum, `read_exact`/`write_all`, and
rejection of oversized or truncated frames.
**Evidence:** `src/ipc/mod.rs`; `tests/ipc.rs::framing_round_trip`,
`oversized_frame_rejected`, `truncated_frame_rejected`.

### G37 — Socket permissions and peer verification ✅
Create the runtime directory `0700` and socket `0600`, and verify peer UID.
**Evidence:** `src/ipc/server.rs` (`set_permissions`, `verify_peer` via
`peer_cred`).

### G38 — Connection limits 🟡
Connections are handled and errors contained, but there is no explicit
concurrency/connection cap.
**Remaining:** bounded connection acceptance and tests.
**References:** `DESIGN.md` §10.2.

### G39 — Client authorization beyond UID ⬜
There is no per-client authorization policy; any same-UID client can use an
unlocked vault.
**References:** `DESIGN.md` §10.4, `README.md` known limitations.

### G40 — Full CLI command tree ✅
`init`, `server start|stop|status`, `unlock`, `lock`, `status`,
`vault load|save|backup|restore`,
`entry add|get|edit|delete|search|list`,
`profile add|change-password|delete|enable|disable|list`.
**Evidence:** `src/cli/commands.rs`.

### G41 — Safe secret handling in the CLI ✅
No passwords on command lines; no-echo TTY prompts; `entry get` prints only the
secret to stdout and diagnostics to stderr; `--socket` honored by all commands.
**Evidence:** `src/cli/commands.rs`.

---

## 7. Testing and security validation

### G42 — Cryptographic tests ✅
AEAD round trip and tamper rejection, wrap/unwrap with wrong KEK, secret
sharing, KDF determinism/salt sensitivity, nonce uniqueness.
**Evidence:** `tests/crypto.rs`.

### G43 — Vault and authentication tests ✅
Init/unlock/persist, wrong password, no plaintext at rest, independent profiles,
AND/OR semantics, lock clearing, backup/restore, tamper detection, profile
password change without re-encryption.
**Evidence:** `tests/vault.rs`.

### G44 — IPC tests ✅
Framing round trip, oversized and truncated frame rejection, protocol round
trip.
**Evidence:** `tests/ipc.rs`.

### G45 — Daemon end-to-end and concurrency tests ✅
Full daemon lifecycle over the socket and concurrent client safety.
**Evidence:** `tests/daemon.rs::daemon_end_to_end`,
`concurrent_clients_do_not_corrupt_store`.

### G46 — Security invariant coverage 🟡
Most `DESIGN.md` §15 invariants have explicit tests (same IMK, profile
isolation, no entry re-encryption, MASTERKEYS recovery, locked vault denial,
tamper rejection). A single consolidated invariant test matrix is still
missing.
**Remaining:** map every invariant to a named test.

### G47 — Cryptographic test vectors ⬜
Use published test vectors for the primitives in addition to round-trip tests.
**References:** `MIGRATION.md` Phase 9.

### G48 — Dependency audit ⬜
Record a dependency audit (maintenance status, advisories, versions).
**References:** `AGENTS.md` §5.1, `MIGRATION.md` Phase 9.

### G49 — Formal security review ⬜
Perform and record a formal security review of the cryptographic design and
implementation.
**References:** `AGENTS.md` §8, `MIGRATION.md` Phase 9.

---

## 8. Future extensions

### G50 — Extended platform and deployment features ⬜
Not started. Candidate work from `DESIGN.md` §19:

- Multiple client applications and client-specific access policies.
- Secret sharing between users.
- Hardware-backed key storage.
- FIDO2 security keys and TPM-based authentication.
- Biometric and Bluetooth device authentication.
- Encrypted secret synchronization and encrypted remote backup.
- Secret access auditing without logging secret values.
- Optional FUSE integration as a separate component.

These must not compromise the core key hierarchy.

---

## 9. Definition of done for this register

A goal is complete only when its implementation matches `DESIGN.md`, relevant
tests are added and pass, formatting and linting are clean, security
implications are reviewed, and documentation is updated. Do not mark a goal
achieved while tests fail or implementation is partial.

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

### Implementation references

Core source and tests were introduced in commit `73ceae3` ("Implement
persistent encrypted vault design"); documentation was reorganized in
`ff3300a` and `54fc6ab`. Achieved and partial goals below list the exact files,
symbols, tests, and introducing commit so future work can start from the code
instead of re-reading the whole tree. A **Tests** line that says there is no
dedicated test means the behavior is exercised indirectly or was verified
manually.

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
| Vault and persistence | 7 | 0 | 2 |
| Authentication and profiles | 11 | 0 | 1 |
| Daemon and session | 5 | 0 | 1 |
| IPC and CLI | 9 | 1 | 1 |
| Testing and security validation | 4 | 1 | 3 |
| Future extensions | 0 | 0 | 1 |

---

## 1. Foundation and architecture

### G1 — Module architecture ✅
Separate `crypto`, `vault`, `auth`, `daemon`, `ipc`, and `cli` subsystems with
clear responsibilities and no circular dependencies.

**Implementation:** `src/lib.rs` declares `pub mod auth, cli, crypto, daemon, ipc, vault`; each subsystem is a directory with a `mod.rs`. Dependency direction runs `crypto` <- `vault`/`auth` <- `daemon`/`ipc` <- `cli`.
**Tests:** Compile-time structure only; no dedicated test.
**Commit:** `73ceae3` (core implementation).

### G2 — Maintained dependency policy ✅
Use established, maintained crates rather than hand-written primitives; remove
prototype dependencies that conflict with the design.

**Implementation:** `Cargo.toml` pins `tokio 1`, `clap 4`, `serde 1`, `bincode 1.3`, `argon2 0.5`, `chacha20poly1305 0.10`, `hkdf 0.12`, `sha2 0.10`, `zeroize 1`, `thiserror 2`, `rand 0.8`, `rpassword 7`, `libc 0.2`; dev dependency `tempfile 3`. Prototype `serde_json`/`chrono`/`dialoguer` were removed.
**Tests:** Dependency resolution by `cargo`; no dedicated test.
**Commit:** `73ceae3` (core implementation).

### G3 — Structured error handling ✅
Per-subsystem error types using `thiserror`; no secret values in error output.

**Implementation:** `CryptoError` (`src/crypto/mod.rs`), `VaultError` (`src/vault/store.rs`), `AuthError` (`src/auth/mod.rs`), and `ProtocolError`/`ClientError` (`src/ipc/protocol.rs`, `src/ipc/mod.rs`). `daemon/server.rs::map_vault_error` maps vault failures to protocol errors without leaking secrets.
**Tests:** Exercised by `tests/vault.rs::tampering_is_detected` and `save_while_locked_is_rejected_and_preserves_entries`.
**Commit:** `73ceae3` (core implementation).

---

## 2. Cryptography and key hierarchy

### G4 — OS CSPRNG key generation ✅
Generate keys, salts, nonces, and vault IDs from the operating-system CSPRNG.

**Implementation:** `crypto::random_bytes<N>` (`src/crypto/mod.rs`) fills buffers from `rand::rngs::OsRng`; `Key::generate` (`src/crypto/keys.rs`) uses it; `Vault::create` uses `random_bytes::<16>()` for `vault_id`.
**Tests:** `tests/crypto.rs::nonces_are_unique_per_encryption`; key generation is exercised by the vault tests.
**Commit:** `73ceae3` (core implementation).

### G5 — Argon2id password KDF ✅
Derive password-based keys with persisted, validated Argon2id parameters.

**Implementation:** `KdfParams` (m=19456 KiB, t=2, p=1) and `derive_key` in `src/crypto/kdf.rs`, backed by `argon2::Argon2` in Argon2id mode.
**Tests:** `tests/crypto.rs::kdf_is_deterministic_and_salt_sensitive`.
**Commit:** `73ceae3` (core implementation).

### G6 — HKDF-SHA-256 derivation ✅
Use HKDF-SHA-256 for key derivation where a KDF is required.

**Implementation:** `hkdf_sha256(ikm, salt, info)` in `src/crypto/kdf.rs`; `Vault::create`/`finish_unlock` derive the VEK KEK with info `b"secretd/vek-kek"`.
**Tests:** No dedicated HKDF test; exercised indirectly by every vault unlock test.
**Commit:** `73ceae3` (core implementation).

### G7 — Authenticated encryption ✅
Encrypt with XChaCha20-Poly1305 and reject tampered ciphertext.

**Implementation:** `encrypt`/`decrypt` in `src/crypto/encryption.rs` use `XChaCha20Poly1305`, a fresh 24-byte nonce per encryption, and caller-supplied AAD.
**Tests:** `tests/crypto.rs::aead_round_trip_and_tamper`.
**Commit:** `73ceae3` (core implementation).

### G8 — Key wrapping and unwrapping ✅
Wrap/unwrap IMK and VEK with authenticated associated data.

**Implementation:** `WrappedKey { nonce, ciphertext }` plus `wrap`/`unwrap` in `src/crypto/key_wrapping.rs`; wraps a `Key` under a KEK with AAD binding.
**Tests:** `tests/crypto.rs::key_wrap_round_trip_and_wrong_kek`.
**Commit:** `73ceae3` (core implementation).

### G9 — n-of-n secret sharing for AND factors ✅
Combine multiple factors within one profile using n-of-n XOR secret sharing.

**Implementation:** `split`/`combine` in `src/crypto/secret_sharing.rs` implement n-of-n XOR sharing; `Key::xor_in_place` lives in `src/crypto/keys.rs`.
**Tests:** `tests/crypto.rs::secret_sharing_requires_all_shares`, `tests/vault.rs::profile_requires_every_functional_factor`.
**Commit:** `73ceae3` (core implementation).

### G10 — Zeroization of sensitive material ✅
Zeroize password buffers, intermediate keys, and decrypted entries; usable
keys are dropped on lock.

**Implementation:** `Key` derives `Zeroize + ZeroizeOnDrop` (`src/crypto/keys.rs`); `Entry`/`EntryView` implement `Drop` to zeroize username/password/notes/attributes (`src/vault/entry.rs`); `Zeroizing` wraps plaintext during save/unlock (`src/vault/store.rs`) and CLI prompts (`src/cli/commands.rs`); the daemon zeroizes request payloads and credentials (`src/daemon/server.rs`).
**Tests:** No direct zeroization assertion; behavior is covered by `tests/vault.rs::lock_clears_entries` and reviewed in code.
**Commit:** `73ceae3` (core implementation).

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

**Implementation:** `Entry`, `EntryInput`, `EntrySummary`, `EntryView` in `src/vault/entry.rs`; `Vault::save` bincode-serializes each entry and encrypts it under the VEK with `aad_entry(vault_id, id)`; `finish_unlock` reverses this and checks entry id and version.
**Tests:** `tests/vault.rs::vault_file_does_not_contain_plaintext`, `create_unlock_persist_and_wrong_password`.
**Commit:** `73ceae3` (core implementation).

### G13 — Entry operations ✅
Create, read, edit, delete, search, and list entries, gated on vault lock
state.

**Implementation:** `Vault::{add_entry, get_entry, edit_entry, delete_entry, search_entries, list_entries}` in `src/vault/store.rs`, all gated through `unlocked()`/`unlocked_mut()`; CLI `entry` subcommands in `src/cli/commands.rs`.
**Tests:** `tests/vault.rs::create_unlock_persist_and_wrong_password`, `lock_clears_entries`, `save_while_locked_is_rejected_and_preserves_entries`.
**Commit:** `73ceae3` (core implementation).

### G14 — Versioned vault container format ✅
Versioned header, key material, profiles, and encrypted payload with algorithm
identifiers.

**Implementation:** `VaultFile { magic, format_version, vault_id, master, wrapped_vek, profiles, entries }` and `EncryptedEntry` in `src/vault/format.rs`; `MAGIC = b"SECRTD01"` and `VAULT_FORMAT_VERSION = 1`; `Vault::validate` rejects wrong magic or version.
**Tests:** `tests/vault.rs::tampering_is_detected`, `corrupt_restore_does_not_destroy_vault`.
**Commit:** `73ceae3` (core implementation).

### G15 — Atomic persistence ✅
Write a private temp file, fsync, rename, and sync the parent directory so an
interrupted write leaves the previous vault intact.

**Implementation:** `persistence::write_atomic` writes a private temp file, `sync_all`s it, renames it into place, then syncs the parent directory; `persistence::read` loads bytes. Both are used by `Vault::save`/`write_file`.
**Tests:** `tests/vault.rs::save_while_locked_is_rejected_and_preserves_entries`.
**Commit:** `73ceae3` (core implementation).

### G16 — Corruption and tamper detection ✅
Reject tampered ciphertext and corrupt vault data instead of silently accepting
it.

**Implementation:** AEAD tags reject modified ciphertext; `Vault::validate` checks magic/version; `Vault::decode` bounds bincode allocations by input length; `finish_unlock` checks entry id and format version; failures map to `VaultError::Corrupt`/`UnsupportedVersion`.
**Tests:** `tests/vault.rs::tampering_is_detected`, `corrupt_restore_does_not_destroy_vault`.
**Commit:** `73ceae3` (core implementation).

### G17 — Encrypted backup and restore ✅
Back up and restore the encrypted vault without plaintext intermediates.

**Implementation:** `Vault::backup` saves if unlocked, reads the vault, and atomically writes the destination; `Vault::restore` reads, decodes, validates, atomically replaces the vault, and relocks; CLI `vault backup|restore`.
**Tests:** `tests/vault.rs::backup_and_restore`, `corrupt_restore_does_not_destroy_vault`.
**Commit:** `73ceae3` (core implementation).

### G18 — Encrypted on-disk search index ⬜
Search currently runs over decrypted in-memory entries while unlocked. There is
no encrypted search index at rest.
**References:** `README.md` known limitations, `DESIGN.md` §6.4.

### G19 — Multiple independent vaults ⬜
Support more than one vault in a daemon instance.
**References:** `DESIGN.md` §19 (future extension).

### G51 — User-supplied entry identifiers and key-value search ✅
Entries carry a user-supplied identifier that is unique within the vault and
can be used to locate an entry exactly. Entries continue to store arbitrary
key-value attributes, and search supports free text plus structured matching by
identifier and attribute pairs.

**Implementation:** `Entry`, `EntryInput`, `EntrySummary`, `EntryView`, and
`EntryFilter` in `src/vault/entry.rs`; `Vault::{add_entry, edit_entry,
get_entry_by_identifier, edit_entry_by_identifier, delete_entry_by_identifier,
find_entries, search_entries}` in `src/vault/store.rs` validate identifiers and
enforce uniqueness; `Command::{EntryGetByIdentifier, EntryEditByIdentifier,
EntryDeleteByIdentifier, EntryFind}` in `src/ipc/protocol.rs`; daemon dispatch
in `src/daemon/server.rs`; CLI `entry add|get|edit|delete|search` identifier and
attribute flags in `src/cli/commands.rs`. The container format is bumped to
version 2 with a read-time migration from version 1 (legacy entries use their
system id as the initial identifier).
**Tests:** `tests/vault.rs::identifiers_must_be_unique_and_non_empty`,
`lookup_and_mutation_by_identifier`, `search_by_identifier_attribute_and_text`,
`identifier_persists_across_reload`, `legacy_v1_entries_are_migrated_to_identifiers`,
and daemon identifier lookup in `tests/daemon.rs::daemon_end_to_end`.
**Commit:** `b62c774` (feature branch `feature/G51-entry-identifier-keyvalue-search`).
**References:** `REQUIREMENTS.md` §3, `DESIGN.md` §6.1, §6.2, §6.4.

---

## 4. Authentication and profiles

### G20 — MASTERKEYS to IMK ✅
Derive the Master KEK from MASTERKEYS with Argon2id and use it to unwrap the
IMK.

**Implementation:** `MasterWrapper { salt, kdf, wrapped_imk }` with `master::create` and `master::recover` in `src/auth/master.rs`; Argon2id derives the Master KEK, which wraps the IMK using `aad_master_imk`.
**Tests:** `tests/vault.rs::create_unlock_persist_and_wrong_password`.
**Commit:** `73ceae3` (core implementation).

### G21 — IMK to VEK to entries ✅
The IMK wraps the VEK and the VEK encrypts entries, preserving the hierarchy.

**Implementation:** `Vault::create` generates IMK/VEK, derives `vek_kek = hkdf_sha256(imk, [], b"secretd/vek-kek")`, and wraps the VEK; `finish_unlock` unwraps the VEK; `save` encrypts entries under it (`src/vault/store.rs`).
**Tests:** `tests/vault.rs::create_unlock_persist_and_wrong_password`, `lock_clears_entries`.
**Commit:** `73ceae3` (core implementation).

### G22 — Random IMK and VEK ✅
Generate IMK and VEK randomly; never derive them directly from passwords.

**Implementation:** `Vault::create` uses `Key::generate()` for both `imk` and `vek`; neither is derived from password material.
**Tests:** Exercised by `tests/vault.rs::create_unlock_persist_and_wrong_password`; no direct randomness assertion.
**Commit:** `73ceae3` (core implementation).

### G23 — Independent password profiles recovering the same IMK ✅
Every profile wraps the same IMK with its own salt, parameters, nonce, and tag.

**Implementation:** `Profile::create` generates a fresh random `profile_kek` and wraps the same IMK under a profile-specific KEK; each profile references vault-level factors and stores its own wrapped IMK (`src/auth/profile.rs`). `Vault::unlock_profile` unlocks through one profile independently.
**Tests:** `tests/vault.rs::password_factor_verifier_rejects_wrong_password`, `deleting_referenced_factor_is_rejected_and_rewrap_preserves_profiles`.
**Commit:** `73ceae3` (core implementation).

### G24 — AND within a profile, OR across profiles ✅
Multiple factors within a profile require all factors; any enabled profile can
unlock.

**Implementation:** `Profile::create` splits `profile_kek` into one share per functional factor and wraps each share under that factor's key; `Profile::unlock` requires one credential per functional factor, unwraps every share, and combines them (AND). Non-functional factors are skipped. `Vault::unlock_profile` and `Command::Unlock` select one profile (OR).
**Tests:** `tests/vault.rs::profile_requires_every_functional_factor`, `non_functional_factors_are_persisted_but_skipped`.
**Commit:** `73ceae3` (core implementation).

### G25 — Profile lifecycle ✅
Add, edit, delete, enable, disable, and revoke profiles. Profile passwords are
replaced by editing the referenced factor; profiles themselves have no secret.

**Implementation:** `Vault::{create_profile, delete_profile, set_profile_enabled, list_profiles}` plus `*_by_identifier` variants in `src/vault/store.rs`; CLI `profile add|delete|enable|disable|list` in `src/cli/commands.rs`. Factor secrets are changed with `factor edit`.
**Tests:** `tests/vault.rs::profile_lookup_and_mutation_by_identifier`, `profile_identifiers_must_be_unique_and_non_empty`.
**Commit:** `73ceae3` (core implementation).

### G26 — Final recovery mechanism protection ✅
Refuse to delete the final usable recovery mechanism.

**Implementation:** `Vault::delete_profile` calls `manager::can_remove(&profiles, id, true)` and returns `VaultError::LastRecovery` when removal would leave no usable path; the MASTERKEYS wrapper is always present.
**Tests:** No dedicated automated test for the refusal path; `tests/vault.rs::profile_lookup_and_mutation_by_identifier` deletes a non-final profile.
**Commit:** `73ceae3` (core implementation).

### G27 — Profile persistence inside the vault ✅
Persist profiles in the encrypted vault container; never store plaintext
passwords.

**Implementation:** `VaultFile` carries `factors: Vec<Factor>` and `profiles: Vec<Profile>` in `src/vault/format.rs`; `Factor` stores only salt, KDF parameters, an authenticated verifier and metadata, while `Profile` stores `factor_ids`, wrapped shares, `wrapped_imk`, and `format_version`. No plaintext password or file content is persisted (`src/auth/factor.rs`, `src/auth/profile.rs`).
**Tests:** `tests/vault.rs::vault_file_does_not_contain_plaintext`.
**Commit:** `73ceae3` (core implementation; `identifier` added by G52 and typed factors by G53).

### G52 — User-supplied profile identifiers ✅
Profiles carry a user-supplied identifier that is unique within the vault and
can be used to locate a profile exactly for unlock, enable, disable, and
delete.

**Implementation:** `Profile` and `ProfileSummary` in `src/auth/profile.rs` carry
`identifier`; `manager::find_by_identifier` in `src/auth/manager.rs`;
`Vault::{delete_profile_by_identifier, set_profile_enabled_by_identifier}` in
`src/vault/store.rs` validate identifiers and enforce uniqueness;
`Command::{ProfileDeleteByIdentifier, ProfileEnableByIdentifier,
ProfileDisableByIdentifier}` in `src/ipc/protocol.rs`; daemon dispatch in
`src/daemon/server.rs`; CLI `profile add|delete|enable|disable` identifier
flags and `unlock --profile-identifier` in `src/cli/commands.rs`. G55 removed
profile password change; editing the referenced factor replaces it.
The container format was bumped to version 3 for this goal. G55 later replaced
profile password change with factor editing and bumped the format to version 5;
the internal profile id remains the associated-data binding, so identifiers can
change without rewrapping keys.
**Tests:** `tests/vault.rs::profile_identifiers_must_be_unique_and_non_empty`,
`profile_lookup_and_mutation_by_identifier`, and daemon profile identifier
commands in `tests/daemon.rs::daemon_end_to_end`.
**Commit:** `a850ddb` (feature branch `feature/G52-profile-identifier`).
**References:** `REQUIREMENTS.md` §6, `DESIGN.md` §5.1, §5.2, §6.1.

### G53 — Typed factor entities (superseded by G55) ✅
Profiles declare an ordered list of typed factors. Password factors are
functional; Bluetooth and fingerprint factors are persisted as dummy
descriptors and never authenticate. G55 moved factors out of profiles into
vault-level entities; the type taxonomy and non-functional semantics remain.

**Historical implementation:** Embedded typed factors in profiles, with
`FactorKind { Password, Bluetooth, Fingerprint }`, `FactorProtection`, and
`FactorSummary`; only password factors were functional. The container format
was version 4. G55 replaced this layout with vault-level factor entities and
format 5; the current implementation lives in `src/auth/factor.rs`.
**Tests:** Historical tests were removed by G55 and replaced by the factor
entity suite in `tests/vault.rs`.
**Commit:** `4864fbb` (feature branch `feature/G53-factor-entity`).
**Superseded:** G55 removed embedded profile factors. The historical tests named
above were replaced by factor-entity tests in `tests/vault.rs`.
**References:** `REQUIREMENTS.md` §5, §6, `DESIGN.md` §5.1, §5.2, §6.1.

### G28 — Additional authentication providers ⬜
Fingerprint, Bluetooth, hardware, FIDO2, and TPM providers behind the
`AuthProvider` trait. Only password and file factors are functional. Bluetooth
and fingerprint factor types exist as non-functional metadata (G55); they are
not functional providers.
**Remaining:** implement and test each provider; do not report a provider as
implemented until it is tested.
**References:** `src/auth/providers/mod.rs`, `DESIGN.md` §4.7–§4.9.

---

## 5. Daemon and session

### G29 — Daemon and vault state machine ✅
Model daemon lifecycle and vault states (`NotLoaded`/`Locked`/`Unlocked`, etc.)
and gate operations on them.

**Implementation:** `VaultState { Locked, Unlocked }` in `src/daemon/state.rs`; `DaemonState::vault_state`; `daemon/server.rs::handle_command` dispatches commands against the vault, which returns `VaultError::Locked` for secret operations.
**Tests:** `tests/daemon.rs::daemon_end_to_end`, `tests/vault.rs::lock_clears_entries`.
**Commit:** `73ceae3` (core implementation).

### G30 — Inactivity auto-lock and session TTL ✅
Lock automatically after a configurable inactivity period.

**Implementation:** `Session { session_ttl, last_activity, ... }` with `touch`/`is_expired` in `src/daemon/session.rs`; `run_server` spawns a 1-second monitor that calls `vault.lock()` on expiry; `server start --session-ttl` (default 900s, 0 disables).
**Tests:** No dedicated time-based test; `tests/daemon.rs::daemon_end_to_end` exercises the server loop.
**Commit:** `73ceae3` (core implementation).

### G31 — Authentication retry limiting ✅
Bound failed authentication attempts.

**Implementation:** `Session::{can_attempt, record_failure, record_success}` in `src/daemon/session.rs` with `max_failed_attempts = 5` and a 30-second lockout; `Command::Unlock` returns `ProtocolError::TooManyAttempts` while locked out.
**Tests:** No dedicated automated test; logic is exercised through the unlock flow in `tests/daemon.rs::daemon_end_to_end`.
**Commit:** `73ceae3` (core implementation).

### G32 — Lock zeroizes keys and retains profiles ✅
Zeroize IMK/VEK and clear decrypted entries on lock while keeping profiles
available for re-unlock.

**Implementation:** `Vault::lock` sets `unlocked = None`, dropping `Unlocked { imk, vek, entries }`; `Key` is `ZeroizeOnDrop` and `Entry` zeroizes its secret fields on drop; `file.profiles` is retained for re-unlock (`src/vault/store.rs`).
**Tests:** `tests/vault.rs::lock_clears_entries`.
**Commit:** `73ceae3` (core implementation).

### G33 — OS process hardening ✅
Disable core dumps and make the process non-dumpable on Linux.

**Implementation:** `daemon::harden_process` (`src/daemon/mod.rs`) sets `RLIMIT_CORE` to 0 and `PR_SET_DUMPABLE` to 0 on Linux; it is called at the start of `run_server`.
**Tests:** OS-level behavior; no automated assertion.
**Commit:** `73ceae3` (core implementation).

### G34 — Memory locking ⬜
Apply `mlock`/`mlock2` to sensitive regions where permitted, and report when it
is unavailable.
**References:** `REQUIREMENTS.md` §7, `DESIGN.md` §9.3.

---

## 6. IPC and CLI

### G35 — Versioned protocol with structured errors ✅
`Request { version, request_id, command }` and
`Response { version, request_id, result }` with structured errors.

**Implementation:** `Request { version, request_id, command }`, `Response { version, request_id, result }`, `Command`, `ResponseData`, `ProtocolError`, and `MAX_FRAME` in `src/ipc/protocol.rs`; `daemon/server.rs::dispatch` rejects mismatched versions with `ProtocolError::UnsupportedVersion`.
**Tests:** `tests/ipc.rs::protocol_round_trip`.
**Commit:** `73ceae3` (core implementation).

### G36 — Length-prefixed framing with size limits ✅
`u32` big-endian length prefix, 16 MiB maximum, `read_exact`/`write_all`, and
rejection of oversized or truncated frames.

**Implementation:** `write_frame`/`read_frame` in `src/ipc/mod.rs` use a `u32` big-endian length prefix, reject payloads over `MAX_FRAME` (16 MiB), and use `read_exact`/`write_all`; bincode decoding in `handle_connection` is bounded by the frame limit.
**Tests:** `tests/ipc.rs::framing_round_trip`, `oversized_frame_rejected`, `truncated_frame_rejected`.
**Commit:** `73ceae3` (core implementation).

### G37 — Socket permissions and peer verification ✅
Create the runtime directory `0700` and socket `0600`, and verify peer UID.

**Implementation:** `prepare_socket_path` creates the parent `0700`, checks ownership, and removes a stale socket only after confirming nothing is listening; `bind` sets the socket `0600`; `verify_peer` compares `peer_cred().uid()` with the daemon euid; `cleanup` removes only a socket (`src/ipc/server.rs`).
**Tests:** Exercised by `tests/daemon.rs::daemon_end_to_end` over a real socket; no dedicated permission assertion.
**Commit:** `73ceae3` (core implementation).

### G38 — Connection limits 🟡
Connections are handled and errors contained, but there is no explicit
concurrency/connection cap.

**Implementation:** `run_server` accepts each connection and spawns a task; errors are contained per connection. No semaphore or maximum-connection cap exists.
**Tests:** `tests/daemon.rs::concurrent_clients_do_not_corrupt_store`.
**Commit:** `73ceae3` (core implementation).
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
`factor add|edit|delete|list`,
`profile add|delete|enable|disable|list`.

**Implementation:** `Cli`/`Commands` and `run` in `src/cli/commands.rs` implement `init`, `server start|stop|status`, `unlock`, `lock`, `status`, `vault load|save|backup|restore`, `entry add|get|edit|delete|search|list`, `factor add|edit|delete|list`, and `profile add|delete|enable|disable|list`; `resolve_socket`/`resolve_vault` handle defaults.
**Tests:** Covered indirectly by `tests/daemon.rs::daemon_end_to_end`; no dedicated CLI test.
**Commit:** `73ceae3` (core implementation).

### G41 — Safe secret handling in the CLI ✅
No passwords on command lines; no-echo TTY prompts; `entry get` prints only the
secret to stdout and diagnostics to stderr; `--socket` honored by all commands.

**Implementation:** `prompt_secret` uses `rpassword` and returns `Zeroizing<String>`; passwords travel only inside IPC `Command` values, never as CLI arguments; `cmd_entry` `get` prints only the secret to stdout while status goes to stderr; `resolve_socket` honors `--socket`.
**Tests:** No automated output/argument test; behavior verified manually.
**Commit:** `73ceae3` (core implementation).

### G54 — Graphical unlock password prompt ✅ (superseded by G59)
`secretd unlock` can obtain MASTERKEY and profile passwords through an
in-process graphical dialog when a desktop session and GUI backend are
available, while retaining terminal prompting.

**Implementation:** `UnlockArgs.gui` and `prompt_unlock_secrets` in
`src/cli/commands.rs`; an in-process `eframe`/`egui` password dialog masks input,
collects all factors in one window, keeps secrets in `Zeroizing` memory, and
returns them directly to the CLI. No external helper program is executed.
`--gui` forces the dialog; when standard input is not a terminal the CLI tries
the dialog before refusing non-interactive input.
**Tests:** `src/cli/commands.rs::tests::gui_prompt_submits_secret`,
`gui_prompt_advances_through_factors`, `gui_prompt_cancel_returns_none`,
`gui_prompt_rejects_empty_secret`; manual Xvfb validation of MASTERKEY unlock,
two-factor profile unlock, and cancel; manual `unlock --help`.

**Superseded:** G59 replaces the separate password dialog with the standalone
unlock view. The old dialog and its tests were removed.
**Commit:** `28ebd85` (core implementation).
**References:** `REQUIREMENTS.md` §9, `DESIGN.md` §11.

### G55 — User-defined factor entities ✅
Factors are first-class vault entities with user-supplied unique identifiers.
Users can add, edit and delete password, file, Bluetooth and fingerprint
factors, and profiles reference existing factors by identifier.

Password factors support `retained` and `session` retention modes. Retained
factor keys may be cached in daemon memory while the vault is unlocked; session
factors are never cached. Neither mode persists the password. Password and file
factors store only salt, KDF parameters and an authenticated verifier. File
factors derive their key from file content bytes without storing the content.
Bluetooth and fingerprint factors are persisted as non-functional metadata until
real providers exist.

Profiles store factor ids and one wrapped profile-KEK share per functional
factor. Deleting a referenced factor is rejected. Changing a factor secret
rewraps every affected profile share without re-encrypting entries. Vault
format 5 is introduced without backward compatibility.

**Implementation:** `src/auth/factor.rs` defines `Factor`, `FactorInput`,
`FactorProtection`, `FactorSummary`, `FactorCredential`, `FactorKind
{Password, File, Bluetooth, Fingerprint}`, and `PasswordMode
{Retained, Session}`. Functional factors store an Argon2id salt, KDF parameters,
and a random check value wrapped under the factor key as an authenticated
verifier. `Vault::{add_factor, edit_factor, change_factor_secret, update_factor,
delete_factor, list_factors}` in `src/vault/store.rs` validate identifiers,
enforce uniqueness, reject deletion of referenced factors, and maintain a
session-scoped retained-key cache. `update_factor` applies metadata and secret
changes atomically. `Profile` stores `factor_ids` and one wrapped
share per functional factor; `change_factor_secret` rewraps affected shares
without touching entries. IPC adds `FactorAdd|FactorEdit|FactorDelete|FactorList`
and profile creation takes factor ids plus credentials; CLI adds
`factor add|edit|delete|list`, `profile add --factor IDENTIFIER`, and
`unlock --factor-file IDENTIFIER=PATH`. CLI factor and profile mutations check
daemon/vault state before prompting for secrets and bound IPC requests with a
60-second timeout. Vault format 5 and protocol version 5 are introduced without
backward compatibility.
**Tests:** `tests/vault.rs::factors_are_unique_validated_and_persisted`,
`functional_factors_require_non_empty_secret`,
`password_factor_verifier_rejects_wrong_password`,
`profile_requires_every_functional_factor`,
`file_factor_uses_content_and_never_stores_it`,
`non_functional_factors_are_persisted_but_skipped`,
`deleting_referenced_factor_is_rejected_and_rewrap_preserves_profiles`,
`retained_factor_cache_is_session_scoped`, `session_factor_is_never_cached`,
`factor_metadata_edit_does_not_break_profiles`,
`profile_identifiers_must_be_unique_and_non_empty`,
`profile_lookup_and_mutation_by_identifier`,
`profile_rejects_unknown_duplicate_or_missing_factors`,
`factor_list_reports_usage_and_functional_status`; daemon factor coverage in
`tests/daemon.rs::daemon_end_to_end`.
**Commit:** `ee16e0c` (feature branch `feature/G55-user-factors`).
**References:** `REQUIREMENTS.md` §5, §6, `DESIGN.md` §4.4–§4.7, §5.1–§5.3.

---

### G56 — Unified factor CLI option ✅

`profile add` and `unlock` accept a single repeatable `--factor` option instead
of separate `--factor` and `--factor-file` options. Password factors use
`--factor IDENTIFIER`; file factors use `--factor IDENTIFIER=PATH`. The parser
rejects duplicate identifiers, empty identifiers or paths, file paths on
non-file factors, unknown factors, and `--factor` when unlocking with
MASTERKEYS.

**Implementation:** `src/cli/commands.rs` adds `FactorSpec`,
`parse_factor_specs`, `factor_file_paths`, and `unlock_factor_files`; profile
creation resolves each spec against existing factors and `unlock` validates
that every supplied file path belongs to a file factor in the selected profile.
`README.md` examples use the unified option.

**Tests:** `src/cli/commands.rs::factor_specs_accept_identifier_and_optional_path`,
`factor_specs_reject_invalid_forms`,
`unlock_factor_files_require_file_factors_and_paths`.

**Commit:** `60723cc` (feature branch `feature/G56-unified-factor-option`).

---

### G57 — Profile unlock window and screen-idle policy ✅

Each profile can define `unlock_window_secs` (`T`). The daemon computes the
maximum `T` over enabled profiles with at least one functional factor. While
screen idle time is below that window, MASTERKEY unlock is denied and only
profiles may unlock. If no usable profile remains, or idle time is unavailable,
MASTERKEY remains available. `T = 0` disables the window. Disabled profiles are
never counted and cannot unlock.

**Implementation:** `Profile.unlock_window_secs` and the matching
`ProfileSummary` field; vault format 6 with a read-only format-5 migration in
`src/vault/format.rs`; `Vault::effective_unlock_window_secs` and
`Vault::master_unlock_allowed`; X11 XScreenSaver idle query in
`src/daemon/idle.rs`; unlock-policy fields in `StatusInfo`; daemon enforcement
returning `ProtocolError::ProfileUnlockRequired`; `profile add
--unlock-window-secs`, `profile edit`, and policy output from `status`.

**Tests:** `unlock_window_controls_master_availability`,
`profile_edit_updates_window_and_persists`,
`v5_upgrade_sets_zero_unlock_window_and_current_version`, and the daemon
profile-edit/unlock-window assertions in `tests/daemon.rs`.

**Commit:** `9428af1` (feature branch `feature/G57-G58-unlock-window-gui`).

---

### G58 — General unlock and management GUI ✅

`secretd gui` provides a graphical unlock view and management views for
factors and profiles. The unlock view shows MASTERKEY and all profiles, fades
disabled profiles, and fades MASTERKEY when the unlock-window policy denies it.
Management supports factor creation, metadata/secret edits and deletion, plus
profile creation, credential collection, unlock-window editing, enable/disable
and deletion.

**Implementation:** `src/gui.rs` and the `secretd gui` command. The GUI uses a
blocking IPC client (`client::send_request_blocking`) and never accesses the
vault directly. It provides an unlock view with MASTERKEY and every profile,
fades disabled profiles and a policy-disabled MASTERKEY, and management views
for factor creation/metadata/secret changes/deletion and profile
creation/credential collection/unlock-window editing/enable/disable/deletion.
The profile form uses distinct scroll-area IDs so the profile list and factor
picker render independently. Both the general GUI and the password prompt use
a shared borderless, translucent, centered overlay viewport. On X11 the window
is override-redirect with dialog type so tiling WMs such as StumpWM cannot
re-tile or move it; a best-effort helper assigns keyboard focus.

**Tests:** `gui_starts_without_daemon_and_reports_error`,
`overlay_viewport_is_borderless_and_transparent`,
`request_ids_are_unique_and_hex_encoded`, the headless `secretd gui` smoke
check, and the repository-wide `cargo fmt`, `cargo check`, `cargo clippy`, and
`cargo test` runs. Manual Xvfb validation covered centered 1100x800 and 380x170
windows, profile creation/editing, and MASTERKEY entry through the password
prompt. Compositor transparency is not automated.

**Commit:** `9428af1` (feature branch `feature/G57-G58-unlock-window-gui`).

---

### G59 — Standalone unlock GUI and configurable GUI launch ✅

`secretd unlock --gui` uses the same unlock view as the management GUI in a
single standalone window. Automatic GUI selection for `unlock` is user
configurable: `always` (default on a graphical desktop), `auto` (previous
behavior), or `never`.

**Implementation:** `src/gui.rs` adds `GuiMode::Unlock`, `GuiApp::new_unlock`,
and `run_unlock`. The standalone view renders the existing unlock controls
without management tabs, preselects `--profile`/`--profile-identifier`, prefills
file-factor paths from `--factor`, reports success through a channel after the
daemon reports the vault unlocked, and reports cancellation when the window is
closed. The obsolete separate password-prompt GUI was removed from
`src/cli/commands.rs`. `src/config.rs` reads `unlock_gui` from
`$SECRETD_CONFIG`, `$XDG_CONFIG_HOME/secretd/config`, or
`$HOME/.config/secretd/config`; `SECRETD_UNLOCK_GUI` overrides the file. The
default is `always`, with `auto` preserving the previous TTY/non-TTY behavior
and `never` disabling automatic GUI use. `unlock` falls back to terminal
prompting when no graphical session is available.

**Tests:** `unlock_gui_selection_honors_mode_and_force`, the `config` parser
tests, `unlock_app_requires_daemon`, `cargo fmt --check`, `cargo check`,
`cargo clippy --all-targets --all-features`, and `cargo test`. Manual Xvfb
validation covered default GUI launch from a TTY, `--profile-identifier`
preselection, `--factor` file-path prefill, MASTERKEY and profile unlock, and
cancel reporting.

**Commit:** `4c43cac` (feature branch `feature/G59-unlock-gui-config`).

---

### G60 — Proactive unlock GUI input flow ✅

The unlock views guide credential entry: they preselect an unlock option and
focus the first factor, support Enter to advance or submit, move focus to the
first missing factor, and provide an in-process file selector for file factors.

**Implementation:** `src/gui.rs` adds `FocusTarget`, `FilePicker`, and the
`ensure_unlock_choice`, `advance_after_factor`, and `open_file_picker` helpers.
The unlock view selects MASTERKEY when allowed, otherwise the first usable
profile, and focuses its first functional factor. Selecting a profile focuses
its first factor. Enter in the MASTERKEY field submits the MASTERKEY unlock.
Enter in a filled factor field advances to the next functional factor, or
submits the profile unlock on the final factor. Missing credentials focus the
first factor that still needs input, and failed profile unlocks refocus the
first factor. File factors show a Browse button and open an in-process
`egui::Modal` directory browser with Up/Home navigation, directory traversal,
file selection, double-click or Enter to use, and Cancel. Background text focus
is surrendered while the modal is open.

**Tests:** `file_picker_lists_directories_before_files`,
`file_picker_starts_in_parent_of_current_file`, `cargo fmt --check`,
`cargo check`, `cargo clippy --all-targets --all-features`, and `cargo test`.
Manual Xvfb validation covered MASTERKEY focus and Enter submission, two-factor
Enter advance and submit, and opening, selecting, and using a file from the
file selector.

**Commit:** `8384192` (feature branch `feature/G59-unlock-gui-config`).

---

## 7. Testing and security validation

### G42 — Cryptographic tests ✅
AEAD round trip and tamper rejection, wrap/unwrap with wrong KEK, secret
sharing, KDF determinism/salt sensitivity, nonce uniqueness.

**Implementation:** `tests/crypto.rs` covers AEAD round trip and tamper (`aead_round_trip_and_tamper`), wrap/unwrap with the wrong KEK (`key_wrap_round_trip_and_wrong_kek`), secret sharing (`secret_sharing_requires_all_shares`), KDF determinism and salt sensitivity (`kdf_is_deterministic_and_salt_sensitive`), and nonce uniqueness (`nonces_are_unique_per_encryption`).
**Tests:** The file `tests/crypto.rs` is the acceptance suite for this goal.
**Commit:** `73ceae3` (core implementation).

### G43 — Vault and authentication tests ✅
Init/unlock/persist, wrong password, no plaintext at rest, independent profiles,
AND/OR semantics, lock clearing, backup/restore, tamper detection, and factor
secret change without re-encryption.

**Implementation:** `tests/vault.rs` covers init/unlock/persist (`create_unlock_persist_and_wrong_password`), no plaintext at rest (`vault_file_does_not_contain_plaintext`), independent profiles and wrong credentials (`password_factor_verifier_rejects_wrong_password`), lock clearing (`lock_clears_entries`), backup/restore (`backup_and_restore`), tamper detection (`tampering_is_detected`), factor secret change without re-encryption (`deleting_referenced_factor_is_rejected_and_rewrap_preserves_profiles`), multi-factor AND (`profile_requires_every_functional_factor`), disabled profile (`profile_lookup_and_mutation_by_identifier`), locked save rejection (`save_while_locked_is_rejected_and_preserves_entries`), corrupt restore safety (`corrupt_restore_does_not_destroy_vault`), file factors (`file_factor_uses_content_and_never_stores_it`), and retained/session cache behavior (`retained_factor_cache_is_session_scoped`, `session_factor_is_never_cached`).
**Tests:** The file `tests/vault.rs` is the acceptance suite for this goal.
**Commit:** `73ceae3` (core implementation).

### G44 — IPC tests ✅
Framing round trip, oversized and truncated frame rejection, protocol round
trip.

**Implementation:** `tests/ipc.rs` covers `framing_round_trip`, `oversized_frame_rejected`, `truncated_frame_rejected`, and `protocol_round_trip`.
**Tests:** The file `tests/ipc.rs` is the acceptance suite for this goal.
**Commit:** `73ceae3` (core implementation).

### G45 — Daemon end-to-end and concurrency tests ✅
Full daemon lifecycle over the socket and concurrent client safety.

**Implementation:** `tests/daemon.rs::daemon_end_to_end` drives the daemon over a real socket; `concurrent_clients_do_not_corrupt_store` verifies concurrent access.
**Tests:** The file `tests/daemon.rs` is the acceptance suite for this goal.
**Commit:** `73ceae3` (core implementation).

### G46 — Security invariant coverage 🟡
Most `DESIGN.md` §15 invariants have explicit tests (same IMK, profile
isolation, no entry re-encryption, MASTERKEYS recovery, locked vault denial,
tamper rejection). A single consolidated invariant test matrix is still
missing.

**Implementation:** Invariants are covered across `tests/vault.rs` (same IMK, profile isolation, no re-encryption, MASTERKEYS recovery, lock denial, tamper rejection) and `tests/crypto.rs`; there is no single named test per `DESIGN.md` §15 invariant.
**Tests:** `password_factor_verifier_rejects_wrong_password`, `deleting_referenced_factor_is_rejected_and_rewrap_preserves_profiles`, `create_unlock_persist_and_wrong_password`, `lock_clears_entries`, `tampering_is_detected`.
**Commit:** `73ceae3` (core implementation).
**Remaining:** map every invariant to a named test.

### G47 — Cryptographic test vectors ⬜
Use published test vectors for the primitives in addition to round-trip tests.
**References:** `DESIGN.md` §17.1.

### G48 — Dependency audit ⬜
Record a dependency audit (maintenance status, advisories, versions).
**References:** `AGENTS.md` §5.1, `DESIGN.md` §18.

### G49 — Formal security review ⬜
Perform and record a formal security review of the cryptographic design and
implementation.
**References:** `AGENTS.md` §8, `DESIGN.md` §14.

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

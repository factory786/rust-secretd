# MIGRATION.md — From Ephemeral Secret Cache to Secure Vault Daemon

**Document type:** Migration and implementation sequencing plan
**Project:** secretd
**Supersedes:** the earlier in-memory secret-cache requirements
**Authority:** `REQUIREMENTS.md`, `DESIGN.md`, `AGENTS.md` (in that order of detail;
see `AGENTS.md` §2 for the full authority order)

> **Status (updated):** The migration has been executed for the core design.
> Phases 1–7 are implemented and tested (see §16). Phase 8 (non-password
> providers) and the remaining parts of Phase 9 (memory locking, formal
> security review) are outstanding.

---

## 1. Purpose and scope

This plan migrates the existing code base from the old product to the new one.
It is **not** a redesign of the target architecture; `DESIGN.md` is
authoritative for *what* the system must be. This document is authoritative for
*how the current tree becomes that system*, and in what order.

Scope of this migration:

- Reuse the parts of the prototype that still fit (Cargo project, Tokio
  daemon/client skeleton, CLI entry point, Unix-socket transport idea).
- Replace the parts that conflict with the new design (plaintext storage,
  placeholder unlock, cache TTL semantics, unversioned protocol, unsafe socket
  handling).
- Delete dead or superseded code.
- Introduce the cryptographic, vault, authentication, daemon, IPC, and CLI
  subsystems described in `DESIGN.md` §12.
- Define phase gates so security-critical work is tested before integration.

Out of scope: importing data from an existing deployment. There is none — the
prototype stores secrets only in memory and persists nothing (see §9).

---

## 2. Requirement change at a glance

| Area | Old requirement (prototype) | New requirement (target) |
|---|---|---|
| Product | In-memory cache for a shared GPG passphrase | General encrypted password/secret manager |
| Lifetime | Ephemeral; lost on restart | Persistent encrypted vault file |
| Storage | Plaintext `HashMap` in memory | VEK-encrypted entries, authenticated, on disk |
| Master auth | Single password, placeholder check | MASTERKEYS → Master KEK → IMK (Argon2id, AEAD) |
| Keys | One random session key (planned) | Full hierarchy: IMK, VEK, per-profile KEKs |
| Unlock | One password for the whole session | MASTERKEYS *or* any enabled profile (OR) |
| Multi-factor | None | AND within a profile (n-of-n secret sharing) |
| Profiles | None | Add/edit/delete/enable/disable/revoke, persisted |
| Expiry | Per-entry cache TTL | Session inactivity lock + configurable session TTL |
| Lock | Clears cache, drops session key | Zeroize IMK/VEK, retain profiles for re-unlock |
| Protocol | Unversioned `Request`/`Response` enums | Versioned request/response with structured errors |
| IPC safety | Single 4096-byte read, blind socket unlink | Framed, size-limited, peer-credential checked |
| Modules | `protocol`, `client`, `server`, `store` | `crypto`, `vault`, `auth`, `daemon`, `ipc`, `cli` |
| CLI | `server`, `set`, `get`, `unlock`, `lock` | `init`, `server start/stop/status`, `unlock`, `lock`, `vault …`, `entry …`, `profile …` |
| Tests | None | Crypto, auth, vault, IPC, security, end-to-end |

---

## 3. Current implementation assessment

The source tree is a working-shaped prototype with several deliberate
shortcuts. The table below records the state of each file and its disposition.

| File | Current state | Disposition |
|---|---|---|
| `Cargo.toml` | Deps for the prototype (`bincode`, `clap`, `serde`, `serde_json`, `tokio`, `chrono`, `rand`, `dialoguer`, `rpassword`). | **Refactor** — prune unused deps, add cryptographic crates per phase. |
| `src/lib.rs` | Declares `mod store` (private), `pub mod protocol`, `pub mod server`, `pub mod client`. | **Replace** — new module tree (`crypto`, `vault`, `auth`, `daemon`, `ipc`, `cli`). |
| `src/protocol.rs` | `Request::{Unlock,Set,Get,Lock}`, `Response::{Ok(Option<String>),Error(String)}`. Unversioned, `Debug` on secrets. | **Replace** — versioned protocol in `ipc/protocol.rs` with `Command` and structured `Error`. |
| `src/store.rs` | Plaintext `HashMap<String, SecretEntry{value, expires_at}>`, stores master password as `String`, no lock enforcement, no encryption. | **Replace** — split into `vault/*` (encrypted entries, persistence) and `crypto/*` (keys, AEAD, KDF). |
| `src/server.rs` | `Unlock` always returns `Ok`; `Lock` is a no-op; blind `remove_file` of the socket path; single `read()` into a 4096-byte buffer; `expect()` on response serialization; no permissions or peer checks. | **Replace** — `ipc/server.rs` (safe framing/listener) + `daemon/*` (state machine, session, lifecycle). |
| `src/client.rs` | Connects, `bincode` request, `write_all` + shutdown, `read_to_end`, `bincode` response. EOF-framed. | **Refactor** — keep shape, move to `ipc/client.rs`, add length-prefixed framing and versioning. |
| `src/main.rs` | CLI with `server/set/get/unlock/lock`; hardcodes `/tmp/secretd.sock`; passes literal password `"x"`; prints the secret in `Set`; uses `dialoguer` + `rpassword`; helper fns `unwrap()`. | **Replace** — `cli/commands.rs` with the new command tree; no secret output; no hardcoded socket/password. |
| `src/main1.rs` | Older synchronous/threaded implementation. Not declared in `lib.rs` or `Cargo.toml`, so it is not compiled. | **Delete** — dead, conflicting duplicate. |
| tests | None. | **Add** — see §12. |

### 3.1 Confirmed defects to remove during migration

These are concrete correctness/security problems in the current code. Each must
be gone before any phase is considered complete.

1. `Request::Unlock` in `server.rs` ignores the password and returns success.
2. `Request::Lock` in `server.rs` does nothing; locked state is not modeled.
3. `store.rs` keeps secret values and the master password as plaintext.
4. `Set`/`Get` are not gated on lock state.
5. `main.rs` prints the secret value (`println!("pass: {}", value)`).
6. `main.rs` hardcodes `/tmp/secretd.sock` and ignores the parsed `--socket`.
7. `main.rs` passes the literal password `"x"` to the server.
8. `server.rs` deletes any object at the socket path without checking it is a
   socket (unsafe stale-path handling).
9. `server.rs` reads a request with a single `read()` into a fixed 4096-byte
   buffer; large or fragmented requests break.
10. `server.rs` uses `expect("Serialize failed")` on a runtime path.
11. No socket/directory permissions are enforced.
12. No peer-credential verification or request-size limit.
13. No versioning in the protocol; no request IDs.
14. `src/main1.rs` is dead code and duplicates the protocol/CLI.
15. No tests.

---

## 4. Target architecture recap

The target module tree (from `DESIGN.md` §12) is:

```text
src/
├── main.rs
├── lib.rs
├── daemon/   (mod, server, state, session)
├── ipc/      (mod, protocol, client, server)
├── crypto/   (mod, kdf, keys, encryption, key_wrapping, secret_sharing)
├── vault/    (mod, store, entry, persistence, format)
├── auth/     (mod, manager, profile, master, providers/{password,fingerprint,bluetooth,hardware})
└── cli/      (mod, commands)
```

The key hierarchy (from `DESIGN.md` §3) is:

```text
MASTERKEYS ──Argon2id──> Master KEK ──AEAD──> wrapped IMK
                                              IMK ──AEAD──> wrapped VEK
                                              VEK ──AEAD──> encrypted entries
Each profile: profile KEK (factor-derived/protected) ──AEAD──> wrapped IMK
```

Invariants that the migration must never break (from `DESIGN.md` §15 and
`AGENTS.md` §3.3):

- Every valid profile recovers the **same** IMK.
- Profiles are independent; changing/removing one never invalidates another.
- Changing credentials never re-encrypts vault entries.
- MASTERKEYS remain an independent recovery path.
- Locked vault serves no secret data; keys are zeroized.

---

## 5. Migration principles

1. **Security before convenience.** Do not carry prototype shortcuts forward.
2. **Phased and gated.** Complete and test each phase before starting the next
   (`AGENTS.md` §7, §13). Do not skip foundational phases.
3. **No silent crypto changes.** Any deviation from `DESIGN.md` §3/§4 requires
   the review process in `AGENTS.md` §8.
4. **Delete, don't preserve, unsafe code.** Plaintext storage and placeholder
   authentication are removed, not wrapped.
5. **Keep the build green.** Each phase must leave the tree compiling and its
   tests passing. If a toolchain is unavailable, say so; never claim a check
   passed without running it.
6. **Document as you go.** Update `README.md`/`DESIGN.md` when behavior or
   architecture changes; mark status honestly (planned / in progress /
   implemented / tested / security reviewed).
7. **No data migration.** The prototype persists nothing; the first vault is
   created fresh by `secretd init`.

---

## 6. Phase-by-phase plan

The phases mirror `DESIGN.md` §16. Each phase lists the migration work, the
files touched, the acceptance gate, and the documentation to update.

### Phase 1 — Project foundation

**Goal:** a compiling, correctly-structured skeleton with no security claims.

Work:

- Create the module tree in §4; wire `lib.rs` with `pub mod` declarations.
- Delete `src/main1.rs`.
- Move the shared types to `ipc/protocol.rs` (skeleton only).
- Introduce `thiserror`-based error types (top-level and per-subsystem).
- Define core data structures as placeholders (`Vault`, `Entry`, key types,
  profile types) **without** implementing crypto yet.
- Prune unused dependencies; record the dependency policy.

Files: `Cargo.toml`, `src/lib.rs`, `src/main.rs`, `src/ipc/*`, `src/daemon/*`,
`src/vault/*`, `src/crypto/*`, `src/auth/*`, `src/cli/*`.

Acceptance gate:

- `cargo fmt --check`, `cargo check`, `cargo clippy --all-targets --all-features`,
  `cargo test` all pass (or the toolchain absence is explicitly reported).
- `main1.rs` removed; no duplicated protocol definitions.
- No behavior is claimed as implemented.

Docs: note module layout in `DESIGN.md` if it changed; update `AGENTS.md` only
if conventions changed.

### Phase 2 — Cryptographic foundation

**Goal:** a tested cryptographic subsystem, independent of vault/daemon.

Work (in `crypto/`):

- OS CSPRNG key generation (`keys.rs`).
- Argon2id password KDF with persisted parameters (`kdf.rs`).
- HKDF-SHA-256 derivation (`kdf.rs`).
- XChaCha20-Poly1305 AEAD encrypt/decrypt (`encryption.rs`).
- Key wrapping / unwrapping of IMK and VEK (`key_wrapping.rs`).
- n-of-n secret sharing for multi-factor AND (`secret_sharing.rs`).
- Zeroization of all temporary key material (`zeroize`, `secrecy`).

Acceptance gate:

- Unit tests for generation, derivation, wrap/unwrap, tamper rejection, nonce
  handling, and share reconstruction (`AGENTS.md` §9.1).
- No custom primitive; only reviewed crates.
- Crypto module has **no** dependency on CLI, daemon, or vault.

Docs: record chosen crates/versions and parameters in `DESIGN.md` §3.5.

### Phase 3 — Vault and persistence

**Goal:** a functional encrypted vault with atomic persistence.

Work (in `vault/`):

- Entry model with encrypted title/username/password/url/notes/attributes
  (`entry.rs`).
- Entry encryption under VEK with per-entry nonce and associated data
  (`entry.rs`, `crypto/encryption.rs`).
- Versioned vault container format: header, key material, profiles, encrypted
  payload (`format.rs`).
- Persistence: create/load/save/update, atomic temp-file + fsync + rename +
  directory sync (`persistence.rs`).
- Integrity validation and corruption detection.
- Backup/restore with no plaintext intermediates.

Acceptance gate:

- Create → add → save → load round-trips (`DESIGN.md` §17.2).
- Corrupt/tampered vault and payload are rejected, not silently accepted.
- Interrupted write leaves the previous valid vault intact.
- Entries are ciphertext at rest; tests assert plaintext never appears.

Docs: document the vault file format and version in `DESIGN.md` §7.

### Phase 4 — MASTERKEYS and key hierarchy

**Goal:** the vault is protected and recoverable by MASTERKEYS alone.

Work:

- Derive Master KEK from MASTERKEYS via Argon2id.
- Wrap/unwrap IMK with Master KEK; persist wrapper + KDF params/salt/nonce/tag.
- Wrap/unwrap VEK with IMK.
- `init` creates random IMK + VEK and writes the initial vault.
- MASTERKEYS unlock path recovers IMK → VEK → vault.

Acceptance gate:

- Wrong MASTERKEYS cannot unwrap IMK.
- Correct MASTERKEYS recovers the vault across a daemon restart.
- IMK/VEK are randomly generated, never password-derived (`AGENTS.md` §3.2).
- Master recovery works with all session profiles disabled/removed.

Docs: document MASTERKEYS lifecycle in `DESIGN.md` §3–§4.

### Phase 5 — Password authentication profiles

**Goal:** multiple independently usable password profiles that recover the same
IMK.

Work (in `auth/`):

- Profile structure: id, name, description, enabled, policy, factors, KDF
  params, salt, wrapped KEK, wrapped IMK, nonces/tags, format version
  (`profile.rs`).
- Per-profile random KEK; wrap the **same** IMK independently.
- Password provider: Argon2id, independent salt/params, no plaintext storage.
- AND logic within a profile via n-of-n secret sharing.
- OR logic across profiles at unlock time.
- Profile persistence inside the encrypted container (preferred, per
  `DESIGN.md` §5.4).

Acceptance gate:

- Each profile independently unlocks the same vault (`AGENTS.md` §9.4).
- Adding/removing one profile does not affect others.
- Profile password change rewraps only that profile; entries unchanged.

Docs: document profile format and AND/OR semantics in `DESIGN.md` §4–§5.

### Phase 6 — Profile management

**Goal:** full profile lifecycle with safety checks.

Work:

- Add / edit / delete / enable / disable / replace credential / revoke.
- Validate profile independence after each change.
- Refuse to remove the **final** usable recovery mechanism (Invariant 11);
  MASTERKEYS count as a recovery path.
- Invalidate wrapped material on revocation.

Acceptance gate:

- Deleting/revoking a profile invalidates only that profile.
- The last recovery path cannot be deleted.
- Tests cover every lifecycle operation (`AGENTS.md` §9.2).

Docs: document lifecycle and deletion-safety rules in `DESIGN.md` §5.

### Phase 7 — Daemon and IPC

**Goal:** a fully operational daemon and CLI over a secure socket.

Work (in `daemon/`, `ipc/`, `cli/`):

- Daemon state machine (`Stopped/Starting/Running/Stopping`) and vault state
  (`NotLoaded/Locked/Unlocking/Unlocked/Locking`) — `daemon/state.rs`.
- Session manager: last-activity tracking, inactivity auto-lock, session TTL,
  auth retry limits — `daemon/session.rs`.
- Lock: zeroize IMK/VEK/temporary KEKs, clear decrypted entries, retain
  profiles — `daemon/session.rs`.
- Versioned protocol: `Request{version, request_id, command}`,
  `Response{version, request_id, result}` with structured `Error`
  (`ipc/protocol.rs`).
- Length-prefixed framing (documented byte order), max frame size, `read_exact`
  / `write_all`, one request/response per connection initially.
- Unix socket at `$XDG_RUNTIME_DIR/secretd.sock` (configurable), directory
  `0700`, socket `0600`, safe stale-path inspection, graceful shutdown,
  peer-credential (`SO_PEERCRED`) verification, connection limits.
- CLI command tree (`cli/commands.rs`): `init`, `server start|stop|status`,
  `unlock`, `lock`, `vault load|save|backup|restore`,
  `entry add|get|edit|delete|search|list`,
  `profile add|edit|delete|enable|disable|list`.
- `get` writes only the secret to stdout; diagnostics to stderr; prompts
  without echo; fail clearly without a TTY.

Acceptance gate:

- Separate client processes perform init/unlock/add/get across restarts.
- Locked vault rejects secret operations; auto-lock triggers on inactivity.
- Malformed/truncated/oversized frames never crash the daemon.
- Socket and directory permissions and peer checks are enforced.
- No secret appears in stdout/stderr logs or error messages.
- `--socket` is honored by every command; no hardcoded paths or passwords.

Docs: document IPC protocol, CLI contract, and socket lifecycle in `DESIGN.md`
§10–§11 and `README.md`.

### Phase 8 — Additional authentication providers

**Goal:** pluggable fingerprint/hardware/FIDO2/TPM/Bluetooth providers behind
the `AuthProvider` abstraction.

Work:

- Implement the provider trait and selection/validation of maintained crates.
- Fingerprint: OS/hardware mechanism; never raw biometrics as key material.
- Bluetooth: pairing, identity validation, challenge-response, replay
  protection, timeout, revocation; presence alone is never authentication.
- Hardware/FIDO2/TPM: credential references + wrapped shares only.

Acceptance gate:

- Providers are additive and do not change vault encryption.
- Provider tests cover success, failure, replay, and revocation.
- A provider is not documented as implemented until it is implemented and
  tested.

Docs: document each provider's mechanism and trust assumptions in `DESIGN.md`
§4.

> Note: if a platform provider cannot be built in the current environment,
> keep it behind the trait and clearly mark it *planned*; do not stub it to
> always succeed.

### Phase 9 — Security hardening and validation

**Goal:** harden and prove the invariants.

Work:

- Memory protection: disable core dumps, restrict ptrace where possible,
  `mlock` sensitive regions where permitted, fail safely if unavailable.
- Authentication retry controls and failure handling.
- Concurrency, persistence-failure, recovery, and interruption tests.
- Cryptographic test vectors; dependency audit; security review.
- End-to-end lifecycle test from `DESIGN.md` §17.4.

Acceptance gate:

- All invariants in `DESIGN.md` §15 have explicit tests.
- Security test matrix in `DESIGN.md` §14 passes.
- Dependency audit and review recorded.

Docs: record limitations honestly in `README.md`/`DESIGN.md`.

---

## 7. Module migration map

| Old path | New path(s) | Action |
|---|---|---|
| `src/protocol.rs` | `src/ipc/protocol.rs` | Replace with versioned protocol. |
| `src/client.rs` | `src/ipc/client.rs` | Refactor: framing + versioning. |
| `src/server.rs` | `src/ipc/server.rs` + `src/daemon/{server,state,session}.rs` | Split: transport vs. lifecycle/state. |
| `src/store.rs` | `src/vault/{store,entry,persistence,format}.rs` + `src/crypto/*` | Replace: encrypted vault + crypto split. |
| `src/main.rs` | `src/main.rs` + `src/cli/{mod,commands}.rs` | Replace: new command tree. |
| `src/lib.rs` | `src/lib.rs` | Replace: new `pub mod` tree. |
| `src/main1.rs` | — | Delete. |

---

## 8. Dependency migration

Validate every version and security advisory before pinning (`AGENTS.md` §5.1).
This table is a starting point, not a final selection.

| Crate | Current | Target | Rationale |
|---|---|---|---|
| `tokio` | `1` (full) | Keep | Async runtime, Unix sockets, tasks. |
| `clap` | `4.5.4` (derive) | Keep | CLI parsing. |
| `serde` | `1.0` | Keep | Serialization derives. |
| `bincode` | `1.3` | **Decide** | Replace with a reviewed versioned format (postcard or bincode 2); both directions identical. |
| `serde_json` | `1.0` | **Remove** | Unused for IPC; avoid plaintext JSON secret paths. |
| `chrono` | `0.4` | **Remove** | Use `std`/`tokio` time; no wall-clock need. |
| `rand` | `0.8` | **Replace/verify** | Use OS CSPRNG (`getrandom`/`OsRng`) for keys and nonces. |
| `dialoguer` | `0.11` | **Remove** | Redundant with `rpassword`; reduce surface. |
| `rpassword` | `7` | Keep | No-echo terminal prompts. |
| `argon2` | — | **Add** | Argon2id password KDF. |
| `chacha20poly1305` | — | **Add** | XChaCha20-Poly1305 AEAD. |
| `hkdf` + `sha2` | — | **Add** | HKDF-SHA-256 derivation. |
| `zeroize` | — | **Add** | Zeroize keys/buffers. |
| `secrecy` | — | **Add** | Secret wrappers. |
| `thiserror` | — | **Add** | Structured errors. |
| `getrandom` | — | **Add** | OS CSPRNG. |
| secret-sharing crate | — | **Decide** | Reviewed n-of-n construction for AND profiles. |
| file-locking crate | — | **Decide** | Single-writer vault ownership. |
| memory-locking crate | — | **Decide** | `mlock` where permitted (fail safe). |

---

## 9. Data and format migration

- **No existing data to migrate.** The prototype persists nothing; all state
  is lost on restart. The first persistent vault is created by `secretd init`.
- Introduce **vault format version 1** in Phase 3/4 and record it in the header
  with algorithm identifiers and parameters.
- All future format or algorithm changes must be versioned and explicitly
  migrated (Invariant 12). Never silently change the on-disk format.

---

## 10. Protocol migration

Old (remove):

```rust
enum Request { Unlock { password: String }, Set { key: String, value: String }, Get { key: String }, Lock }
enum Response { Ok(Option<String>), Error(String) }
```

New (build in Phase 7):

```rust
struct Request  { version: u16, request_id: String, command: Command }
struct Response { version: u16, request_id: String, result: Result<ResponseData, Error> }

enum Command {
    Init { .. }, Unlock { .. }, Lock,
    EntryAdd { .. }, EntryGet { .. }, EntryEdit { .. }, EntryDelete { .. },
    EntrySearch { .. }, EntryList,
    ProfileAdd { .. }, ProfileEdit { .. }, ProfileDelete { .. },
    ProfileEnable { .. }, ProfileDisable { .. }, ProfileList,
    VaultLoad { .. }, VaultSave, VaultBackup { .. }, VaultRestore { .. },
    Status,
}
```

Rules:

- Same serialization format in both directions.
- Length-prefixed frames with a fixed maximum; reject oversized frames before
  allocating the full payload.
- Structured `Error` variants (locked, bad credentials, not found, corrupt
  vault, invalid request, too large, unsupported version, storage failure,
  permission failure). Do not build an authentication oracle.
- Secrets never appear in `request_id`, logs, or diagnostics.
- One request/response per connection initially; document any later change.

---

## 11. CLI migration

| Old command | New command | Notes |
|---|---|---|
| `secretd server --socket --ttl` | `secretd server start [--socket]` + `stop` + `status` | Lifecycle split; no per-entry TTL flag. |
| — | `secretd init` | Creates MASTERKEYS-protected vault. |
| `secretd unlock` | `secretd unlock [--profile ID]` | MASTERKEYS or profile unlock. |
| `secretd lock` | `secretd lock` | Zeroizes keys, keeps profiles. |
| `secretd set KEY` | `secretd entry add` / `entry edit` | Entry fields + attributes. |
| `secretd get KEY` | `secretd entry get` | Secret to stdout only. |
| — | `entry delete/search/list` | New operations. |
| — | `vault load/save/backup/restore` | Persistence operations. |
| — | `profile add/edit/delete/enable/disable/list` | Profile management. |

Behavior changes:

- No secrets or passwords in arguments; prompt without echo.
- `--socket` is honored by all commands; default
  `$XDG_RUNTIME_DIR/secretd.sock`.
- `get` success prints only the secret to stdout; status/diagnostics to stderr.
- Non-interactive invocation without a TTY fails clearly instead of hanging.
- Exit codes are defined and documented (success, usage, auth failure, daemon
  unavailable, vault error).

---

## 12. Testing migration

There are currently **no tests**. Build the suites required by `AGENTS.md` §9
and `DESIGN.md` §17 alongside each phase:

| Level | Coverage |
|---|---|
| Unit | KDF, HKDF, AEAD, wrap/unwrap, secret sharing, entry encryption, serialization. |
| Auth | Unlock success/failure, multiple profiles, AND/OR, add/delete/revoke, credential replacement, MASTERKEYS recovery. |
| Vault | Init, add/edit/delete/get/search, persistence, backup/restore, corruption detection, atomic update under interruption. |
| IPC | Versioned round trips, fragmented/truncated/oversized/malformed frames, connection limits, peer checks. |
| Security invariants | Same IMK from every profile; profile isolation; no entry re-encryption on credential change; MASTERKEYS recovery; locked vault denies retrieval; tamper rejection; no secret leakage in logs/output. |
| End-to-end | Full lifecycle in `DESIGN.md` §17.4. |

Use deterministic tests; Tokio paused time for inactivity/TTL; no arbitrary
sleeps.

---

## 13. Operational migration

- Default socket moves from `/tmp/secretd.sock` to
  `$XDG_RUNTIME_DIR/secretd.sock` with documented fallback.
- Run as a GNU Shepherd user service; do not require systemd.
- Create the runtime directory `0700` and the socket `0600`; verify peer
  credentials.
- Disable core dumps and restrict process inspection where the platform allows;
  report when protections cannot be applied.
- No secrets in service definitions, command lines, or environment variables.

---

## 14. Risks and open decisions

Resolve these explicitly; do not silently invent answers (`AGENTS.md` §8, §13).

1. **Serialization format** — postcard vs. bincode 2; must be versioned and
   identical in both directions.
2. **n-of-n secret-sharing crate** — choose a reviewed construction for AND
   profiles; do not hand-roll XOR/combination.
3. **Profile storage location** — unified encrypted container (preferred) vs.
   separate encrypted file with authenticated binding.
4. **Inactivity/TTL configuration** — exact defaults and where they live.
5. **Peer authorization model** — whether uid check is sufficient initially or
   a per-client policy is required.
6. **Platform providers** — fingerprint/Bluetooth/TPM/FIDO2 crate selection and
   availability; keep behind the trait and mark *planned* if unavailable.
7. **Memory locking** — availability of `mlock` under the target limits; fail
   safe and report.
8. **Old `--ttl` semantics** — removed as per-entry cache expiry; replaced by
   session inactivity lock. Document the behavior change in `README.md`.

---

## 15. Definition of migration complete

Migration is complete when `DESIGN.md` §20 (“Definition of Completion”) holds
and every phase gate in §6 has passed with tests actually executed. Until then,
do not claim the new system is implemented or secure.

---

## 16. Progress checklist

- [x] Read `README.md`, `DESIGN.md`, `AGENTS.md`, and this file.
- [x] Phase 1: module restructure, `src/main1.rs` removed, types/errors defined.
- [x] Phase 2: crypto subsystem (`argon2`, `hkdf`, `chacha20poly1305`,
      `zeroize`, n-of-n sharing) with tests.
- [x] Phase 3: encrypted vault, versioned format, atomic persistence,
      backup/restore, corruption detection.
- [x] Phase 4: MASTERKEYS and key hierarchy (IMK/VEK wrapping).
- [x] Phase 5: password profiles (single- and multi-factor AND, OR across
      profiles, same IMK).
- [x] Phase 6: profile lifecycle (add/change password/delete/enable/disable)
      and final-recovery safety.
- [x] Phase 7: daemon, peer-checked Unix socket, framed IPC, inactivity lock,
      retry limiting, full CLI.
- [ ] Phase 8: fingerprint/Bluetooth/hardware/FIDO2/TPM providers (planned;
      trait defined, password provider implemented).
- [ ] Phase 9 (partial): core dumps disabled and keys zeroized; memory locking
      (`mlock`) and formal security review still outstanding.
- [x] Update `README.md`/`DESIGN.md` and record actual test results.

---

## 17. Validation status

The migration plan was originally prepared without a Rust toolchain. The
implementation has since been built and validated with Rust 1.85.1:

- `cargo fmt --check` passes.
- `cargo clippy --all-targets --all-features -- -D warnings` passes.
- `cargo test` passes (crypto, vault, IPC, daemon end-to-end).
- Manual CLI end-to-end: init, server, unlock (MASTERKEYS and multi-factor
  profile), entry add/get, backup, lock enforcement, graceful stop.

Remaining validation for later phases: platform authentication providers,
memory-locking behavior, and a formal security review.

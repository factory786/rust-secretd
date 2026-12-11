# AGENTS.md — Instructions for coding agents

This file defines the project-specific rules for AI coding agents and human
contributors working on `secretd`. Read it together with `README.md` and
`DESIGN.md` before changing code.

## 1. Project purpose

`secretd` is a local, in-memory secret-cache daemon for Linux/Unix user
services. Multiple short-lived client processes use a persistent server over a
Unix domain socket to store and retrieve secret values by key.

The motivating use case is sharing a GPG credential-file passphrase between
Shepherd-managed services without triggering a dependency cycle through
Pinentry, D-Bus Secret Service, and KeePassXC.

The project stores and returns secret strings only. It does **not** encrypt or
decrypt files, invoke GPG, implement Pinentry, or provide a D-Bus Secret
Service implementation.

## 2. Read these documents first

- `README.md` is the product requirements and user-facing contract.
- `DESIGN.md` describes the intended architecture, protocol, store, security
  model, and implementation direction.
- This file provides working rules for making changes.

If source code conflicts with these documents, do not silently assume either
side is correct. Identify the inconsistency, explain its impact, and update the
relevant code and documentation together. If a requirement is ambiguous,
preserve existing behavior where safe and ask for clarification before making
a product-level decision.

## 3. Non-negotiable requirements

- Keep the implementation as one Rust executable with server and client
  subcommands.
- Keep the server persistent and clients short-lived.
- Use a Unix domain socket for local IPC. Do not add a TCP listener.
- Keep secret values in memory only; do not add disk persistence unless the
  product requirements are explicitly changed.
- Support multiple independent client processes without shared environment
  variables or process memory.
- Keep TTL enforcement in the store. Expired values must never be returned,
  even if background cleanup has not run yet.
- Keep lock/unlock semantics explicit and enforced by the server.
- Keep `secretd` independent of GPG, Pinentry, D-Bus Secret Service, and
  KeePassXC. Do not call or activate those services from this project.
- Do not add file encryption/decryption functionality. The value passed to
  `secretd` may be used by another process to decrypt a file, but that work is
  outside this program.
- Do not put passwords or secret values in command-line arguments.

## 4. Rust architecture and module boundaries

The intended source layout is:

```text
src/
├── main.rs       # CLI parsing, prompting, and command dispatch
├── lib.rs        # public library module declarations
├── client.rs     # Unix-socket client and request/response transport
├── server.rs     # listener, framing, and request dispatch
├── store.rs      # SecretStore, encryption, lock state, and TTL
└── protocol.rs   # shared Request and Response definitions
```

Keep `Request` and `Response` defined once in `protocol.rs` and shared by both
client and server.

When `src/lib.rs` exists:

- Declare modules that are used by the binary as `pub mod ...` in `lib.rs`.
- Inside library modules, refer to sibling modules through `crate::...`.
- In `main.rs`, import the library crate through `secretd::...`.

Do not duplicate protocol enums or create parallel client/server message
definitions.

Keep responsibilities separated:

- `main.rs` should parse arguments, collect interactive input, call the
  appropriate client/server function, and render the result.
- `client.rs` should handle socket connection, framing, serialization, and
  response decoding. It should not implement store policy.
- `server.rs` should accept connections, decode requests, call the store, and
  encode responses. It should not duplicate store logic.
- `store.rs` should own secret state, encryption/decryption, lock state, and
  expiry behavior. It should not perform socket I/O or CLI prompting.
- `protocol.rs` should contain transport data types, not business logic.

Keep public APIs small. When changing a function signature, update every
caller and relevant documentation in the same change.

## 5. Async and IPC rules

- Use Tokio for asynchronous Unix sockets and task management.
- Use `tokio::net::UnixStream` and `tokio::net::UnixListener`; do not mix in
  `std::os::unix::net::UnixStream` for the async transport.
- Treat Unix sockets as byte streams. A single `read()` is not guaranteed to
  return a complete request.
- Use explicit length-prefixed framing with a documented byte order and a
  fixed maximum frame size. Reject oversized frames before allocating or
  decoding their full payload.
- Use `read_exact` for fixed headers and payloads, and `write_all` for output.
- Use the same serialization format in both directions. If the protocol uses
  bincode, both client and server must use bincode for requests and responses.
  Never serialize one direction as JSON while deserializing it as bincode.
- Handle EOF, truncated frames, malformed payloads, unsupported requests, and
  client disconnects without crashing the daemon.
- Use one request and one response per connection for the initial protocol
  unless a documented requirement calls for persistent connections.
- Do not hold a store lock while performing socket I/O.
- Do not hold a synchronous mutex guard across `.await`.
- Keep spawned task errors contained and logged safely; one bad client must
  not terminate the listener.

## 6. Secret handling and security

Secrets include master passwords, cached values, decrypted values, session
keys, and temporary plaintext buffers.

- Never print, log, trace, debug-format, or include secrets in error messages.
- Never put secrets in CLI arguments, process titles, filenames, or socket
  paths.
- Do not log serialized request or response bodies.
- Do not add telemetry or external network calls that could disclose secret
  metadata or values.
- Use an OS-backed cryptographically secure random generator for session
  keys and nonces.
- Use a maintained, well-reviewed authenticated-encryption (AEAD) crate.
  Never design or implement a cipher or KDF yourself.
- Do not use the master password directly as an encryption key.
- If password-derived verification or key derivation is needed, use a
  purpose-built, appropriately parameterized password KDF and document its
  role. Keep password verification distinct from the random per-session
  encryption key unless the design explicitly specifies otherwise.
- Authenticate ciphertext and reject tampered data.
- Use a fresh nonce as required by the selected AEAD algorithm; never reuse a
  nonce with the same key.
- Minimize plaintext copies. Use zeroization support for keys and sensitive
  buffers where practical, while documenting limits imposed by Rust strings,
  serialization, and library APIs.
- Do not claim that in-memory encryption protects against an attacker who can
  inspect or control the daemon process or execute code as the same user.
- Do not weaken security checks merely to make a test pass.

### Lock and unlock

- The server, not an individual client, is authoritative for locked/unlocked
  state.
- `Set` and `Get` must be rejected while locked.
- `Unlock` must actually verify the configured authentication material; do
  not leave placeholder logic that always succeeds.
- Failed unlock attempts must not transition the store to an unlocked state.
- `Lock` must make all cached values unavailable and clear sensitive state
  according to the design.
- Define and test what happens when the server starts, is locked, is unlocked,
  or is locked again. Do not assume that generating a random session key at
  startup automatically defines a correct master-password verification
  scheme.

## 7. Store and TTL rules

- Store values encrypted, not as plaintext in the main map.
- Use a monotonic clock such as `tokio::time::Instant` or `std::time::Instant`
  for in-process expiry.
- Do not serialize `Instant`; it is runtime-only state.
- Check expiry synchronously as part of `Get` before decrypting or returning a
  value.
- A background cleanup task may reclaim expired entries, but it is not the
  correctness mechanism.
- Replacing a key should reset its TTL.
- Keep the initial TTL policy simple and consistent with `README.md` and
  `DESIGN.md`; do not introduce per-entry TTL or persistence without an explicit
  requirement.
- Avoid unnecessary secret copies when moving values between the CLI, client,
  protocol, and store.

## 8. Socket lifecycle and permissions

- Bind only to a Unix domain socket in a user-owned runtime directory.
- Prefer a path below `$XDG_RUNTIME_DIR` when available; document the fallback
  behavior.
- Restrict socket and containing-directory permissions to the owning user
  (normally socket mode `0600` and directory mode `0700`).
- Do not blindly remove an existing socket path. Inspect the existing
  filesystem object and refuse to unlink a regular file, symlink, or other
  unexpected object.
- Handle an already-running server cleanly.
- Clean up the socket path on graceful shutdown, without deleting a path that
  the process does not own.
- Do not require systemd. The target service manager in the motivating setup
  is GNU Shepherd; service examples should be compatible with Shepherd.
- Avoid assuming a graphical session or desktop password prompt is available.

## 9. CLI and user interaction

The intended command family is:

```text
secretd server [--socket PATH] [--ttl SECONDS]
secretd unlock
secretd lock
secretd set KEY
secretd get KEY
```

The exact argument spelling may evolve, but keep the behavior aligned with
`README.md` and `DESIGN.md`.

- Prompt for passwords and secret values without echo when using an
  interactive terminal.
- Do not print secret values for debugging.
- For `get`, write only the retrieved secret to stdout on success so shell
  scripts can consume it. Send status and diagnostic messages to stderr.
- Detect missing TTY/non-interactive input and fail clearly rather than
  hanging.
- Do not assume `rpassword` is a GUI prompt; it is for terminal input.
- Do not add a GUI dependency merely to obtain a password prompt unless the
  user explicitly requests a graphical workflow.

## 10. Dependencies and implementation choices

- Prefer maintained crates with clear security and maintenance records.
- Check the current crate API and version before using a dependency; do not
  rely on remembered APIs or invent methods/types.
- Avoid deprecated APIs and unnecessary dependencies.
- Keep dependencies focused. Explain why a new dependency is needed.
- Do not introduce platform-specific functionality beyond the Linux/Unix
  scope without documenting the portability impact.
- Do not run external commands to implement functionality that should be
  handled by the Rust library, unless the design explicitly requires it.
- Preserve the project's Guix-friendly build approach: do not assume a
  systemd-based host or a package manager other than the project's configured
  Rust/Cargo toolchain.

## 11. Error handling and observability

- Return structured protocol errors for expected failures such as locked
  store, invalid password, missing key, expired key, malformed request, and
  oversized frame.
- Reserve process-level errors for startup or unrecoverable server failures.
- Do not use `expect()` or `unwrap()` on data received from a client or other
  fallible runtime operations.
- Avoid panics in request handlers.
- Error messages should be useful but must not reveal passwords, values,
  ciphertext, keys, or sensitive request contents.
- Use stderr for diagnostics. Keep stdout machine-readable for successful
  `get` operations.
- Do not log every routine successful secret operation unless there is a
  specific, privacy-preserving reason.

## 12. Testing expectations

For every behavior change, add or update tests at the appropriate level.

At minimum, maintain tests for:

- Store starts locked (or the explicitly documented initial state).
- Correct unlock succeeds; incorrect unlock fails.
- `Set` and `Get` are rejected while locked.
- Set/get works across separate client connections.
- Missing keys return a structured error.
- Expired keys are never returned.
- Replacing a key resets its expiry.
- Lock clears or invalidates cached values.
- Ciphertext tampering is detected.
- Nonce generation follows the selected AEAD requirements.
- Client and server agree on protocol encoding and framing.
- Partial, truncated, malformed, and oversized frames are rejected safely.
- Concurrent clients do not corrupt store state.
- Socket permissions and stale-path handling are safe.
- Secret values do not appear in captured logs or error output.

Prefer deterministic tests. Use Tokio's paused-time facilities where suitable
for TTL tests. Do not add flaky tests based on arbitrary sleeps when a
controllable clock or synchronization primitive can be used.

Run the relevant checks after changes, preferably:

```sh
cargo fmt --check
cargo check
cargo test
cargo clippy --all-targets --all-features -- -D warnings
```

If a command cannot be run in the current environment, state that explicitly
and do not claim it passed.

## 13. Documentation and change discipline

- Update `README.md` when user-visible behavior, CLI syntax, configuration,
  requirements, or limitations change.
- Update `DESIGN.md` when architecture, protocol, cryptographic lifecycle,
  concurrency, or security decisions change.
- Keep examples consistent with actual function signatures and enum variants.
- Do not document a feature as implemented until it exists and is tested.
- Distinguish requirements, design decisions, and implemented behavior.
- Keep changes focused; avoid unrelated refactoring.
- Do not overwrite user changes or discard existing work.
- Before changing a public interface, search for all call sites and update them
  together.
- When reporting completion, summarize changed files, important design
  choices, tests actually run, and any remaining gaps.

## 14. Current known design decisions to resolve

Before treating the project as production-ready, ensure the following are
settled and documented:

1. **Master-password lifecycle:** How is the password verifier established,
   stored, and checked across server starts while the encryption key remains
   random and session-specific?
2. **Initial state:** Does the server start locked, and how is first-time
   provisioning performed?
3. **Lock semantics:** Does locking clear all entries and require clients to
   repopulate them, or is any alternative explicitly justified?
4. **Unlock lease:** Is unlocked state indefinite until `lock`, or does it
   expire after a configured period?
5. **Authentication of local clients:** Is filesystem ownership and socket
   permissions sufficient for the intended same-user threat model, or is
   additional peer-credential checking required?
6. **CLI output:** Confirm exact stdout/stderr and exit-code behavior for
   scripts.

Do not silently invent answers to these product/security questions. Propose a
clear option and explain the trade-offs when implementation requires a choice.

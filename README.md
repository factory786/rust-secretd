# secretd

A local, in-memory secret cache daemon for Linux/Unix user services.

> **Status:** Prototype/design in progress. This document describes the intended
> requirements; it does not imply that every security feature is implemented.

## 1. Problem

Several Shepherd user services may need the same passphrase to decrypt one
credential file with GPG. GPG may invoke Pinentry, which consults D-Bus Secret
Service and activates KeePassXC. If KeePassXC itself depends on one of those
services, a circular dependency results:

```text
service A -> GPG -> Pinentry -> D-Bus Secret Service -> KeePassXC -> service A
```

Serializing GPG calls with a file lock does not remove this cycle. Supplying a
passphrase directly to GPG can bypass Pinentry, but also bypasses the usual
GPG-agent caching path. `secretd` provides a separate cache for the services
that need this credential, without changing global GPG behavior.

## 2. Goals

- One Rust executable with `server`, `unlock`, `lock`, `set`, and `get`
  subcommands.
- A persistent server and short-lived clients communicating over a Unix
  domain socket.
- In-memory key/value storage for arbitrary secret strings.
- One successful unlock allows authorized client invocations to use the cache
  until it is locked or the unlock lease expires.
- Configurable TTL; expired values are never returned.
- Cached values encrypted in memory using a cryptographically random
  per-server-session key.
- Tokio-based asynchronous IPC and concurrent client handling.
- No dependency on GPG, Pinentry, D-Bus Secret Service, or KeePassXC.

## 3. Non-goals

`secretd` does not encrypt/decrypt files, invoke GPG, implement the Secret
Service D-Bus API, persist secrets across server restarts, synchronize across
machines, or act as a general-purpose password manager.

## 4. Architecture

```text
Shepherd service A ─┐
Shepherd service B ─┼─ secretd client ─ Unix socket ─┐
Shepherd service C ─┘                               │
                                      secretd server
                                      ├─ request handler
                                      ├─ lock/unlock state
                                      ├─ SecretStore
                                      ├─ encrypted entries
                                      └─ TTL cleanup
```

The server owns the store and session key. Each client invocation connects,
sends one request, receives one response, and exits. Clients do not need to
share an environment variable or process memory.

## 5. CLI

Intended interface (exact option spelling may evolve):

```text
secretd server [--socket PATH] [--ttl SECONDS]
secretd unlock
secretd lock
secretd set KEY
secretd get KEY
```

- `server`: starts the daemon and constructs `SecretStore` internally.
- `unlock`: prompts for the master password without echo and asks the server
  to unlock.
- `lock`: makes cached values unavailable and clears sensitive state.
- `set KEY`: prompts for a secret value and stores it under `KEY`.
- `get KEY`: returns the value associated with `KEY`.

Do not put passwords in command-line arguments: process listings may expose
them. `rpassword` is suitable for interactive terminal input, but it is not a
GUI prompt and cannot prompt a non-interactive service with no TTY.

For scripts, successful `get` should write only the secret to stdout.
Diagnostics/status messages belong on stderr.

## 6. Secret model

Distinguish three things:

- **Master password:** authenticates an `unlock` operation.
- **Key:** a non-secret identifier, e.g. `gpg/credentials-file`.
- **Value:** the passphrase or credential stored for that key.

The preferred workflow is unlock once, then `set`/`get` while the server
remains unlocked. The protocol and implementation must agree on this model.
Do not leave placeholder unlock logic that always succeeds.

## 7. TTL

- Server has a default TTL in seconds.
- `set` records an expiry deadline; replacing a key resets its TTL.
- `get` checks expiry itself, regardless of cleanup scheduling.
- A background Tokio task periodically removes expired entries.
- Use a monotonic clock (`Instant`) for runtime TTLs. Do not serialize it.
- Initially use one TTL for all entries; per-entry TTL can be a later feature.

## 8. Security requirements

- Unix domain socket only; no TCP listener.
- Prefer a user-owned runtime directory, such as a directory under
  `$XDG_RUNTIME_DIR`, with restrictive permissions.
- Socket should be accessible only to the owning user (normally mode `0600`).
- Before removing a stale path, verify it is actually a socket; never blindly
  delete an arbitrary file.
- Never log passwords, secret values, plaintext request bodies, or session keys.
- Generate the session key using an OS-backed cryptographically secure RNG.
- Encrypt values with a well-reviewed authenticated-encryption (AEAD)
  implementation; do not invent cryptography.
- `lock` clears entries and invalidates/zeroizes the session key.
- Minimize secret copies and zeroize buffers where practical.
- Enforce request-size limits and handle malformed/truncated messages safely.

In-memory encryption is defense-in-depth. It does not protect against an
attacker able to inspect the server process memory or execute code as the same
user. The cryptographic construction and key lifecycle must be implemented
and reviewed before claiming this requirement is met.

## 9. IPC protocol

Keep `Request` and `Response` in one shared `protocol` module, used by both
client and server. A suitable starting shape is:

```rust
enum Request {
    Unlock { password: String },
    Set { key: String, value: String },
    Get { key: String },
    Lock,
}

enum Response {
    Ok(Option<String>),
    Error(String),
}
```

If bincode is used, both directions must use it:

```text
client: bincode serialize Request
server: bincode deserialize Request
server: bincode serialize Response
client: bincode deserialize Response
```

Do not mix bincode and JSON. Unix streams are byte streams: one `read()` is
not guaranteed to return the whole message. Use length-prefixed framing, a
maximum frame size, `read_exact`, and `write_all`. EOF-based `read_to_end` can
work for a one-request connection, but explicit framing is more robust.

## 10. Runtime and modules

Tokio provides async Unix sockets, task spawning, synchronization, and TTL
cleanup. Serde provides serialization traits; bincode is the binary protocol.

Recommended layout:

```text
src/
├── main.rs       # CLI parsing and dispatch
├── lib.rs        # public module declarations
├── client.rs     # async socket client
├── server.rs     # listener and request dispatch
├── store.rs      # SecretStore, lock state, TTL, encryption
└── protocol.rs   # shared Request and Response
```

`lib.rs` should declare public modules. Library modules use `crate::protocol`
and `crate::store`. Since `main.rs` is a separate binary crate when `lib.rs`
exists, it imports the library through `secretd::...`.

## 11. Acceptance criteria

- [ ] Server starts on a configurable Unix socket.
- [ ] Client can connect from a separate process.
- [ ] Valid unlock succeeds; invalid unlock fails.
- [ ] Set/get works across separate client invocations.
- [ ] Missing and expired keys return structured errors.
- [ ] Expired entries are never returned.
- [ ] Lock makes values unavailable and clears sensitive state.
- [ ] Restart loses cached values and creates a new session key.
- [ ] Concurrent clients are handled safely.
- [ ] Request and response use the same binary format.
- [ ] Partial, malformed, truncated, and oversized requests do not crash server.
- [ ] Socket permissions restrict access to the user.
- [ ] No secrets appear in logs or command-line arguments.
- [ ] Daemon can be managed as a Shepherd user service.

## 12. Current prototype gaps

Before relying on the current source, verify/fix:

1. `Request`/`Response` are public and defined once in `protocol.rs`.
2. Both request and response use bincode on both sides (server response must
   not use `serde_json::to_vec` if client expects bincode).
3. IPC uses framing; a single `read()` into a 4096-byte buffer is not reliable.
4. Async store operations are awaited and no synchronous lock is held over
   `.await`.
5. Unlock verifies the master password and lock state is enforced.
6. Values are actually encrypted in memory; a plaintext HashMap is insufficient.
7. TTL checks and cleanup use the same expiry model.
8. CLI, protocol enum fields, and store method signatures agree.
9. Server creates `SecretStore` internally and does not require callers to pass it.
10. Socket permissions, stale-path validation, and graceful shutdown are handled.

## 13. License

Add a project license before public distribution.

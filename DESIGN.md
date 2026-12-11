# secretd — Design Document

## 1. Purpose and scope

`secretd` is a local asynchronous secret-cache daemon. It lets multiple
Shepherd-managed services reuse a passphrase or credential without repeatedly
calling GPG/Pinentry or activating KeePassXC through D-Bus Secret Service.

It stores and returns key/value secrets only. It does not encrypt/decrypt files,
invoke GPG, or implement Secret Service.

## 2. Design drivers

| Requirement | Design response |
|---|---|
| Avoid KeePassXC dependency cycle | `secretd` must not call D-Bus, Secret Service, GPG, or Pinentry. |
| Multiple short-lived services | Persistent server with Unix-socket clients. |
| Single executable | CLI subcommands select server/client behavior. |
| Reuse passphrase | Shared in-memory key/value store. |
| No shared environment variable | Each client reconnects to the socket. |
| Protect cached values | Per-server-session random encryption key and AEAD. |
| Concurrent requests | Tokio tasks and synchronized store state. |

## 3. Process architecture

```text
                 Shepherd user session
┌──────────────────────────────────────────────────────────────┐
│ Service A       Service B       Service C                    │
│     │               │               │                        │
│     └───────────────┴───────────────┘                        │
│                     │ CLI client                              │
│                     ▼                                         │
│              Unix domain socket                                │
│                     │                                         │
│              ┌──────▼───────┐                                 │
│              │ secretd      │                                 │
│              │ server       │                                 │
│              ├──────────────┤                                 │
│              │ protocol     │                                 │
│              │ SecretStore  │                                 │
│              │ lock state   │                                 │
│              │ TTL cleanup  │                                 │
│              └──────────────┘                                 │
└──────────────────────────────────────────────────────────────┘
```

### Server

The server starts from `secretd server`, creates the `SecretStore`, generates
a random session key, binds the Unix socket, accepts connections, dispatches
requests, and runs periodic TTL cleanup. It owns all cache state.

### Client

Each invocation parses one command, prompts only when required, connects to
the socket, sends one request, receives one response, prints the result, and
exits. The client has no shared in-process cache.

## 4. Module layout

```text
src/
├── main.rs
├── lib.rs
├── client.rs
├── server.rs
├── store.rs
└── protocol.rs
```

```rust
// src/lib.rs
pub mod client;
pub mod protocol;
pub mod server;
pub mod store;
```

Use `crate::protocol::...` inside library modules. Because `main.rs` is the
binary crate root and `lib.rs` defines a separate library crate, `main.rs`
imports public library items as `secretd::protocol::...` and
`secretd::server::...`.

`Request` and `Response` must be public and defined only once.

## 5. CLI contract

```text
secretd server [--socket PATH] [--ttl SECONDS]
secretd unlock
secretd lock
secretd set KEY
secretd get KEY
```

Recommended server entry point:

```rust
pub async fn run_server(
    socket_path: &str,
    ttl_secs: u64,
) -> std::io::Result<()>
```

`run_server` creates `SecretStore` internally. Do not make `main.rs` construct
and pass the store.

The master password must not be passed as a CLI argument. Use a no-echo
terminal prompt for interactive use. A service without a TTY must fail clearly
or use a separately designed non-interactive mechanism; it must not hang
waiting for input.

For scripting, `get` success writes only the secret to stdout. Diagnostics go
to stderr.

## 6. Protocol

### Shared enums

A starting protocol definition:

```rust
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub enum Request {
    Unlock { password: String },
    Set { key: String, value: String },
    Get { key: String },
    Lock,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum Response {
    Ok(Option<String>),
    Error(String),
}
```

The earlier prototype also experimented with password fields on `Set` and
`Get`. Choose one canonical model and make the CLI, protocol, server, client,
and tests agree. Preferred model: master password is supplied to `Unlock`;
subsequent operations rely on server unlocked state.

### Encoding and framing

Use bincode symmetrically:

```text
client -> server: serialize Request / deserialize Request
server -> client: serialize Response / deserialize Response
```

Do not serialize a response with JSON if the client deserializes bincode.

A Unix socket is a byte stream; one `read()` can return only part of a frame.
Use a length-prefixed frame:

```text
+----------------------+-----------------------+
| payload length (u32) | serialized payload    |
+----------------------+-----------------------+
```

Specify byte order, reject frames above a fixed maximum, then use
`read_exact` and `write_all`. One request/response per connection is sufficient
for the first version.

## 7. SecretStore

### Responsibilities

`SecretStore` owns the master-password verification state, locked/unlocked
state, random session encryption key, entry map, and default TTL. It performs
no file encryption/decryption and makes no external provider calls.

### Conceptual data model

```rust
struct SecretEntry {
    ciphertext: Vec<u8>,
    nonce: Vec<u8>,
    expires_at: tokio::time::Instant,
}

struct SecretStore {
    // password verifier / unlock state
    // random per-session encryption key
    // map of key -> SecretEntry
    // default TTL
}
```

`Instant` is runtime-only and must not be serialized. If persistence is ever
introduced, define a separate persistent data representation.

### Operations

**Unlock**
- Verify the supplied master password.
- On success, transition to unlocked state.
- On failure, remain locked and return an error.
- Consider rate limiting repeated failures.

**Set**
- Reject while locked.
- Validate key and payload size.
- Encrypt the value with the session key using authenticated encryption.
- Generate a fresh nonce.
- Store ciphertext, nonce, and `now + TTL`.
- Replacing a key resets its expiry.

**Get**
- Reject while locked.
- Return not-found for missing entries.
- Check expiry before decrypting; remove expired entries.
- Decrypt and return the plaintext value.
- Never return ciphertext as plaintext.

**Lock**
- Mark the store locked.
- Remove all entries.
- Invalidate and zeroize the session key and sensitive buffers.
- A later unlock must establish a valid new usable session.

**Cleanup**
- Periodically remove expired entries.
- `get` independently checks expiry, so correctness does not depend on cleanup
  timing.

## 8. Encryption and key lifecycle

The required design encrypts cached values in memory with a random key for
each server session. Generate that key with an OS-backed cryptographically
secure RNG. Never send it to clients or persist it.

Use a well-reviewed AEAD implementation from a maintained Rust cryptography
crate. Do not implement a cipher manually. Do not use the master password
directly as an encryption key; if deriving a key from it is necessary, use a
proper password-based KDF with documented parameters.

Resolve the unlock lifecycle explicitly. For example, the session key may be
generated at startup but held unavailable until successful unlock, or generated
at unlock. In either model, `lock` invalidates it. Server restart discards all
entries and the old key; the new session starts empty with a new key.

In-memory encryption is defense-in-depth, not protection against an attacker
who can inspect the server process memory or run code as the same user.

## 9. Tokio and concurrency

Recommended ownership:

```text
Arc<SecretStore>
  ├── connection task A
  ├── connection task B
  ├── connection task C
  └── TTL cleanup task
```

Use Tokio async synchronization (`RwLock` or `Mutex`) for shared state.
Keep critical sections short. Do not hold `std::sync::MutexGuard` across
`.await`. Decode a request before taking the store lock; do not hold the store
lock during socket I/O.

Lock/unlock must be atomic relative to get/set. A `get` racing with `lock`
must not return a value after the lock transition has taken effect.

## 10. Socket lifecycle and permissions

- Prefer a user-owned directory under `$XDG_RUNTIME_DIR`.
- Create the directory with user-only permissions.
- Restrict the socket to the owning user (normally mode `0600`).
- Before removing an existing path, use metadata checks and verify it is a
  socket; do not blindly remove a regular file or symlink.
- Handle address-in-use and permission errors clearly.
- Remove the socket on graceful shutdown.
- Never bind TCP.
- Add peer-credential checks if required by the local threat model.

## 11. Error handling

Expected application errors should be structured responses:

- store locked
- invalid master password
- key not found
- entry expired
- invalid request
- request too large
- unsupported protocol version
- internal operation failed

Transport errors (connect/read/write/framing) should remain distinguishable
from application errors. Malformed input must not panic or terminate the
server. Log sanitized diagnostics only.

## 12. Logging and secret output

Never log master passwords, entry values, plaintext request bodies, or session
keys. Avoid printing secrets in debug output.

`get` should write the raw secret to stdout if intended for command
substitution. Human-readable messages and diagnostics go to stderr. Avoid
prompts on non-interactive service invocations.

## 13. Failure behavior

| Condition | Expected result |
|---|---|
| Server absent | Client reports socket connection failure. |
| Store locked | Set/get return a locked error. |
| Invalid master password | Unlock fails; store stays locked. |
| Missing key | Structured not-found error. |
| Expired key | Remove/ignore entry; return not found. |
| Partial request | Reject incomplete frame; server remains alive. |
| Malformed bincode | Reject connection; daemon remains alive. |
| Oversized frame | Reject before unbounded allocation. |
| Concurrent clients | Safe, consistent operations. |
| Lock/get race | Lock transition prevents subsequent secret return. |
| Server restart | Empty cache and new session key. |
| Socket path is not a socket | Refuse to remove it. |

## 14. Testing

### Unit tests
- set/get round trip
- TTL calculation and expiry
- replacement resets TTL
- locked store rejects operations
- correct/incorrect unlock
- lock clears entries and invalidates key
- stored values are ciphertext, not plaintext

### Protocol tests
- bincode request/response round trips
- fragmented reads and writes
- empty, truncated, malformed, and oversized frames

### Integration tests
- launch server on a temporary socket
- unlock, set in one client process, get in another
- verify TTL and lock behavior
- exercise simultaneous clients
- verify malformed clients do not kill server
- verify socket permissions

### Shepherd integration
- run server as a Shepherd user service
- make dependent services require the daemon
- ensure the daemon does not depend on those services
- verify `secretd` never activates KeePassXC through Secret Service

## 15. Implementation milestones

1. **Module/CLI baseline:** shared public protocol; main dispatch; Tokio client/server.
2. **Reliable IPC:** bincode both ways; length framing; limits; robust errors.
3. **Store semantics:** set/get, unlock/lock, TTL and cleanup.
4. **Security:** master-password verification, random session key, AEAD,
   zeroization, lock lifecycle.
5. **Operational hardening:** socket permissions, stale-path checks, graceful
   shutdown, sanitized logs.
6. **Validation:** unit/integration tests and Shepherd service testing.

## 16. Decisions to settle in code

- Is the master password entered at server startup or only by `unlock`?
- Does unlocked state have its own TTL, separate from entry TTL?
- Is one global entry TTL sufficient?
- Which AEAD algorithm/crate and KDF parameters are used?
- Are failed unlocks rate-limited?
- What is the default socket path and peer-credential policy?
- Is `--socket` accepted by every client command or loaded from configuration?
- What exact stdout/stderr contract will scripts rely on?

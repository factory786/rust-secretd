# DESIGN.md
# secretd — Secure Password Manager Daemon

**Document type:** Technical Architecture and Design Specification  
**Project:** secretd  
**Language:** Rust  
**Architecture:** Single daemon, multiple clients, encrypted persistent vault  
**Platform:** Linux / Unix  
**Communication:** Unix Domain Socket

---

> **Implementation note:** This design supersedes the earlier ephemeral
> secret-cache design. The core architecture is implemented; see the
> implementation-status note below and [`GOALS.md`](GOALS.md) for remaining
> work.

> **Implementation status:** The initial implementation follows this design for
> the core subsystems. Concrete choices: bincode 1.3 with `u32` big-endian
> length-prefixed framing (16 MiB maximum); Argon2id (m=19456 KiB, t=2, p=1);
> HKDF-SHA-256; XChaCha20-Poly1305; n-of-n XOR secret sharing for AND factors.
> Fingerprint, Bluetooth, hardware, FIDO2 and TPM providers, memory locking, and
> an encrypted search index are not yet implemented.

# 1. Introduction

## 1.1 Purpose

`secretd` is a secure, reusable password and secret management daemon written in Rust.

It provides centralized management of encrypted secrets through a daemon that maintains an unlocked vault in memory and exposes authenticated operations to local clients.

Its primary architectural objective is to separate:

1. Long-term vault protection using strong MASTERKEYS.
2. Internal cryptographic key management.
3. Convenient session authentication using configurable profiles.
4. Secret storage, retrieval and persistence.
5. Daemon lifecycle and client communication.

The user should not need to repeatedly provide difficult MASTERKEYS during normal daemon operation.

Instead, MASTERKEYS are used for initial vault initialization, recovery and key management, while independently configured session authentication profiles provide convenient temporary unlocking.

## 1.2 Design Principles

The following principles govern the architecture.

- Security-first design.
- Separation of authentication and encryption.
- Independent cryptographic key management.
- No unnecessary re-encryption of vault contents.
- Independent and revocable authentication profiles.
- Explicit key and secret lifecycle management.
- Minimal plaintext exposure.
- Atomic and integrity-protected persistence.
- Modular authentication providers.
- Extensible cryptographic architecture.
- Asynchronous daemon and IPC implementation.
- No dependency on a particular desktop environment.

## 1.3 Scope

The initial implementation targets:

- Password and secret management.
- Arbitrary key-value attributes.
- Encrypted persistent storage.
- Multiple authentication profiles.
- Password-based session authentication.
- Unix domain socket communication.
- CLI-based management.

Fingerprint, Bluetooth, TPM and FIDO2 integration shall be implemented through pluggable authentication providers.

---

# 2. High-Level Architecture

The system consists of five primary subsystems.

1. Cryptographic subsystem.
2. Vault subsystem.
3. Authentication subsystem.
4. Daemon and session subsystem.
5. IPC and client subsystem.

## 2.1 Architecture Diagram

```mermaid
flowchart TB
    CLI[CLI Client]
    APP[External Applications]
    SOCK[Unix Domain Socket]

    subgraph DAEMON["secretd Daemon"]
        IPC[IPC Server]

        subgraph CORE["Core Services"]
            SM[Session Manager]
            VM[Vault Manager]
            AM[Authentication Manager]
        end

        subgraph SECURITY["Security Subsystems"]
            KM[Key Manager]
            CRYPTO[Cryptographic Engine]
            AUTH[Authentication Providers]
        end

        subgraph STORAGE["Storage Subsystem"]
            VS[Vault Store]
            PS[Profile Store]
            FS[File Persistence]
        end

        IPC --> SM
        SM --> VM
        SM --> AM
        AM --> KM
        AM --> AUTH
        VM --> KM
        VM --> CRYPTO
        VM --> VS
        KM --> CRYPTO
        VS --> FS
        PS --> FS
    end

    CLI --> SOCK
    APP --> SOCK
    SOCK --> IPC

    FS --> DISK[(Encrypted Storage)]
```

## 2.2 Subsystem Responsibilities

| Subsystem | Responsibility |
|---|---|
| IPC | Client communication and request validation |
| Session Manager | Daemon and vault state management |
| Vault Manager | Entry lifecycle and vault operations |
| Authentication Manager | Authentication profiles and policies |
| Authentication Providers | Password, biometric, Bluetooth and hardware authentication |
| Key Manager | IMK, VEK, KEK and key lifecycle |
| Cryptographic Engine | KDF, encryption, decryption and key wrapping |
| Vault Store | In-memory entry management |
| Profile Store | Persistent authentication profile management |
| File Persistence | Encrypted vault and profile storage |

Authentication providers shall not implement vault encryption themselves.

Vault operations shall not depend on the specific authentication mechanism used to unlock the vault.

---

# 3. Cryptographic Architecture

This is the most security-sensitive subsystem.

The architecture must ensure that changing authentication methods does not require re-encrypting vault entries.

## 3.1 Key Hierarchy

The system shall use independently generated cryptographic keys.

The initial hierarchy is:

```text
                    MASTERKEYS
                         |
                         v
                    Master KEK
                         |
                         v
              +--------------------+
              |        IMK         |
              | INTERNALMASTERKEY  |
              +--------------------+
                         |
                         v
                    VEK KEK
                         |
                         v
              +--------------------+
              |        VEK         |
              | Vault Encryption   |
              |       Key          |
              +--------------------+
                         |
                         v
                 Encrypted Entries
```

Session profiles independently wrap the same IMK.

```text
                     IMK
                      |
        +-------------+-------------+
        |             |             |
        v             v             v
    Profile 1     Profile 2     Profile 3
      KEK           KEK           KEK
        |             |             |
        v             v             v
    Wrapped IMK  Wrapped IMK   Wrapped IMK
```

The profile wrappers and master recovery wrapper are independent.

## 3.2 Key Responsibilities

| Key | Purpose | Lifetime |
|---|---|---|
| MASTERKEYS | Primary user authentication factors | User controlled |
| Master KEK | Protects IMK using MASTERKEYS | Derived when required |
| IMK | Internal master key | Randomly generated |
| VEK | Encrypts vault data | Randomly generated |
| Profile KEK | Protects IMK for an authentication profile | Generated per profile |
| DEK | Optional independent data encryption key | As required |

The IMK shall never be derived directly from a password.

The IMK and VEK shall be generated using the operating system's cryptographically secure random number generator.

## 3.3 Initial Key Generation

During vault initialization:

1. Generate a random IMK.
2. Generate a random VEK.
3. Generate appropriate salts and nonces.
4. Derive Master KEK from MASTERKEYS.
5. Encrypt/wrap IMK using Master KEK.
6. Wrap VEK using IMK.
7. Persist the encrypted key material.
8. Initialize the vault.

The original MASTERKEYS shall remain the ultimate recovery authority.

## 3.4 Key Rotation

Key management must support independent rotation.

Examples:

| Operation | Required action |
|---|---|
| Change master password | Rewrap IMK |
| Change session password | Replace affected profile wrapping material |
| Add profile | Create independent IMK wrapper |
| Remove profile | Revoke its wrapper |
| Change VEK | Re-encrypt vault contents |
| Change IMK | Rewrap VEK and all profile/master wrappers |

Changing a factor secret shall not require re-encryption of vault entries.

Changing IMK may require rewrapping dependent keys, but should not require re-encrypting entries if VEK remains unchanged.

## 3.5 Cryptographic Algorithms

Initial algorithm recommendations:

| Operation | Recommended algorithm |
|---|---|
| Password KDF | Argon2id |
| Key derivation | HKDF-SHA-256 |
| Authenticated encryption | XChaCha20-Poly1305 |
| Alternative AEAD | AES-256-GCM |
| Random generation | OS CSPRNG |
| Key zeroization | Zeroize mechanisms |

Algorithm identifiers, parameters and format versions must be persisted.

The implementation must use maintained Rust cryptographic libraries and must not implement cryptographic primitives manually.

---

# 4. Authentication Architecture

## 4.1 Authentication Model

Authentication consists of two levels.

**Level 1: MASTERKEYS**

Used for:

- Initial vault initialization.
- Initial vault unlocking.
- Recovery.
- Re-establishing or repairing authentication configuration.

**Level 2: Session Authentication Profiles**

Used for:

- Temporary vault locking.
- Temporary vault unlocking.
- Routine daemon operation.

MASTERKEYS and session profiles must independently recover the same IMK.

## 4.2 Authentication Logic

The overall authentication model is:

```text
                    Vault Unlock
                         |
             +-----------+-----------+
             |           |           |
             v           v           v
          Profile 1   Profile 2   Profile 3
             OR          OR          OR
             |           |           |
             v           v           v
          Password   Password    Fingerprint
                       AND
                    Fingerprint
```

Multiple profiles use OR logic.

Multiple functional factors within one profile use AND logic by default.

The profile configuration may eventually support configurable threshold policies such as 2-of-3, but the initial implementation shall support:

- Single-factor profiles.
- All-functional-factors-required profiles.

## 4.3 Independent Profile Key Wrapping

Every profile shall independently protect the same IMK.

For each profile:

1. Generate a random Profile KEK.
2. Create the required factor-protection material.
3. Protect the Profile KEK using the configured authentication factors.
4. Use the recovered Profile KEK to unwrap IMK.
5. Validate successful IMK recovery through authenticated decryption.

Every profile must have independent cryptographic wrapping material.

Adding, modifying, disabling or removing one profile must not affect other profiles.

## 4.4 Multi-Factor Profile Construction

A profile references an ordered list of vault-level factor entities. A profile
containing multiple functional factors must require all of them. Non-functional
factors contribute no share and are not required at unlock.

For example, with a password factor and a future hardware-backed fingerprint
factor:

```text
Profile 2:

    Password factor
        |
        v
    Password-derived key
        |
        v
    Recover authentication share 1

    Fingerprint factor
        |
        v
    Hardware/OS-protected key
        |
        v
    Recover authentication share 2

    Share 1 + Share 2
        |
        v
    Recover Profile KEK
        |
        v
    Unwrap IMK
```

Until a provider is functional, the corresponding factor is persisted with
metadata only, does not participate in secret sharing, and is skipped during
unlock. A profile with only non-functional factors is invalid.

The implementation should use an established secret-sharing mechanism for combining factor-protected key shares.

A vetted n-of-n construction is appropriate for the initial AND model.

Do not implement an ad hoc XOR or key-combination scheme without a reviewed cryptographic construction.

Authentication providers shall expose a common interface for obtaining and protecting their respective factor contributions.

## 4.5 Password Provider

Password authentication shall:

- Prompt securely for passwords.
- Derive keys using Argon2id.
- Use independent salts and parameters.
- Never persist plaintext passwords.
- Store an authenticated verifier encrypted under the password-derived key.
- Zeroize temporary password buffers.
- Support factor secret changes without vault re-encryption by rewrapping the
  affected profile shares.

Password factors support two retention modes:

- `retained`: the daemon may cache the derived factor key in memory while the
  vault is unlocked.
- `session`: the factor key is never cached; the password is required whenever
  the factor is used.

## 4.6 File Provider

A file factor derives its key from the bytes of a user-selected file using
Argon2id with an independent salt. The file content is never persisted. The
factor stores only its salt, KDF parameters, and an authenticated verifier.

## 4.7 Fingerprint Provider

Fingerprint authentication shall integrate with supported OS or hardware authentication mechanisms.

Fingerprint data shall never be used directly as encryption key material.

The provider should authorize access to a hardware-protected secret or key share.

Fingerprint factors are persisted as non-functional metadata until a real
provider is implemented.

## 4.8 Bluetooth Provider

Bluetooth proximity shall be combined with cryptographic device authentication.

Requirements:

- Device pairing.
- Device identity validation.
- Challenge-response.
- Replay protection.
- Authentication timeout.
- Device revocation.

Bluetooth presence alone shall not constitute authentication.

Bluetooth factors are persisted as non-functional metadata until a real
provider is implemented.

## 4.9 Authentication Provider Interface

All authentication mechanisms shall implement a common abstraction.

Conceptually:

```rust
trait AuthProvider {
    fn provider_type(&self) -> ProviderType;

    async fn enroll(
        &self,
        context: &EnrollmentContext,
    ) -> Result<ProviderEnrollment>;

    async fn authenticate(
        &self,
        context: &AuthenticationContext,
    ) -> Result<AuthenticationResult>;

    async fn revoke(
        &self,
        credential: &ProviderCredential,
    ) -> Result<()>;
}
```

This is an architectural interface, not a final Rust API contract.

Provider implementations must be selected and validated against current maintained crate APIs before implementation.

---

# 5. Profile Management

## 5.1 Profile Structure

A profile should contain:

```text
AuthenticationProfile
    |
    +-- Profile ID (system-generated, internal)
    +-- Profile Identifier (user-supplied, unique)
    +-- Name
    +-- Description
    +-- Enabled
    +-- Factor IDs (ordered references)
    |    |
    |    +-- Factor ID 1
    |    +-- Factor ID N
    |
    +-- Wrapped Factor Shares
    |    |
    |    +-- Factor ID -> Wrapped Share (functional factors only)
    |
    +-- Wrapped Profile KEK
    +-- Wrapped IMK
    +-- Nonces
    +-- Authentication Tags
    +-- Format Version
```

The `Profile ID` is internal and is bound into the profile's associated data.
The `Profile Identifier` is a user-supplied label that is unique within the
vault and is the primary human-facing way to locate a profile exactly. Changing
the identifier does not change the internal id or any wrapped key material.

Actual stored fields shall depend on the authentication provider.

No plaintext passwords or raw biometric data shall be stored.

### Factor Entity

Factors are stored as vault-level entities, independently of profiles. A factor
has an internal id, a user-supplied identifier, a name, a description, a kind,
and, only when functional, a `FactorProtection`.

| Kind | Functional initially | Key material |
|---|---|---|
| `password` | yes | salt, KDF parameters, authenticated verifier |
| `file` | yes | salt, KDF parameters, authenticated verifier |
| `bluetooth` | no | none (provider pending) |
| `fingerprint` | no | none (provider pending) |

Password factors also carry a retention mode:

- `retained`: the derived factor key may be cached in daemon memory while the
  vault is unlocked.
- `session`: the factor key is never cached.

The factor verifier is a random check value wrapped with the factor-derived key
under associated data binding the vault id and factor id. Successful verifier
unwrapping proves that the supplied password or file content produced the
correct factor key before any profile share is touched.

Profiles reference factor ids and store one wrapped profile-KEK share per
functional factor. `n` functional factors split the profile KEK into `n` shares,
and every share is required (AND). Non-functional factors are persisted in the
profile reference list but are skipped during unlock and are never treated as
authentication. A profile with no functional factor is invalid and shall be
rejected at creation and load time.

Deleting a factor that is referenced by any profile is rejected. Changing a
factor's secret rewraps every affected profile share with the new factor key;
changing only its identifier, name, description, or retention mode does not
alter any wrapped key material.

## 5.2 Factor Lifecycle

Supported operations:

- Add factor.
- Edit factor metadata.
- Change factor secret.
- Delete factor.
- List factors.
- Locate a factor by system id or user-supplied identifier.

Add shall validate the identifier like an entry identifier and enforce
uniqueness within the vault. Password and file factors require a non-empty
secret at creation. Bluetooth and fingerprint factors require no secret and are
marked non-functional.

Delete shall reject factors referenced by any profile.

## 5.3 Profile Lifecycle

Supported operations:

- Create profile.
- Load profile.
- Locate profile by system id or user-supplied identifier.
- Enable profile.
- Disable profile.
- Delete profile.
- Revoke profile.
- Edit a referenced factor to change authentication material.

Create shall validate that the user-supplied identifier is non-empty, free of
control characters, and unique within the vault. Create shall require an
ordered list of existing factor identifiers, at least one functional factor, and
a credential (or cached retained factor key) for every functional factor.

## 5.4 Profile Unlock Window

A profile may carry `unlock_window_secs`, a non-negative duration `T`. The
effective vault unlock window is the maximum `T` over enabled profiles that
reference at least one functional factor. A value of zero disables the window.

The daemon queries operating-system screen idle time before accepting a
MASTERKEY unlock. On Linux/X11 this uses the XScreenSaver extension through
`x11rb`; platforms or sessions where idle time is unavailable return `None`.
The policy is:

```text
if no enabled usable profile:
    MASTERKEY allowed
else if idle is unknown:
    MASTERKEY allowed
else if idle < effective window:
    MASTERKEY denied; enabled profiles only
else:
    MASTERKEY allowed
```

The policy is evaluated in the daemon. Clients only display the resulting
`master_unlock_allowed` status and cannot override it. Profile unlock remains
available for enabled profiles regardless of the window. Disabled profiles are
never counted and are rejected by the existing profile-unlock path.

## 5.5 Graphical Interface

The graphical client is a separate `gui` module. It uses the same blocking
IPC requests as the CLI and does not access the vault or cryptographic keys
directly. It presents:

- Vault status and lock/unlock controls.
- An unlock view containing MASTERKEY and every profile. Disabled profiles are
  rendered faded and cannot be selected. MASTERKEY is rendered faded when
  `master_unlock_allowed` is false.
- A factor management view for creating, editing metadata, changing secrets,
  and deleting factors.
- A profile management view for creating profiles from existing factors,
  collecting factor credentials, editing the unlock window, enabling,
  disabling, and deleting profiles.

`secretd unlock --gui` launches the same unlock view in a standalone window.
The standalone window hides the management tabs, preselects a profile supplied
by `--profile` or `--profile-identifier`, prefills file-factor paths supplied
by `--factor`, and closes after the daemon reports the vault unlocked. Closing
the window without unlocking reports cancellation to the CLI.

The unlock view guides credential entry instead of waiting passively for mouse
clicks:

- On first display it selects MASTERKEY when the daemon permits it, otherwise
  the first enabled profile with a functional factor, and focuses the first
  credential input.
- Selecting a profile focuses its first functional factor.
- Enter in a filled factor field moves focus to the next functional factor.
  On the final required factor it submits the profile unlock.
- Enter in the MASTERKEY field submits MASTERKEY unlock.
- File factors offer an in-process modal file selector. It lists directories
  and files, supports navigation to the parent or home directory, and fills the
  factor path when a file is chosen. Choosing a file then advances to the next
  factor or submits when complete.
- If submission is attempted with missing credentials, focus moves to the
  first factor that still needs input.

The GUI must never log or persist plaintext factor secrets.

### Unlock GUI selection

`unlock` selects the standalone GUI or terminal prompting using a user
configuration value:

- `always` (default): use the GUI when a graphical session is available, even
  when standard input is a terminal.
- `auto`: use the GUI only with `--gui` or when standard input is not a
  terminal.
- `never`: never use the GUI automatically; `--gui` still forces it.

The value is read from `$SECRETD_CONFIG`, otherwise
`$XDG_CONFIG_HOME/secretd/config`, otherwise
`$HOME/.config/secretd/config`. The file uses simple `key = value` lines;
`unlock_gui` is the only key. The `SECRETD_UNLOCK_GUI` environment variable
overrides the file. If the GUI is selected but no graphical session is
available, `unlock` falls back to terminal prompting when standard input is a
terminal; otherwise it fails explicitly.

Both the general GUI and the standalone unlock view are presented as
borderless, translucent, centered overlay windows. On X11 the viewport uses
override-redirect and dialog window type so tiling window managers such as
StumpWM cannot re-tile or reposition the window; a best-effort X11 helper
assigns keyboard focus to the unmanaged window. On compositing desktops the
alpha channel blends the overlay with the desktop; without a compositor the
window remains opaque.

## 5.6 Profile Independence

Every profile shall be independently recoverable and revocable.

Example:

```text
IMK
 |
 +-- Master Recovery Wrapper
 |
 +-- Profile 1 Wrapper
 |
 +-- Profile 2 Wrapper
 |
 +-- Profile 3 Wrapper
 |
 +-- Profile 4 Wrapper
```

Deleting Profile 3 must not invalidate Profiles 1, 2 or 4.

Deleting a profile must invalidate its stored wrapper and associated credentials.

Before deleting or replacing authentication material, the daemon must verify that another valid recovery path exists.

The final recovery wrapper must never be removed accidentally.

## 5.5 Profile Persistence

Profiles may be stored:

- Inside the encrypted vault file.
- In a separate encrypted authentication configuration file.

The initial implementation should prefer a unified encrypted vault container to simplify atomic updates and backup consistency.

If a separate profile file is introduced later, it must have authenticated binding to the vault identity and version.

---

# 6. Vault Architecture

## 6.1 Entry Model

The vault shall store arbitrary secret entries.

Conceptual structure:

```text
Vault
 |
 +-- Entry 1
 |     |
 |     +-- ID (system-generated, internal)
 |     +-- Identifier (user-supplied, unique)
 |     +-- Title
 |     +-- Username
 |     +-- Password
 |     +-- URL
 |     +-- Notes
 |     +-- Custom Attributes (key-value)
 |     +-- Created
 |     +-- Modified
 |
 +-- Entry 2
 |
 +-- Entry N
```

The `ID` is an internal, randomly generated value used for cryptographic
associated data and storage. The `Identifier` is a user-supplied label that is
unique within the vault and is the primary human-facing way to locate an entry
exactly.

The schema shall remain extensible.

A generic attribute representation should support:

```rust
HashMap<String, SecretValue>
```

The exact serialization format must support versioning and validation.

Adding the user-supplied identifier changed the serialized entry layout. The
container format version is now 5, which stores first-class factor entities and
profiles that reference factor ids. Backward compatibility with earlier vault
formats is intentionally not provided: a vault written by an earlier format
version is rejected with `unsupported vault format version`. The format version
is bound to the schema so future changes can be introduced explicitly.

## 6.2 Entry Operations

The Vault Manager shall support:

- Create.
- Read.
- Update.
- Delete.
- Search.
- List.
- Import.
- Export through explicitly authorized operations.

All modifications shall occur through the Vault Manager.

Read, update and delete operations shall accept either the internal system id or
the user-supplied identifier. Identifier-based operations locate the entry
exactly and shall fail when no entry carries that identifier.

Create and update shall validate that the identifier is non-empty, free of
control characters, and unique within the vault. Changing an identifier shall
not re-encrypt other entries.

## 6.3 Entry Encryption

Initially, the VEK may encrypt each entry independently.

Each entry shall use:

- Unique random nonce.
- Authenticated encryption.
- Appropriate associated data.
- Entry identity and format version.

Entry names, usernames, passwords, notes and custom attributes should be encrypted.

Avoid exposing sensitive metadata through the persistent file format.

## 6.4 Searching

Search operations shall be performed against decrypted in-memory entries while the vault is unlocked.

The initial implementation shall not maintain a plaintext search index on disk.

Search shall support:

- Free-text matching across the identifier, title, username, URL, notes,
  attribute keys and attribute values.
- Exact matching by user-supplied identifier.
- Structured matching by attribute key, optionally narrowed by an attribute
  value substring.

When several filters are supplied they are combined with AND semantics.
Identifier matches are exact; text and attribute-value matches are
case-insensitive substrings.

Encrypted search indexes may be considered in a later phase if required.

---

# 7. Persistent Storage Architecture

## 7.1 Vault File

The vault shall use a versioned binary or structured container format.

Conceptual layout:

```text
Vault File
 |
 +-- Header
 |     |
 |     +-- Magic
 |     +-- Format Version
 |     +-- Vault ID
 |     +-- Algorithm Identifiers
 |
 +-- Key Material
 |     |
 |     +-- Wrapped IMK (Master)
 |     +-- Wrapped VEK
 |
 +-- Authentication Profiles
 |     |
 |     +-- Profile 1
 |     +-- Profile 2
 |     +-- Profile N
 |
 +-- Encrypted Vault Payload
       |
       +-- Encrypted Entries
       +-- Vault Metadata
```

The header shall contain only the minimum information necessary to identify and unlock the vault.

All security-sensitive metadata shall be authenticated.

## 7.2 Persistence Operations

Implement:

- Create vault.
- Load vault.
- Save vault.
- Update vault.
- Backup vault.
- Restore vault.
- Validate vault integrity.

## 7.3 Atomic Updates

Vault updates must use atomic replacement.

The expected process:

1. Serialize updated state.
2. Encrypt the updated payload.
3. Write to a temporary file.
4. Flush data to storage.
5. Synchronize as appropriate.
6. Atomically replace the original file.
7. Synchronize the parent directory where supported.

Corrupt or incomplete updates must not destroy the previous valid vault.

Concurrent writers shall be prevented through daemon-level ownership and appropriate file locking.

## 7.4 Backup

Backups shall preserve:

- Vault encryption material.
- Master recovery wrapper.
- Session authentication profiles, when selected.
- Encrypted entries.
- Required cryptographic metadata.

Backup operations shall never create plaintext intermediate files.

---

# 8. Daemon and Session Architecture

## 8.1 Daemon Responsibilities

The daemon owns:

- Vault lifecycle.
- Cryptographic key lifecycle.
- Authentication profiles.
- In-memory entries.
- Client connections.
- Session expiration.
- Locking and unlocking.

Only one authoritative daemon instance should manage a given vault.

## 8.2 State Model

The daemon and vault states shall be modeled separately.

Daemon states:

```text
Stopped
   |
   v
Starting
   |
   v
Running
   |
   v
Stopping
   |
   v
Stopped
```

Vault states:

```text
NotLoaded
    |
    v
Locked
    |
    v
Unlocking
    |
    v
Unlocked
    |
    v
Locking
    |
    v
Locked
```

The daemon may remain running while its vault is locked.

## 8.3 Session State

Session state should separately track:

- Current vault state.
- Active authentication operations.
- Last activity.
- Session expiration.
- Current client connections.
- Pending profile changes.

Authentication success does not automatically imply unlimited access to every client.

Client authorization must be handled independently.

## 8.4 Unlock Workflow

Initial unlock:

```mermaid
sequenceDiagram
    participant User
    participant CLI
    participant Daemon
    participant Auth
    participant KM
    participant Vault

    User->>CLI: MASTERKEYS
    CLI->>Daemon: Unlock request
    Daemon->>Auth: Authenticate
    Auth->>KM: Provide key material
    KM->>KM: Recover IMK
    KM->>KM: Unwrap VEK
    KM->>Vault: Unlock vault
    Vault-->>Daemon: Ready
    Daemon-->>CLI: Success
```

Session unlock:

```mermaid
sequenceDiagram
    participant User
    participant CLI
    participant Daemon
    participant Auth
    participant KM

    User->>CLI: Profile credentials
    CLI->>Daemon: Profile unlock request
    Daemon->>Auth: Authenticate profile
    Auth->>KM: Recover profile key material
    KM->>KM: Recover IMK
    KM->>KM: Unwrap VEK
    KM-->>Daemon: Unlock successful
    Daemon-->>CLI: Success
```

## 8.5 Lock Workflow

When locking:

1. Reject or complete pending vault operations.
2. Prevent new secret retrieval operations.
3. Clear sensitive decrypted entry data.
4. Zeroize VEK.
5. Zeroize IMK and temporary KEKs.
6. Clear cached authentication material.
7. Retain persistent authentication profile records.
8. Transition to Locked.

Authentication profiles must remain usable after locking.

---

# 9. Memory Security

## 9.1 General Requirements

Memory protection is mandatory for all cryptographic and secret-handling components.

Use Rust libraries and operating-system facilities to minimize secret exposure.

Recommended facilities include:

- `zeroize`
- `secrecy`
- `mlock` / `mlock2` where appropriate
- Secure memory allocation where justified

Exact dependencies shall be validated during implementation.

## 9.2 Secret Lifecycle

Sensitive data shall have explicit lifetimes.

Examples:

| Data | Required handling |
|---|---|
| User password | Zeroize immediately after derivation |
| MASTERKEYS | Zeroize after authentication |
| Master KEK | Zeroize after wrapping/unwrapping |
| IMK | Retain only while unlocked |
| VEK | Retain only while unlocked |
| Profile KEK | Zeroize after operation |
| Decrypted entries | Clear on lock and after use where practical |
| Temporary encryption buffers | Zeroize after operation |

The implementation must account for copies created by serialization, asynchronous operations and library internals.

## 9.3 Operating-System Protections

Where supported:

- Disable core dumps.
- Restrict process inspection.
- Restrict memory swapping.
- Use locked memory.
- Avoid unnecessary memory duplication.
- Avoid secret-bearing debug output.

Memory protection must fail safely and report when requested protections cannot be applied.

It must not be represented as absolute protection against root access, kernel compromise or physical memory attacks.

---

# 10. IPC Architecture

## 10.1 Communication

Clients communicate through a Unix domain socket.

Default location:

```text
/run/user/<uid>/secretd.sock
```

Socket location shall be configurable.

## 10.2 IPC Security

Implement:

- Owner-restricted socket permissions.
- Peer credential verification.
- Request validation.
- Protocol versioning.
- Message size limits.
- Authentication and authorization.
- Safe error reporting.
- Connection limits.

Do not assume that possession of the socket path alone establishes authorization.

## 10.3 Protocol

The IPC protocol shall use a versioned request/response model.

Conceptually:

```rust
struct Request {
    version: u16,
    request_id: String,
    command: Command,
}

struct Response {
    version: u16,
    request_id: String,
    result: Result<ResponseData, Error>,
}
```

The actual serialization format shall be selected after evaluating current Rust library support.

The protocol shall support:

- Unlock.
- Lock.
- Add entry.
- Get entry.
- Edit entry.
- Delete entry.
- Search entries.
- List entries.
- Add profile.
- Delete profile.
- Enable profile.
- Disable profile.
- List profiles.
- Save.
- Backup.
- Restore.
- Daemon status.

Secrets must never appear in request identifiers, logs or diagnostic messages.

## 10.4 Client Authorization

The daemon must distinguish:

- Client identity.
- Client authentication.
- Client authorization.
- Vault unlock state.

An unlocked vault must not automatically grant unrestricted access to every connected client.

Authorization policy should be extensible for future per-client permissions.

---

# 11. CLI Architecture

The initial binary shall be a single executable named `secretd`.

Proposed command structure:

```text
secretd
 |
 +-- init
 |
 +-- server
 |     +-- start
 |     +-- stop
 |     +-- status
 |
 +-- unlock
 |
 +-- lock
 |
 +-- vault
 |     +-- load
 |     +-- save
 |     +-- backup
 |     +-- restore
 |
 +-- entry
 |     +-- add
 |     +-- get
 |     +-- edit
 |     +-- delete
 |     +-- search
 |     +-- list
 |
 +-- profile
       +-- add
       +-- edit
       +-- delete
       +-- enable
       +-- disable
       +-- list
```

Interactive password input shall be supported.

Passwords must not be supplied through command-line arguments because they may be exposed through process listings and shell history.

For `unlock`, the CLI shall also support the standalone graphical unlock view:

- `--gui` forces the graphical view.
- With `unlock_gui = "always"` (default), a graphical session selects the GUI even when standard input is a terminal.
- With `unlock_gui = "auto"`, terminal prompting is used when standard input is a terminal and no `--gui` is supplied.
- With `unlock_gui = "never"`, only `--gui` selects the graphical view.
- When automatic GUI use is selected but no graphical session is available, terminal prompting is used if standard input is a terminal.
- The graphical view is implemented in-process with the compiled GUI backend; no external helper program is executed.
- The view masks password input and keeps secrets in zeroizing memory until the IPC request is built.
- If GUI prompting is requested and no graphical session or GUI backend is available, the CLI fails explicitly instead of reading a secret from a non-terminal.

---

# 12. Rust Module Architecture

Proposed project structure:

```text
secretd/
|
+-- Cargo.toml
|
+-- src/
|   |
|   +-- main.rs
|   +-- lib.rs
|   |
|   +-- daemon/
|   |   +-- mod.rs
|   |   +-- server.rs
|   |   +-- state.rs
|   |   +-- session.rs
|   |
|   +-- ipc/
|   |   +-- mod.rs
|   |   +-- protocol.rs
|   |   +-- client.rs
|   |   +-- server.rs
|   |
|   +-- crypto/
|   |   +-- mod.rs
|   |   +-- kdf.rs
|   |   +-- keys.rs
|   |   +-- encryption.rs
|   |   +-- key_wrapping.rs
|   |   +-- secret_sharing.rs
|   |
|   +-- vault/
|   |   +-- mod.rs
|   |   +-- store.rs
|   |   +-- entry.rs
|   |   +-- persistence.rs
|   |   +-- format.rs
|   |
|   +-- auth/
|   |   +-- mod.rs
|   |   +-- manager.rs
|   |   +-- profile.rs
|   |   +-- master.rs
|   |   |
|   |   +-- providers/
|   |       +-- mod.rs
|   |       +-- password.rs
|   |       +-- fingerprint.rs
|   |       +-- bluetooth.rs
|   |       +-- hardware.rs
|   |
|   +-- cli/
|       +-- mod.rs
|       +-- commands.rs
|
+-- tests/
    |
    +-- crypto/
    +-- vault/
    +-- auth/
    +-- ipc/
    +-- integration/
    +-- security/
```

## 12.1 Module Responsibilities

| Module | Responsibility |
|---|---|
| `daemon` | Process lifecycle and state |
| `ipc` | Socket communication and protocol |
| `crypto` | All cryptographic operations |
| `vault` | Entries and persistent vault |
| `auth` | Authentication profiles and providers |
| `cli` | User-facing command interface |

## 12.2 Dependency Direction

The intended dependency direction is:

```text
CLI
 |
 v
IPC Client
 |
 v
Daemon
 |
 +------> Authentication
 |
 +------> Vault
 |
 +------> Key Manager
                |
                v
           Crypto Engine
```

Authentication providers may use the cryptographic subsystem through defined interfaces.

The cryptographic subsystem must not depend on the CLI, daemon or vault implementation.

Avoid circular module dependencies.

---

# 13. Error Handling and Reliability

Use structured error types.

Errors should distinguish:

- Authentication failure.
- Incorrect password.
- Invalid profile.
- Unsupported authentication provider.
- Vault corruption.
- Invalid encryption metadata.
- Decryption failure.
- IPC failure.
- Storage failure.
- Permission failure.
- Locking failure.

Do not expose sensitive cryptographic information through user-facing errors.

Avoid distinguishing incorrect passwords from corrupted wrapped-key authentication data where doing so would create an authentication oracle.

All persistence operations must be recoverable from interruption wherever practical.

---

# 14. Security Requirements

The implementation must be evaluated against the following threats:

| Threat | Mitigation |
|---|---|
| Offline vault theft | Strong KDF and authenticated encryption |
| Vault modification | AEAD integrity protection |
| Password guessing | Argon2id and retry protection |
| Profile theft | Independent protected key wrapping |
| Profile revocation | Invalidate corresponding wrapper |
| Bluetooth impersonation | Cryptographic challenge-response |
| Memory exposure | Zeroization and memory protection |
| Unauthorized local clients | Peer credentials and authorization |
| Vault corruption | Atomic persistence and backups |
| Replay attacks | Nonces and challenge-response |
| Malicious IPC requests | Validation and size limits |
| Profile configuration tampering | Authenticated profile metadata |

Security testing must include:

- Wrong password.
- Invalid authentication factor.
- Corrupt wrapped IMK.
- Corrupt vault payload.
- Invalid nonce.
- Deleted authentication profile.
- Disabled authentication profile.
- Concurrent client operations.
- Interrupted persistence.
- Daemon termination during writes.
- Lock during active requests.
- Authentication provider failure.

---

# 15. Important Architectural Invariants

These invariants are mandatory and must be preserved throughout implementation.

**Invariant 1 — IMK identity**

Every valid authentication profile must recover exactly the same IMK.

**Invariant 2 — Independent profiles**

Every profile must be independently capable of recovering IMK according to its authentication policy.

**Invariant 3 — Profile isolation**

Changing or revoking one profile must not invalidate another profile.

**Invariant 4 — Master recovery**

MASTERKEYS must remain an independent recovery path.

**Invariant 5 — No unnecessary re-encryption**

Changing profile credentials must not require re-encrypting vault entries.

**Invariant 6 — Key hierarchy**

IMK protects VEK; VEK protects vault entries.

**Invariant 7 — Authentication separation**

Authentication providers must not implement vault encryption.

**Invariant 8 — Memory security**

Plaintext passwords, intermediate keys and decrypted secrets must have minimized lifetimes and be zeroized when no longer needed.

**Invariant 9 — Locked state**

When the vault is locked, usable vault encryption keys must not remain available to ordinary vault operations.

**Invariant 10 — Persistent security**

Vault and profile persistence must preserve confidentiality and integrity across daemon restarts.

**Invariant 11 — Profile deletion safety**

The daemon must prevent accidental removal of the final usable recovery mechanism.

**Invariant 12 — Compatibility**

Changes to storage formats and cryptographic algorithms must be versioned and explicitly migrated.

---

# 16. Implementation Roadmap

Implementation shall proceed incrementally.

Security-critical components must be independently testable before integration.

## Phase 1 — Project Foundation

- Inspect existing secretd repository.
- Preserve reusable Rust infrastructure.
- Establish module architecture.
- Establish dependency policy.
- Define core data structures.
- Define error handling.

Deliverable: Compilable architectural foundation.

## Phase 2 — Cryptographic Foundation

- Implement secure random key generation.
- Implement Argon2id integration.
- Implement HKDF.
- Implement authenticated encryption.
- Implement key wrapping.
- Implement zeroization.
- Implement key hierarchy.

Deliverable: Tested cryptographic subsystem.

## Phase 3 — Vault and Persistence

- Implement vault initialization.
- Implement encrypted vault format.
- Implement entry encryption.
- Implement entry management.
- Implement persistence.
- Implement atomic updates.
- Implement backup and restoration.

Deliverable: Functional encrypted vault.

## Phase 4 — MASTERKEYS

- Implement initial MASTERKEYS authentication.
- Implement Master KEK.
- Implement IMK protection.
- Implement VEK recovery.
- Implement vault recovery.

Deliverable: Vault independently protected by MASTERKEYS.

## Phase 5 — Password Authentication Profiles

- Implement profile structure.
- Implement profile KEK.
- Implement independent IMK wrapping.
- Implement password provider.
- Implement multiple profiles.
- Implement AND/OR authentication.
- Implement profile persistence.

Deliverable: Multiple independently usable password profiles.

## Phase 6 — Profile Management

- Add profiles.
- Delete profiles.
- Enable/disable profiles.
- Edit factor metadata.
- Replace factor secrets.
- Revoke profiles.
- Validate profile independence.

Deliverable: Complete profile lifecycle.

## Phase 7 — Daemon and IPC

- Implement daemon state machine.
- Implement session locking.
- Implement unlocking.
- Implement inactivity timeout.
- Implement Unix domain socket.
- Implement peer authentication.
- Implement client authorization.
- Implement CLI operations.

Deliverable: Fully operational daemon.

## Phase 8 — Additional Authentication Providers

- Fingerprint integration.
- Hardware authentication.
- FIDO2 integration.
- TPM integration.
- Bluetooth authentication.

Deliverable: Pluggable authentication providers.

## Phase 9 — Security Hardening

- Memory protection.
- Authentication retry controls.
- Concurrency testing.
- Persistence failure testing.
- Recovery testing.
- Cryptographic test vectors.
- Security review.
- Dependency audit.

Deliverable: Security-hardened implementation.

---

# 17. Testing Strategy

Testing shall be performed at four levels.

## 17.1 Unit Tests

Test individual:

- Cryptographic functions.
- Key derivation.
- Key wrapping.
- Encryption/decryption.
- Secret sharing.
- Profile operations.
- Vault entry operations.
- Serialization.

## 17.2 Integration Tests

Test:

- Initial vault creation.
- MASTERKEYS unlocking.
- Session profile unlocking.
- Multiple independent profiles.
- Profile addition and removal.
- Vault persistence.
- Backup and restore.
- Lock and unlock cycles.

## 17.3 Security Tests

Test:

- Authentication bypass.
- Profile isolation.
- Key recovery.
- Invalid ciphertext.
- Tampered metadata.
- Memory cleanup where testable.
- IPC authorization.
- Concurrent access.
- Failure recovery.

## 17.4 End-to-End Tests

Simulate complete daemon lifecycles:

```text
Initialize vault
      |
      v
Unlock using MASTERKEYS
      |
      v
Create authentication profiles
      |
      v
Store entries
      |
      v
Persist vault
      |
      v
Lock daemon vault
      |
      v
Unlock using Profile 1
      |
      v
Retrieve entries
      |
      v
Lock daemon vault
      |
      v
Unlock using Profile 2
      |
      v
Retrieve same entries
```

The same IMK and vault contents must remain accessible throughout these operations.

---

# 18. Dependency and Technology Policy

The implementation shall use maintained Rust libraries.

The initial implementation selects: `tokio`, `clap`, `serde`, `bincode` 1.3,
`argon2` 0.5, `chacha20poly1305` 0.10, `hkdf` 0.12, `sha2` 0.10, `zeroize` 1,
`thiserror` 2, `rand` 0.8, `rpassword` 7, `libc` 0.2, and `eframe`/`egui` 0.38.
Later phases may add a reviewed secret-sharing crate and a file-locking crate.

`eframe`/`egui` provides the in-process standalone unlock view for `unlock`.
It is compiled into the binary; no external dialog helper process is executed.

Potential initial dependencies:

| Purpose | Candidate |
|---|---|
| Async runtime | Tokio |
| CLI | Clap |
| Serialization | Serde |
| Binary serialization | Postcard or another reviewed format |
| Password KDF | Argon2 |
| AEAD | Chacha20Poly1305 |
| Key derivation | HKDF |
| Random generation | Rand / OS CSPRNG integration |
| Zeroization | Zeroize |
| Secret wrappers | Secrecy |
| Password input | Rpassword or equivalent |
| GUI unlock view | eframe / egui |
| Unix socket | Tokio UnixStream / UnixListener |
| Error handling | Thiserror |

These are candidates, not mandatory dependency selections.

Before introducing a dependency:

1. Verify its current maintenance status.
2. Check its latest stable release.
3. Review its documentation.
4. Check its security advisories.
5. Verify compatibility with the project's Rust toolchain.
6. Prefer established cryptographic implementations.

Avoid unnecessary dependencies and avoid implementing cryptographic primitives manually.

---

# 19. Future Extensions

The architecture should accommodate:

- Multiple independent vaults.
- Multiple client applications.
- Client-specific access policies.
- Secret sharing.
- Hardware-backed key storage.
- FIDO2 security keys.
- TPM-based authentication.
- Biometric authentication.
- Bluetooth device authentication.
- Encrypted secret synchronization.
- Encrypted remote backup.
- Secret access auditing without logging secret values.
- Optional FUSE integration in a separate component.

These extensions must not compromise the core key hierarchy.

---

# 20. Definition of Completion

The initial production-capable implementation shall satisfy the following:

1. Vault can be initialized using MASTERKEYS.
2. IMK and VEK are independently generated.
3. Vault entries are encrypted and persist across daemon restarts.
4. Vault can be recovered using MASTERKEYS.
5. Multiple independent authentication profiles can be created.
6. Each profile can independently recover the same IMK.
7. Multiple factors can be combined within one profile.
8. Profiles can be dynamically added, modified and removed.
9. Removing one profile does not invalidate others.
10. Changing profile credentials does not require vault entry re-encryption.
11. Daemon supports explicit and automatic locking.
12. Vault keys are zeroized when locked.
13. Clients communicate through an authenticated Unix domain socket.
14. Vault backup and restoration work correctly.
15. Security and integration tests validate the architectural invariants.

---

# 21. Final Design Principle

The central architectural idea behind secretd is:

**One encrypted vault, one stable internal key hierarchy, multiple independent authentication paths.**

MASTERKEYS provide the ultimate recovery authority.

INTERNALMASTERKEY provides the stable internal cryptographic foundation.

VEK protects the actual vault contents.

Session authentication profiles independently protect access to INTERNALMASTERKEY.

This separation ensures that everyday authentication can evolve independently without compromising the underlying vault architecture or requiring unnecessary re-encryption of stored secrets.



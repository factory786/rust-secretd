# secretd — Requirements

**Document type:** Product and system requirements
**Project:** secretd
**Status:** Target requirements. The core design is implemented; see
[`GOALS.md`](GOALS.md) for the achieved/remaining goal status.

This document defines *what* `secretd` must do. [`DESIGN.md`](DESIGN.md)
defines *how* the architecture satisfies these requirements. Do not treat the
current source tree as authoritative for requirements; this file and
`DESIGN.md` are.

## Contents

1. [Objective](#1-objective)
2. [Key Management Architecture](#2-key-management-architecture)
3. [Vault Management](#3-vault-management)
4. [Daemon Session Management](#4-daemon-session-management)
5. [Session Authentication Profiles](#5-session-authentication-profiles)
6. [Profile Persistence](#6-profile-persistence)
7. [Memory and Secret Protection](#7-memory-and-secret-protection)
8. [Locking and Expiration](#8-locking-and-expiration)
9. [Daemon Interface and Communication](#9-daemon-interface-and-communication)
10. [Security and Reliability](#10-security-and-reliability)
11. [Extensibility](#11-extensibility)

## 1. Objective

Develop a secure, reusable password and secret management daemon in Rust.

The daemon shall maintain an encrypted vault containing password entries and arbitrary key-value attributes.

The primary objective is to require strong, multi-factor MASTERKEYS only for initial vault initialization or recovery, while supporting multiple convenient, independently configurable authentication profiles for subsequent session locking and unlocking.

## 2. Key Management Architecture

Implement a hierarchical cryptographic key management system using randomly generated internal keys.

The key hierarchy shall include:

- **MASTERKEYS:** User-provided primary authentication factors used for initial vault access and recovery.
- **Master KEK:** Derived from MASTERKEYS using appropriate KDFs.
- **INTERNALMASTERKEY (IMK):** Randomly generated internal master key.
- **VEK:** Randomly generated Vault Encryption Key used to encrypt vault contents.
- **Additional KEKs/DEKs:** As required for independent key wrapping and entry encryption.

Requirements:

1. MASTERKEYS shall initially unlock the IMK.
2. IMK shall protect the VEK.
3. VEK shall encrypt and decrypt vault entries.
4. Keys shall be independently generated and appropriately derived.
5. Changing authentication methods or passwords shall not require re-encrypting vault entries.
6. Key rotation and rewrapping shall be supported.
7. All cryptographic operations shall use authenticated encryption.

## 3. Vault Management

The daemon shall support:

- Create and initialize vault.
- Load and unlock vault.
- Lock vault.
- Save and persist vault.
- Add entries.
- Delete entries.
- Edit entries.
- Retrieve entries.
- Search entries.
- Store arbitrary associated key-value attributes.

Each entry shall carry a user-supplied identifier in addition to the
system-generated internal entry id. The identifier shall:

1. Be chosen by the user and stored with the entry.
2. Be unique within the vault.
3. Be usable to locate an entry exactly for retrieval, edit and deletion.
4. Be searchable, together with entry key-value attributes, without exposing
   plaintext metadata at rest.

Search shall support free-text matching and structured matching by identifier
and by key-value attribute pairs. All search shall run against decrypted
in-memory entries while the vault is unlocked.

Vault persistence shall use an encrypted file format with versioning, integrity protection and atomic updates.

Support encrypted backup and restoration.

## 4. Daemon Session Management

A single daemon instance shall manage the vault throughout its lifetime.

On initialization:

1. Load the encrypted vault.
2. Authenticate using MASTERKEYS.
3. Recover/unlock IMK.
4. Unlock VEK.
5. Make vault operations available.

The daemon shall support temporary locking and unlocking without requiring MASTERKEYS again, using configured session authentication profiles.

## 5. Session Authentication Profiles

Support dynamically configurable authentication profiles.

Each profile shall independently provide a mechanism for recovering/unwrapping IMK.

Profiles shall support:

- Password authentication.
- Fingerprint authentication.
- Bluetooth device proximity authentication.
- Hardware-backed authentication.
- Additional pluggable authentication methods.

Authentication logic:

- Multiple profiles shall operate using OR logic.
- Multiple methods within an individual profile shall operate using AND logic by default.
- Profile configuration shall support adding and removing authentication methods.
- Profiles shall be dynamically added, edited, enabled, disabled and deleted during a daemon session.

### Factor Entities

Authentication factors shall be first-class vault entities, independent of
profiles. Each factor shall have:

- A system-generated internal id.
- A user-supplied identifier that is unique within the vault.
- A name and optional description.
- A type: `password`, `file`, `bluetooth`, or `fingerprint`.
- For password factors, a password retention mode: `retained` or `session`.

Password retention modes:

- `retained`: the daemon may cache the factor's derived key in memory while the
  vault is unlocked, so the same factor can be reused without re-prompting
  during that unlocked session.
- `session`: the factor key shall not be cached; the password shall be supplied
  whenever the factor is used.

Neither mode shall persist the password itself. A password factor shall persist
only its salt, KDF parameters, and an authenticated verifier encrypted under the
password-derived key.

A file factor shall derive its key from the bytes of a user-selected file. Only
the salt, KDF parameters, and authenticated verifier shall be persisted; the
file content shall never be stored in the vault.

Bluetooth and fingerprint factors shall be persisted and may be referenced by
profiles, but they shall be non-functional until a real provider is implemented.
They shall not be reported as functional and shall never be treated as
authentication. A profile containing only non-functional factors shall be
rejected.

Factor rules:

1. A profile shall reference an ordered list of existing factor identifiers.
2. Every referenced factor shall be unique within the profile.
3. A profile shall contain at least one functional factor.
4. All functional factors within a profile shall be required (AND).
5. Non-functional factors shall be ignored during unlock and shall not consume
   credentials.
6. Factor identifiers shall be validated like entry identifiers: non-empty,
   free of control characters, and within the configured length limit.
7. Deleting a factor referenced by any profile shall be rejected.
8. Changing a factor's secret shall rewrap the affected profile shares without
   re-encrypting vault entries. Changing a factor's identifier, name, or
   description shall not alter any wrapped key material.

Examples:

- Factor 1: password, retained.
- Factor 2: file content.
- Factor 3: fingerprint (non-functional until a provider exists).
- Profile 1: Factor 1.
- Profile 2: Factor 1 AND Factor 3 (only Factor 1 is enforced today).
- Profile 3: Factor 2 AND Factor 3.
- Profile 4: Factor 3 only (rejected because no functional factor exists).

Successful authentication through any enabled profile shall permit recovery of the IMK and subsequent vault unlocking.

### Profile Unlock Window

Each profile may define an unlock window `T` in seconds. The effective window is
the maximum `T` among enabled profiles that contain at least one functional
factor.

- When the operating system reports screen idle time less than the effective
  window, MASTERKEY unlock shall be disabled and only enabled profiles may be
  used.
- When screen idle time is greater than or equal to the effective window,
  MASTERKEY unlock shall be enabled; profiles may also remain available.
- When no enabled profile with a functional factor exists, MASTERKEY unlock
  shall always be enabled. MASTERKEY remains the final recovery path.
- Disabled profiles shall never count toward the effective window and shall
  never be usable for unlock.
- `T = 0` disables the window and leaves MASTERKEY available.
- If screen idle time cannot be determined, MASTERKEY unlock shall remain
  enabled so that the vault cannot become unrecoverable.

The daemon, not the client, shall enforce this policy.

### Graphical Interface

`secretd gui` shall provide a graphical interface that:

- Shows MASTERKEY and every enabled profile as unlock options.
- Shows disabled profiles in a faded style and prevents selecting them.
- Shows MASTERKEY as unavailable when the unlock-window policy disables it.
- Creates and manages factors, including password, file, Bluetooth and
  fingerprint kinds.
- Creates profiles from existing factors and collects the required factor
  credentials.
- Enables, disables, edits and deletes profiles, subject to the existing
  recovery-path safeguards.
- Uses the same daemon IPC protocol and validation rules as the CLI.

`secretd unlock --gui` shall open the same unlock view in a standalone
single-window client. The standalone client shall:

- Show MASTERKEY and every enabled profile, with the same policy and disabled
  styling as the management GUI.
- Preselect the profile supplied by `--profile` or `--profile-identifier`.
- Prefill file-factor paths supplied by `--factor`.
- Close and report success after the daemon confirms the vault is unlocked.
- Report cancellation or window closure as a failed unlock.

The graphical unlock views shall guide credential entry proactively:

- When opened while locked, select MASTERKEY when it is available, otherwise
  the first enabled profile with a functional factor, and focus the first
  credential input.
- Focus the first functional factor input when a profile is selected.
- Treat Enter in a filled factor input as submission of that factor: move focus
  to the next functional factor, or submit the profile unlock when the final
  required factor is filled.
- Treat Enter in the MASTERKEY input as MASTERKEY submission.
- Provide an in-process file selector for file factors. Selecting a file shall
  fill the path and move to the next functional factor, or submit when complete.
- When submission is attempted before all functional credentials are filled,
  focus the first factor that still needs input.

Biometric authentication shall use an appropriate OS or hardware-backed authentication mechanism. Raw biometric data shall never be used directly as an encryption key.

Bluetooth authentication shall require cryptographic device authentication and challenge-response rather than proximity detection alone.

### Independent Profile Key Wrapping

1. Every authentication profile shall independently protect the same INTERNALMASTERKEY (IMK) using its own independently generated or derived Key Encryption Key (KEK).

2. Each profile shall maintain separate cryptographic wrapping material, including its own salt, KDF parameters, nonce and authentication tag as applicable.

3. Successful authentication through any one enabled profile shall independently recover the original IMK without requiring authentication through other profiles.

4. Adding, modifying, replacing, disabling or deleting one profile shall not affect the cryptographic validity or functionality of other profiles.

5. Revoking a profile shall invalidate its wrapped IMK and associated authentication credentials without requiring re-encryption of the vault entries or modification of other profiles.

6. MASTERKEYS shall remain an independent recovery mechanism capable of recovering the original IMK regardless of the state or availability of session profiles.

7. All profiles shall recover exactly the same IMK. They shall not generate replacement IMKs during ordinary profile operations.

## 6. Profile Persistence

Support optional persistence of session authentication profiles.

Profiles may be stored in the vault file or a separate encrypted profile file.

Persistent profile records shall contain:

- System-generated internal profile id.
- User-supplied profile identifier and description.
- Authentication method types and their functional status.
- Authentication method configuration.
- KDF parameters and salts where applicable.
- Encrypted IMK or equivalent wrapped key material.
- Required cryptographic metadata.

Factor entities and profiles shall be persisted separately. A profile shall
store the internal ids of its referenced factors and one wrapped profile-KEK
share per functional factor. It shall not embed factor definitions.

Each factor entity shall record its type and, for functional factors, its salt,
KDF parameters, and authenticated verifier. Non-functional factors shall record
only their type and metadata.

Each profile shall carry a user-supplied identifier in addition to the
system-generated internal profile id. The identifier shall:

1. Be chosen by the user and stored with the profile.
2. Be unique within the vault.
3. Be usable to locate a profile exactly for enable, disable, delete, and
   session unlock.
4. Be validated like entry identifiers: non-empty, free of control characters,
   and within the configured length limit.

Changing a profile identifier shall not alter its wrapped key material, its
internal profile id, or any other profile. Profiles shall remain independently
recoverable and revocable.

Passwords and file contents shall never be persisted in plaintext. Functional
factors shall persist only the necessary key-derivation parameters, the
authenticated verifier, and encrypted profile key shares.

Profile persistence shall support:

- Save and load.
- Enable and disable.
- Add and remove.
- Modify and replace.
- Revocation.
- Exact lookup by user-supplied identifier.

## 7. Memory and Secret Protection

All sensitive material shall receive strict memory protection.

Requirements:

1. Never persist plaintext passwords or master passwords.
2. Minimize plaintext secret lifetime in memory.
3. Use protected memory where practical.
4. Zeroize password buffers immediately after KDF/authentication operations.
5. Zeroize temporary keys and intermediate cryptographic buffers.
6. Protect IMK and VEK while resident in memory.
7. Zeroize decrypted entries after use or when no longer required.
8. Prevent secrets from appearing in logs, error messages or debugging output.
9. Disable core dumps and minimize process-memory exposure.
10. Restrict swapping of sensitive memory where practical.

Plaintext shall exist only transiently when cryptographic operations or authorized secret access require it.

## 8. Locking and Expiration

Support explicit locking and unlocking.

Implement:

- Vault lock.
- Session lock.
- Profile-based unlock.
- Automatic inactivity locking.
- Configurable session TTL.
- Configurable authentication retry limits.
- Immediate zeroization of usable vault keys when locked.

Session profiles shall remain available for unlocking after session locking, without requiring MASTERKEYS again.

The original MASTERKEYS shall always remain the ultimate recovery mechanism.

## 9. Daemon Interface and Communication

Implement a secure Unix domain socket interface.

Support commands for:

- Initialize.
- Start daemon.
- Stop daemon.
- Unlock.
- Lock.
- Add entry.
- Edit entry.
- Delete entry.
- Get entry.
- Search entries.
- Add factor.
- Edit factor.
- Delete factor.
- List factors.
- Add profile.
- Enable profile.
- Disable profile.
- Delete profile.
- List profiles.
- Save and load vault.

Use a versioned, validated IPC protocol with appropriate client authentication and socket permissions.

### Unlock password prompting

The CLI shall support interactive password entry for `unlock`.

- Passwords shall not be supplied through command-line arguments.
- `secretd unlock --gui` shall request the standalone graphical unlock view.
- By default, when a graphical desktop session is available, `unlock` shall
  use the graphical unlock view even when standard input is a terminal.
- Users shall be able to configure automatic graphical unlock with one of:
  - `always` — use the graphical unlock view whenever a graphical session is
    available (default).
  - `auto` — use the graphical unlock view only with `--gui` or when standard
    input is not a terminal.
  - `never` — never use the graphical unlock view automatically; `--gui` still
    forces it.
- The setting shall be read from `$SECRETD_CONFIG`, otherwise
  `$XDG_CONFIG_HOME/secretd/config`, otherwise
  `$HOME/.config/secretd/config`. The `SECRETD_UNLOCK_GUI` environment variable
  shall override the file.
- When automatic GUI use is selected but no graphical session or GUI backend is
  available, the CLI shall fall back to terminal prompting when standard input
  is a terminal.
- If GUI prompting is requested or required and no graphical session or GUI
  backend is available, the CLI shall fail explicitly rather than read a secret
  from a non-terminal.
- The graphical client shall be implemented in-process and shall not invoke
  external helper programs.
- The graphical client shall mask password input and shall not write secrets to
  disk, logs, or command-line arguments.

## 10. Security and Reliability

The implementation shall include:

- Strong cryptographic randomness.
- Memory zeroization.
- Secure key derivation.
- Authenticated encryption.
- Authentication failure protection.
- Profile revocation.
- Atomic vault persistence.
- Corruption detection.
- Secure backup and restoration.
- Cryptographic algorithm agility through versioned formats.
- Automated security and cryptographic tests.

## 11. Extensibility

The architecture shall support additional authentication providers and key-management mechanisms without changing the vault encryption architecture.

The design shall permit future integration with:

- FIDO2/WebAuthn.
- TPM.
- Hardware security keys.
- Linux PAM.
- Biometric services.
- Bluetooth authenticated devices.
- Other secure authentication mechanisms.

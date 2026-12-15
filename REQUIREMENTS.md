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

### Factor Entity

Each profile shall declare an ordered list of authentication factors. Every
factor shall have a type:

- `password`
- `bluetooth`
- `fido`
- `fingerprint`

Only the password factor is functional in the initial implementation. The
`bluetooth`, `fido` and `fingerprint` types are accepted and persisted as dummy
descriptors: they carry no cryptographic material, do not authenticate, and
cannot unlock a profile. They exist so profiles can be configured with their
intended final shape and so the persistent model can evolve without another
layout change.

Factor rules:

1. A profile shall contain at least one functional (password) factor.
2. All functional factors within a profile shall be required (AND).
3. Dummy factors shall be ignored during unlock and shall never be treated as
   authentication.
4. Adding dummy factors shall not weaken the wrapped IMK or reduce the number
   of password factors required.
5. The daemon and CLI shall label dummy factors as non-functional; they shall
   not be reported as implemented authentication methods.
6. A profile containing only dummy factors shall be rejected.

Examples:

- Profile 1: Password 1.
- Profile 2: Password 2 AND Fingerprint 2 (fingerprint is dummy today; only
  the passwords are enforced).
- Profile 3: Fingerprint 1 (rejected initially because no functional factor).
- Profile 4: Password 3 AND Bluetooth proximity (Bluetooth is dummy today;
  only the passwords are enforced).

Successful authentication through any enabled profile shall permit recovery of the IMK and subsequent vault unlocking.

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

Each persisted factor shall record its type. Functional factors shall also
record their protection material; dummy factors shall record only their type
and shall have no salt, KDF parameters, or wrapped share.

Each profile shall carry a user-supplied identifier in addition to the
system-generated internal profile id. The identifier shall:

1. Be chosen by the user and stored with the profile.
2. Be unique within the vault.
3. Be usable to locate a profile exactly for enable, disable, delete,
   password change, and session unlock.
4. Be validated like entry identifiers: non-empty, free of control characters,
   and within the configured length limit.

Changing a profile identifier shall not alter its wrapped key material, its
internal profile id, or any other profile. Profiles shall remain independently
recoverable and revocable.

Passwords shall never be persisted in plaintext.

Password-based profiles shall persist only the necessary key-derivation parameters and encrypted key material.

When a password is not available from the current session, the user shall be prompted to provide it during authentication.

Hardware-backed profiles shall persist credential references and required wrapped key material, not raw biometric information.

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
- Add profile.
- Edit profile.
- Delete profile.
- List profiles.
- Save and load vault.

Use a versioned, validated IPC protocol with appropriate client authentication and socket permissions.

### Unlock password prompting

The CLI shall support interactive password entry for `unlock`.

- Passwords shall not be supplied through command-line arguments.
- By default, the CLI shall read passwords from the controlling terminal without echo.
- `secretd unlock --gui` shall request a graphical password dialog.
- When standard input is not a terminal, the CLI shall try a graphical dialog before refusing to read a secret.
- The graphical dialog shall be implemented in-process and shall not invoke external helper programs.
- The dialog shall mask password input and shall return the secret directly to the CLI process without writing it to disk, logs, or command-line arguments.
- If GUI prompting is requested or required and no graphical session or GUI backend is available, the CLI shall fail explicitly.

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

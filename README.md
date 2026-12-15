# secretd

A secure, reusable password and secret management daemon written in Rust.

`secretd` keeps an encrypted vault in memory while a daemon is unlocked and
exposes authenticated operations to local clients over a Unix domain socket.
Vault contents are protected by a stable internal key hierarchy, so everyday
unlocking can use convenient session authentication profiles without ever
re-encrypting the stored secrets.

The central design idea is:

> **One encrypted vault, one stable internal key hierarchy, multiple
> independent authentication paths.**

## Features

- **Encrypted persistent vault** — versioned file format with authenticated
  encryption, integrity protection, and atomic updates.
- **Entry identifiers and key-value attributes** — every entry carries a
  user-supplied identifier that is unique in the vault and can locate the entry
  exactly, plus arbitrary key-value attributes.
- **Flexible search** — free-text search plus structured matching by identifier
  and attribute key/value pairs, all over decrypted in-memory entries.
- **Layered key hierarchy** — MASTERKEYS → Master KEK → INTERNALMASTERKEY (IMK)
  → Vault Encryption Key (VEK) → encrypted entries.
- **Reusable authentication factors** — password, file, Bluetooth and
  fingerprint factors are vault-level entities with user-supplied unique
  identifiers. Profiles reference existing factors instead of embedding them.
- **Independent authentication profiles** — every enabled profile can recover
  the same IMK using OR logic; multiple functional factors within one profile
  use AND logic. Profiles also carry a user-supplied unique identifier for
  exact lookup during unlock and management.
- **Master-key recovery** — MASTERKEYS remain an independent recovery path.
- **Profile unlock windows** — profiles can require profile-based unlock while
  the screen has been idle for less than a configurable window, with MASTERKEY
  always available when no usable profile remains.
- **Graphical unlock and management** — `secretd gui` shows all unlock options,
  fades disabled profiles, and manages factors and profiles.
  `secretd unlock --gui` opens the same unlock view in a standalone window.
- **Proactive unlock entry** — the unlock view preselects an unlock option,
  focuses the first factor, advances with Enter, and offers a file selector for
  file factors.
- **Session lifecycle** — explicit lock/unlock, inactivity auto-lock, session
  TTL, and authentication retry limiting.
- **Secure IPC** — versioned, length-prefixed protocol over a
  permission-restricted Unix socket with peer-credential verification.
- **CLI management** — initialize, run/control the daemon, manage entries,
  factors, profiles, and vault persistence.
- **Encrypted backup and restore**.

## Architecture at a glance

```text
MASTERKEYS ──Argon2id──> Master KEK ──AEAD──> wrapped IMK
                                              IMK ──AEAD──> wrapped VEK
                                              VEK ──AEAD──> encrypted entries
Factor secret ──Argon2id──> factor key ──AEAD──> factor verifier
Each profile: random profile KEK split n-of-n across functional factors;
              profile KEK ──AEAD──> wrapped IMK
```

The system is split into independent subsystems:

| Subsystem | Responsibility |
|---|---|
| `crypto` | Key generation, KDFs, AEAD, key wrapping, secret sharing |
| `vault` | Entries, encrypted container format, persistence |
| `auth` | MASTERKEYS, factors, profiles, authentication providers |
| `daemon` | Process lifecycle, session state, locking |
| `ipc` | Unix socket transport and versioned protocol |
| `cli` | User-facing command interface |
| `gui` | Graphical unlock and factor/profile management |

Cryptographic choices: Argon2id (m=19456 KiB, t=2, p=1), HKDF-SHA-256,
XChaCha20-Poly1305, and n-of-n XOR secret sharing for multi-factor AND profiles.

## Documentation

| Document | Purpose |
|---|---|
| [`REQUIREMENTS.md`](REQUIREMENTS.md) | Authoritative product and system requirements |
| [`DESIGN.md`](DESIGN.md) | Technical architecture and design specification |
| [`GOALS.md`](GOALS.md) | Enumerated goals with achieved / remaining status |
| [`WORKFLOW.md`](WORKFLOW.md) | Development workflow: docs first, branch, commit, push |
| [`AGENTS.md`](AGENTS.md) | Development instructions and constraints |

Read `GOALS.md` first when you need to know what is already implemented; it is
the canonical record of achieved and future goals.

## Requirements

- Rust 1.95 or newer (2021 edition).
- Linux / Unix. The daemon uses Unix domain sockets and, on Linux, applies
  best-effort process hardening.
- For the graphical unlock view, a graphical session and the GUI build
  dependencies. On Debian/Ubuntu:

  ```sh
  sudo apt install pkg-config libx11-dev libxkbcommon-dev \
    libxkbcommon-x11-dev libwayland-dev libgl1-mesa-dev libegl1-mesa-dev
  ```

## Build

```sh
cargo build --release
```

Run the validation checks:

```sh
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
```

## Quick start

Initialize a vault protected by MASTERKEYS:

```sh
secretd init --vault ~/.local/share/secretd/vault.bin
```

Start the daemon in the foreground:

```sh
secretd server start --vault ~/.local/share/secretd/vault.bin
```

In another terminal, unlock and use the vault:

```sh
secretd unlock
secretd unlock --gui                              # standalone graphical unlock view
secretd gui                                       # general unlock/management GUI
secretd entry add --identifier work-mail --title mail --username alice
secretd entry get --identifier work-mail          # prints only the secret to stdout
secretd entry list
secretd entry search --identifier work-mail
secretd entry search --key env --value production

# Factors are reusable vault-level entities with unique identifiers.
secretd factor add --identifier laptop-pw --name "Laptop password" \
  --kind password --password-mode retained
secretd factor add --identifier recovery-file --name "Recovery file" \
  --kind file --file ~/recovery.key
secretd factor add --identifier phone-finger --name "Phone fingerprint" \
  --kind fingerprint
secretd factor list

# Profiles reference existing factors by identifier.
secretd profile add --identifier laptop --name laptop --factor laptop-pw \
  --unlock-window-secs 300
secretd profile add --identifier phone --name phone \
  --factor laptop-pw --factor phone-finger
secretd profile add --identifier file-profile --name file-profile \
  --factor recovery-file=~/recovery.key
secretd profile list
secretd profile edit --identifier laptop --unlock-window-secs 120
secretd lock
secretd unlock --profile-identifier laptop
secretd unlock --profile-identifier file-profile \
  --factor recovery-file=~/recovery.key
secretd factor edit --identifier laptop-pw --password
secretd profile delete --identifier phone
secretd factor delete --identifier phone-finger
secretd server stop
```

Every entry, factor and profile requires a unique `--identifier`. Retrieval,
edit and deletion can locate an entry either by its system id (printed by
`entry add`/`entry list`) or by `--identifier`. Search accepts a free-text
query plus optional `--identifier`, `--key` and `--value` filters. Profiles and
factors can likewise be managed by `--identifier` or by their system id.

A profile's `--unlock-window-secs` sets `T`. While the operating system reports
screen idle time below the largest `T` among enabled usable profiles, MASTERKEY
unlock is denied and only profiles may unlock. MASTERKEY becomes available once
the screen has been idle for that window, when no enabled profile remains, or
when idle time cannot be determined (for example on Wayland or headless
sessions). `T = 0` disables the restriction. `secretd gui` displays the current
policy, fades disabled profiles, and fades MASTERKEY when it is unavailable.

Factors support the kinds `password`, `file`, `bluetooth` and `fingerprint`.
Password factors have a retention mode:

- `retained` caches the derived factor key in daemon memory while the vault is
  unlocked, so the factor can be reused without re-prompting during that
  unlocked session.
- `session` never caches the factor key; the password is required whenever the
  factor is used.

Neither mode stores the password itself. Password and file factors store only
an Argon2id salt, KDF parameters and an authenticated verifier. File factors
derive their key from the file bytes; the file content is never stored. Use the
repeatable `--factor <factor-identifier>=<path>` option to supply file factors
during profile creation and unlock, or answer the path prompt.

Bluetooth and fingerprint factors can be created and referenced by profiles,
but they are non-functional until real providers are implemented. They are
never treated as authentication, and a profile must contain at least one
functional password or file factor.

Passwords are read from a terminal without echo and are never accepted as
command-line arguments. `secretd unlock --gui` opens the in-process standalone
unlock view; it shows MASTERKEY and every enabled profile, preselects a profile
given with `--profile` or `--profile-identifier`, and prefills file paths given
with `--factor`. It masks input, sends the unlock request over the normal IPC
protocol, and closes after the daemon reports success. No external helper
program is run.

By default, `secretd unlock` uses the graphical view whenever a graphical
desktop session is available, even when standard input is a terminal. This is
configurable with `unlock_gui` (see [Configuration](#configuration)).

The unlock view is proactive: it preselects MASTERKEY when allowed (otherwise
the first usable profile) and focuses the first credential input. Enter in a
filled factor field advances to the next factor, and Enter on the final factor
submits the unlock. File factors have a Browse button that opens an in-process
file selector; choosing a file fills the path and advances to the next factor.
If submission is attempted with missing credentials, focus moves to the first
factor that still needs input.

The standalone unlock view and the general `secretd gui` window are borderless,
translucent overlays centered on the primary monitor. On X11 they are created
as override-redirect dialog windows so tiling window managers such as StumpWM
cannot re-tile or reposition them. `entry get` writes only the requested value
to stdout; status and diagnostics go to stderr.

## Default paths

| Item | Default | Fallback |
|---|---|---|
| Socket | `$XDG_RUNTIME_DIR/secretd.sock` | `/tmp/secretd-<uid>.sock` |
| Vault | `$XDG_DATA_HOME/secretd/vault.bin` | `$HOME/.local/share/secretd/vault.bin` |

All commands accept `--socket` to override the socket path.

## Configuration

`unlock` chooses between the graphical unlock view and terminal prompting with
the `unlock_gui` setting:

| Value | Behavior |
|---|---|
| `always` | Use the graphical view when a graphical session is available, even if standard input is a terminal. **Default.** |
| `auto` | Use the graphical view only with `--gui` or when standard input is not a terminal. |
| `never` | Never use the graphical view automatically; `--gui` still forces it. |

The configuration file is read from `$SECRETD_CONFIG`, otherwise
`$XDG_CONFIG_HOME/secretd/config`, otherwise `~/.config/secretd/config`. It
uses simple `key = value` lines:

```text
# ~/.config/secretd/config
unlock_gui = "always"
```

`SECRETD_UNLOCK_GUI=always|auto|never` overrides the file. If the GUI is
selected but no graphical session is available, `unlock` falls back to terminal
prompting when standard input is a terminal; otherwise it fails explicitly.

## Security properties

- Keys are generated from the operating-system CSPRNG; IMK and VEK are never
  derived directly from passwords.
- All cryptographic operations use authenticated encryption.
- Passwords, keys, and decrypted secrets are never logged or exposed in error
  messages.
- Sensitive buffers are zeroized; usable vault keys are zeroized on lock.
- Core dumps are disabled and the process is made non-dumpable on Linux.
- The socket directory is created `0700`, the socket `0600`, and peer
  credentials are verified.
- Vault writes are atomic (temp file + fsync + rename + directory sync), and
  tampered or corrupt vault data is rejected.

## Known limitations

- Only password authentication is implemented. Fingerprint, Bluetooth,
  hardware, FIDO2, and TPM providers are planned behind the `AuthProvider`
  trait.
- Memory locking (`mlock`) is not applied; core dumps are disabled and keys are
  zeroized on lock.
- Search operates on decrypted in-memory entries while the vault is unlocked;
  there is no encrypted on-disk search index.
- There is no per-client authorization beyond peer UID verification.

See [`GOALS.md`](GOALS.md) for the complete achieved and outstanding goal list.

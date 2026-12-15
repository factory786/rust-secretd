use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use zeroize::Zeroizing;

use crate::auth::factor::{FactorCredential, FactorInput, FactorKind, FactorSummary, PasswordMode};
use crate::auth::profile::ProfileSummary;
use crate::crypto::random_bytes;
use crate::ipc::client;
use crate::ipc::protocol::{Command, Request, ResponseData, StatusInfo, UnlockMethod};
use crate::vault::entry::{EntryFilter, EntryInput, EntrySummary};
use crate::vault::store::Vault;
use crate::PROTOCOL_VERSION;

#[derive(Parser)]
#[command(
    name = "secretd",
    about = "Secure password and secret management daemon"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Create a new encrypted vault protected by MASTERKEYS.
    Init(InitArgs),
    /// Run or control the daemon.
    Server {
        #[command(subcommand)]
        command: ServerCmd,
    },
    /// Unlock the vault using MASTERKEYS or a session profile.
    Unlock(UnlockArgs),
    /// Lock the vault and zeroize usable keys.
    Lock(SocketArgs),
    /// Show daemon and vault status.
    Status(SocketArgs),
    /// Vault persistence operations.
    Vault {
        #[command(subcommand)]
        command: VaultCmd,
    },
    /// Entry operations.
    Entry {
        #[command(subcommand)]
        command: EntryCmd,
    },
    /// Authentication factor operations.
    Factor {
        #[command(subcommand)]
        command: FactorCmd,
    },
    /// Authentication profile operations.
    Profile {
        #[command(subcommand)]
        command: ProfileCmd,
    },
    /// Open the graphical unlock and factor/profile management client.
    Gui(GuiArgs),
}

#[derive(Args)]
pub struct GuiArgs {
    #[arg(long)]
    pub socket: Option<PathBuf>,
}

#[derive(Args)]
pub struct InitArgs {
    #[arg(long)]
    pub vault: Option<PathBuf>,
}

#[derive(Args, Clone)]
pub struct SocketArgs {
    #[arg(long)]
    pub socket: Option<PathBuf>,
}

#[derive(Subcommand)]
pub enum ServerCmd {
    /// Start the daemon in the foreground.
    Start {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Inactivity timeout in seconds (0 disables automatic locking).
        #[arg(long, default_value_t = 900)]
        session_ttl: u64,
    },
    /// Stop a running daemon.
    Stop(SocketArgs),
    /// Show daemon status.
    Status(SocketArgs),
}

#[derive(Args)]
pub struct UnlockArgs {
    #[arg(long)]
    pub socket: Option<PathBuf>,
    /// Unlock using a session profile instead of MASTERKEYS.
    #[arg(long)]
    pub profile: Option<String>,
    /// Unlock using a session profile located by its user-supplied identifier.
    #[arg(long = "profile-identifier")]
    pub profile_identifier: Option<String>,
    /// Use a graphical password dialog instead of the terminal.
    #[arg(long)]
    pub gui: bool,
    /// File factor path as IDENTIFIER=PATH; repeat for multiple file factors.
    #[arg(long = "factor", value_name = "IDENTIFIER=PATH")]
    pub factor: Vec<String>,
}

#[derive(Subcommand)]
pub enum VaultCmd {
    Load(SocketArgs),
    Save(SocketArgs),
    Backup {
        #[arg(long)]
        socket: Option<PathBuf>,
        path: PathBuf,
    },
    Restore {
        #[arg(long)]
        socket: Option<PathBuf>,
        path: PathBuf,
    },
}

#[derive(Subcommand)]
pub enum EntryCmd {
    Add(EntryAddArgs),
    Get(EntryGetArgs),
    Edit(EntryEditArgs),
    Delete(EntryDeleteArgs),
    Search(EntrySearchArgs),
    List(SocketArgs),
}

#[derive(Args)]
pub struct EntryAddArgs {
    #[arg(long)]
    pub socket: Option<PathBuf>,
    /// User-supplied identifier, unique within the vault.
    #[arg(long)]
    pub identifier: String,
    #[arg(long)]
    pub title: String,
    #[arg(long, default_value = "")]
    pub username: String,
    #[arg(long, default_value = "")]
    pub url: String,
    #[arg(long, default_value = "")]
    pub notes: String,
    #[arg(long = "attr", value_name = "KEY=VALUE")]
    pub attributes: Vec<String>,
}

#[derive(Args)]
pub struct EntryGetArgs {
    #[arg(long)]
    pub socket: Option<PathBuf>,
    /// System-generated entry id.
    pub id: Option<String>,
    /// Locate the entry by its user-supplied identifier.
    #[arg(long)]
    pub identifier: Option<String>,
    /// Field to print to stdout: password, username, url, notes, title, id, identifier.
    #[arg(long, default_value = "password")]
    pub field: String,
}

#[derive(Args)]
pub struct EntryEditArgs {
    #[arg(long)]
    pub socket: Option<PathBuf>,
    /// System-generated entry id.
    pub id: Option<String>,
    /// Locate the entry by its user-supplied identifier.
    #[arg(long)]
    pub identifier: Option<String>,
    /// Replace the user-supplied identifier.
    #[arg(long = "new-identifier")]
    pub new_identifier: Option<String>,
    #[arg(long)]
    pub title: String,
    #[arg(long, default_value = "")]
    pub username: String,
    #[arg(long, default_value = "")]
    pub url: String,
    #[arg(long, default_value = "")]
    pub notes: String,
    #[arg(long = "attr", value_name = "KEY=VALUE")]
    pub attributes: Vec<String>,
}

#[derive(Args)]
pub struct EntryDeleteArgs {
    #[arg(long)]
    pub socket: Option<PathBuf>,
    /// System-generated entry id.
    pub id: Option<String>,
    /// Locate the entry by its user-supplied identifier.
    #[arg(long)]
    pub identifier: Option<String>,
}

#[derive(Args)]
pub struct EntrySearchArgs {
    #[arg(long)]
    pub socket: Option<PathBuf>,
    /// Free-text query across identifier, fields, and attributes.
    pub query: Option<String>,
    /// Exact user-supplied identifier.
    #[arg(long)]
    pub identifier: Option<String>,
    /// Attribute key to match.
    #[arg(long)]
    pub key: Option<String>,
    /// Attribute value to match (case-insensitive substring).
    #[arg(long)]
    pub value: Option<String>,
}

#[derive(Subcommand)]
pub enum FactorCmd {
    Add(FactorAddArgs),
    Edit(FactorEditArgs),
    Delete(FactorRefArgs),
    List(SocketArgs),
}

#[derive(Args)]
pub struct FactorAddArgs {
    #[arg(long)]
    pub socket: Option<PathBuf>,
    /// User-supplied identifier, unique within the vault.
    #[arg(long)]
    pub identifier: String,
    #[arg(long)]
    pub name: String,
    #[arg(long, default_value = "")]
    pub description: String,
    #[arg(long, value_enum)]
    pub kind: FactorKindArg,
    /// Password retention mode (password factors only).
    #[arg(long, value_enum)]
    pub password_mode: Option<PasswordModeArg>,
    /// File whose content protects a file factor.
    #[arg(long)]
    pub file: Option<PathBuf>,
}

#[derive(Args)]
pub struct FactorEditArgs {
    #[arg(long)]
    pub socket: Option<PathBuf>,
    /// System-generated factor id.
    pub id: Option<String>,
    /// Locate the factor by its user-supplied identifier.
    #[arg(long)]
    pub identifier: Option<String>,
    /// Replace the user-supplied identifier.
    #[arg(long = "new-identifier")]
    pub new_identifier: Option<String>,
    #[arg(long)]
    pub name: Option<String>,
    #[arg(long)]
    pub description: Option<String>,
    /// Replace the password retention mode.
    #[arg(long, value_enum)]
    pub password_mode: Option<PasswordModeArg>,
    /// Change a password factor's password.
    #[arg(long)]
    pub password: bool,
    /// Current file for a file-factor secret change.
    #[arg(long)]
    pub old_file: Option<PathBuf>,
    /// New file for a file-factor secret change.
    #[arg(long)]
    pub new_file: Option<PathBuf>,
}

#[derive(Args)]
pub struct FactorRefArgs {
    #[arg(long)]
    pub socket: Option<PathBuf>,
    /// System-generated factor id.
    pub id: Option<String>,
    /// Locate the factor by its user-supplied identifier.
    #[arg(long)]
    pub identifier: Option<String>,
}

#[derive(Subcommand)]
pub enum ProfileCmd {
    Add(ProfileAddArgs),
    Edit(ProfileEditArgs),
    Delete(ProfileRefArgs),
    Enable(ProfileRefArgs),
    Disable(ProfileRefArgs),
    List(SocketArgs),
}

#[derive(Args)]
pub struct ProfileAddArgs {
    #[arg(long)]
    pub socket: Option<PathBuf>,
    /// User-supplied identifier, unique within the vault.
    #[arg(long)]
    pub identifier: String,
    #[arg(long)]
    pub name: String,
    #[arg(long, default_value = "")]
    pub description: String,
    /// Screen-idle seconds during which MASTERKEY unlock is disabled.
    #[arg(long = "unlock-window-secs", default_value_t = 0)]
    pub unlock_window_secs: u64,
    /// Factor identifier; append =PATH for file factors. Repeat for multiple factors.
    #[arg(long = "factor", value_name = "IDENTIFIER[=PATH]")]
    pub factor: Vec<String>,
}

#[derive(Args)]
pub struct ProfileEditArgs {
    #[arg(long)]
    pub socket: Option<PathBuf>,
    /// System-generated profile id.
    pub id: Option<String>,
    /// Locate the profile by its user-supplied identifier.
    #[arg(long)]
    pub identifier: Option<String>,
    /// Replacement user-supplied identifier.
    #[arg(long = "new-identifier")]
    pub new_identifier: Option<String>,
    #[arg(long)]
    pub name: Option<String>,
    #[arg(long)]
    pub description: Option<String>,
    /// Screen-idle seconds during which MASTERKEY unlock is disabled.
    #[arg(long = "unlock-window-secs")]
    pub unlock_window_secs: Option<u64>,
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum FactorKindArg {
    Password,
    File,
    Bluetooth,
    Fingerprint,
}

impl From<FactorKindArg> for FactorKind {
    fn from(value: FactorKindArg) -> Self {
        match value {
            FactorKindArg::Password => FactorKind::Password,
            FactorKindArg::File => FactorKind::File,
            FactorKindArg::Bluetooth => FactorKind::Bluetooth,
            FactorKindArg::Fingerprint => FactorKind::Fingerprint,
        }
    }
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum PasswordModeArg {
    Retained,
    Session,
}

impl From<PasswordModeArg> for PasswordMode {
    fn from(value: PasswordModeArg) -> Self {
        match value {
            PasswordModeArg::Retained => PasswordMode::Retained,
            PasswordModeArg::Session => PasswordMode::Session,
        }
    }
}

#[derive(Args)]
pub struct ProfileRefArgs {
    #[arg(long)]
    pub socket: Option<PathBuf>,
    /// System-generated profile id.
    pub id: Option<String>,
    /// Locate the profile by its user-supplied identifier.
    #[arg(long)]
    pub identifier: Option<String>,
}

pub async fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Init(args) => cmd_init(args),
        Commands::Server { command } => match command {
            ServerCmd::Start {
                vault,
                socket,
                session_ttl,
            } => {
                let vault = resolve_vault(vault);
                let socket = resolve_socket(socket);
                crate::daemon::run_server(vault, socket, session_ttl).await
            }
            ServerCmd::Stop(args) => cmd_simple(args, Command::Stop).await,
            ServerCmd::Status(args) => cmd_status(args).await,
        },
        Commands::Unlock(args) => cmd_unlock(args).await,
        Commands::Lock(args) => cmd_simple(args, Command::Lock).await,
        Commands::Status(args) => cmd_status(args).await,
        Commands::Vault { command } => cmd_vault(command).await,
        Commands::Entry { command } => cmd_entry(command).await,
        Commands::Factor { command } => cmd_factor(command).await,
        Commands::Profile { command } => cmd_profile(command).await,
        Commands::Gui(args) => crate::gui::run(args.socket),
    }
}

pub(crate) fn default_socket_path() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        PathBuf::from(dir).join("secretd.sock")
    } else {
        PathBuf::from(format!("/tmp/secretd-{}", unsafe { libc::geteuid() })).join("secretd.sock")
    }
}

fn default_vault_path() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_DATA_HOME") {
        PathBuf::from(dir).join("secretd").join("vault.bin")
    } else if let Some(home) = std::env::var_os("HOME") {
        PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("secretd")
            .join("vault.bin")
    } else {
        PathBuf::from("secretd-vault.bin")
    }
}

fn resolve_socket(socket: Option<PathBuf>) -> PathBuf {
    socket.unwrap_or_else(default_socket_path)
}

fn resolve_vault(vault: Option<PathBuf>) -> PathBuf {
    vault.unwrap_or_else(default_vault_path)
}

fn new_request_id() -> String {
    let bytes = random_bytes::<8>();
    let mut out = String::with_capacity(16);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

async fn send(socket: &Path, command: Command) -> Result<ResponseData, String> {
    let request = Request {
        version: PROTOCOL_VERSION,
        request_id: new_request_id(),
        command,
    };
    let response = tokio::time::timeout(
        Duration::from_secs(60),
        client::send_request(socket, &request),
    )
    .await
    .map_err(|_| "daemon did not respond within 60 seconds".to_string())?
    .map_err(|e| e.to_string())?;
    if response.version != PROTOCOL_VERSION {
        return Err("protocol version mismatch".into());
    }
    response.result.map_err(|e| e.to_string())
}

async fn ensure_unlocked(socket: &Path) -> Result<(), String> {
    match send(socket, Command::Status).await? {
        ResponseData::Status(info) if info.unlocked => Ok(()),
        ResponseData::Status(_) => Err("vault is locked; run `secretd unlock` first".into()),
        _ => Err("unexpected response from daemon".into()),
    }
}

fn prompt_secret(prompt: &str) -> Result<Zeroizing<String>, String> {
    if !io::stdin().is_terminal() {
        return Err("refusing to read a secret without a TTY".into());
    }
    rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .map_err(|e| format!("failed to read secret: {e}"))
}

pub(crate) fn gui_session_available() -> bool {
    std::env::var_os("DISPLAY").is_some()
        || std::env::var_os("WAYLAND_DISPLAY").is_some()
        || cfg!(target_os = "macos")
        || cfg!(target_os = "windows")
}

fn cmd_init(args: InitArgs) -> Result<(), String> {
    let path = resolve_vault(args.vault);
    if path.exists() {
        return Err(format!("vault already exists at {}", path.display()));
    }
    let password = prompt_secret("New MASTERKEY: ")?;
    let confirm = prompt_secret("Confirm MASTERKEY: ")?;
    if password.as_str() != confirm.as_str() {
        return Err("MASTERKEYs do not match".into());
    }
    if password.is_empty() {
        return Err("MASTERKEY must not be empty".into());
    }
    Vault::create(&path, password.as_str()).map_err(|e| e.to_string())?;
    eprintln!("secretd: vault initialized at {}", path.display());
    Ok(())
}

async fn cmd_simple(args: SocketArgs, command: Command) -> Result<(), String> {
    let socket = resolve_socket(args.socket);
    match send(&socket, command).await? {
        ResponseData::Ok => {
            eprintln!("ok");
            Ok(())
        }
        _ => Err("unexpected response from daemon".into()),
    }
}

async fn cmd_status(args: SocketArgs) -> Result<(), String> {
    let socket = resolve_socket(args.socket);
    match send(&socket, Command::Status).await? {
        ResponseData::Status(info) => {
            print_status(&info);
            Ok(())
        }
        _ => Err("unexpected response from daemon".into()),
    }
}

async fn resolve_profile(
    socket: &Path,
    id: Option<String>,
    identifier: Option<String>,
) -> Result<ProfileSummary, String> {
    if id.is_some() && identifier.is_some() {
        return Err("provide either --profile or --profile-identifier, not both".into());
    }
    let profiles = match send(socket, Command::ProfileList).await? {
        ResponseData::Profiles(profiles) => profiles,
        _ => return Err("unexpected response from daemon".into()),
    };
    match (id, identifier) {
        (Some(id), None) => profiles
            .into_iter()
            .find(|profile| profile.id == id)
            .ok_or_else(|| format!("profile '{id}' not found")),
        (None, Some(identifier)) => profiles
            .into_iter()
            .find(|profile| profile.identifier == identifier)
            .ok_or_else(|| format!("profile '{identifier}' not found")),
        _ => Err("no profile selected".into()),
    }
}

async fn list_factors(socket: &Path) -> Result<Vec<FactorSummary>, String> {
    match send(socket, Command::FactorList).await? {
        ResponseData::Factors(factors) => Ok(factors),
        _ => Err("unexpected response from daemon".into()),
    }
}

async fn resolve_factor(
    socket: &Path,
    id: Option<String>,
    identifier: Option<String>,
) -> Result<FactorSummary, String> {
    if id.is_some() && identifier.is_some() {
        return Err("provide either factor id or --identifier, not both".into());
    }
    let factors = list_factors(socket).await?;
    match (id, identifier) {
        (Some(id), None) => factors
            .into_iter()
            .find(|factor| factor.id == id)
            .ok_or_else(|| format!("factor '{id}' not found")),
        (None, Some(identifier)) => factors
            .into_iter()
            .find(|factor| factor.identifier == identifier)
            .ok_or_else(|| format!("factor '{identifier}' not found")),
        _ => Err("provide factor id or --identifier".into()),
    }
}

fn prompt_text(prompt: &str) -> Result<String, String> {
    if !io::stdin().is_terminal() {
        return Err(format!(
            "cannot prompt for '{prompt}' without a TTY; supply --factor IDENTIFIER=PATH"
        ));
    }
    print!("{prompt}");
    io::stdout()
        .flush()
        .map_err(|error| format!("failed to write prompt: {error}"))?;
    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .map_err(|error| format!("failed to read input: {error}"))?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

#[derive(Debug, PartialEq, Eq)]
struct FactorSpec {
    identifier: String,
    file: Option<PathBuf>,
}

fn parse_factor_specs(items: &[String]) -> Result<Vec<FactorSpec>, String> {
    let mut specs = Vec::with_capacity(items.len());
    let mut seen = HashSet::new();
    for item in items {
        let (identifier, file) = match item.split_once('=') {
            Some((identifier, path)) => {
                if identifier.is_empty() || path.is_empty() {
                    return Err(format!(
                        "factor '{item}' must be IDENTIFIER or IDENTIFIER=PATH"
                    ));
                }
                (identifier.to_string(), Some(PathBuf::from(path)))
            }
            None => {
                if item.is_empty() {
                    return Err("factor identifier must not be empty".into());
                }
                (item.clone(), None)
            }
        };
        if !seen.insert(identifier.clone()) {
            return Err(format!("factor '{identifier}' supplied more than once"));
        }
        specs.push(FactorSpec { identifier, file });
    }
    Ok(specs)
}

fn factor_file_paths(specs: &[FactorSpec]) -> BTreeMap<String, PathBuf> {
    specs
        .iter()
        .filter_map(|spec| {
            spec.file
                .clone()
                .map(|path| (spec.identifier.clone(), path))
        })
        .collect()
}

fn unlock_factor_files(
    factors: &[FactorSummary],
    specs: &[FactorSpec],
) -> Result<BTreeMap<String, PathBuf>, String> {
    let mut files = BTreeMap::new();
    for spec in specs {
        let factor = factors
            .iter()
            .find(|factor| factor.identifier == spec.identifier)
            .ok_or_else(|| format!("factor '{}' is not part of this profile", spec.identifier))?;
        if factor.kind != FactorKind::File {
            return Err(format!("factor '{}' is not a file factor", spec.identifier));
        }
        let path = spec.file.clone().ok_or_else(|| {
            format!(
                "file factor '{}' requires --factor {}=PATH",
                spec.identifier, spec.identifier
            )
        })?;
        files.insert(spec.identifier.clone(), path);
    }
    Ok(files)
}

fn read_factor_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    fs::read(path)
        .map(Zeroizing::new)
        .map_err(|error| format!("failed to read factor file {}: {error}", path.display()))
}

fn factor_credentials(
    factors: &[FactorSummary],
    factor_files: &BTreeMap<String, PathBuf>,
    skip_cached: bool,
) -> Result<Vec<FactorCredential>, String> {
    let mut password_factors = Vec::new();
    let mut prompts = Vec::new();
    let mut credentials = Vec::new();

    for factor in factors {
        if !factor.functional {
            continue;
        }
        match factor.kind {
            FactorKind::Password => {
                if skip_cached
                    && factor.password_mode == Some(PasswordMode::Retained)
                    && factor.cached
                {
                    continue;
                }
                password_factors.push(factor);
                prompts.push(format!("Password for factor '{}': ", factor.identifier));
            }
            FactorKind::File => {
                let path = match factor_files.get(&factor.identifier) {
                    Some(path) => path.clone(),
                    None => PathBuf::from(prompt_text(&format!(
                        "File path for factor '{}': ",
                        factor.identifier
                    ))?),
                };
                let secret = read_factor_file(&path)?;
                credentials.push(FactorCredential {
                    factor_id: factor.id.clone(),
                    secret: secret.to_vec(),
                });
            }
            FactorKind::Bluetooth | FactorKind::Fingerprint => {}
        }
    }

    if !prompts.is_empty() {
        let secrets = prompts
            .iter()
            .map(|prompt| prompt_secret(prompt))
            .collect::<Result<Vec<_>, _>>()?;
        for (factor, secret) in password_factors.iter().zip(secrets.iter()) {
            credentials.push(FactorCredential {
                factor_id: factor.id.clone(),
                secret: secret.as_bytes().to_vec(),
            });
        }
    }

    Ok(credentials)
}

fn select_unlock_gui(
    mode: crate::config::UnlockGuiMode,
    forced: bool,
    gui_session: bool,
    stdin_terminal: bool,
) -> bool {
    if forced {
        return true;
    }
    if !gui_session {
        return false;
    }
    match mode {
        crate::config::UnlockGuiMode::Always => true,
        crate::config::UnlockGuiMode::Auto => !stdin_terminal,
        crate::config::UnlockGuiMode::Never => false,
    }
}

fn unlock_gui_requested(args: &UnlockArgs) -> Result<bool, String> {
    if args.gui {
        return Ok(true);
    }
    Ok(select_unlock_gui(
        crate::config::unlock_gui_mode()?,
        false,
        gui_session_available(),
        io::stdin().is_terminal(),
    ))
}

async fn cmd_unlock(args: UnlockArgs) -> Result<(), String> {
    let use_gui = unlock_gui_requested(&args)?;
    let socket = resolve_socket(args.socket);
    let factor_specs = parse_factor_specs(&args.factor)?;
    let profile_args = (args.profile, args.profile_identifier);

    if use_gui {
        let (profile_id, factor_files) = match profile_args {
            (None, None) => {
                if !factor_specs.is_empty() {
                    return Err(
                        "--factor is only valid with --profile or --profile-identifier".into(),
                    );
                }
                (None, BTreeMap::new())
            }
            (profile, profile_identifier) => {
                let profile = resolve_profile(&socket, profile, profile_identifier).await?;
                if !profile.enabled {
                    return Err(format!("profile '{}' is disabled", profile.identifier));
                }
                if !profile.factors.iter().any(|factor| factor.functional) {
                    return Err("profile has no functional factors".into());
                }
                let factor_files = unlock_factor_files(&profile.factors, &factor_specs)?;
                (Some(profile.id), factor_files)
            }
        };
        crate::gui::run_unlock(socket, profile_id, factor_files)?;
        eprintln!("unlocked");
        return Ok(());
    }

    let command = match profile_args {
        (None, None) => {
            if !factor_specs.is_empty() {
                return Err("--factor is only valid with --profile or --profile-identifier".into());
            }
            let password = prompt_secret("MASTERKEY: ")?;
            Command::Unlock(UnlockMethod::Master {
                password: password.to_string(),
            })
        }
        (profile, profile_identifier) => {
            let profile = resolve_profile(&socket, profile, profile_identifier).await?;
            let factor_files = unlock_factor_files(&profile.factors, &factor_specs)?;
            let credentials = factor_credentials(&profile.factors, &factor_files, false)?;
            if credentials.is_empty() {
                return Err("profile has no functional factors".into());
            }
            Command::Unlock(UnlockMethod::Profile {
                id: profile.id,
                credentials,
            })
        }
    };
    match send(&socket, command).await? {
        ResponseData::Ok => {
            eprintln!("unlocked");
            Ok(())
        }
        _ => Err("unexpected response from daemon".into()),
    }
}

async fn cmd_vault(command: VaultCmd) -> Result<(), String> {
    match command {
        VaultCmd::Load(args) => cmd_simple(args, Command::VaultLoad).await,
        VaultCmd::Save(args) => cmd_simple(args, Command::VaultSave).await,
        VaultCmd::Backup { socket, path } => {
            cmd_simple(
                SocketArgs { socket },
                Command::VaultBackup {
                    path: path_string(&path)?,
                },
            )
            .await
        }
        VaultCmd::Restore { socket, path } => {
            cmd_simple(
                SocketArgs { socket },
                Command::VaultRestore {
                    path: path_string(&path)?,
                },
            )
            .await
        }
    }
}

enum ResourceLocator {
    Id(String),
    Identifier(String),
}

fn resource_locator(
    kind: &str,
    id: Option<String>,
    identifier: Option<String>,
) -> Result<ResourceLocator, String> {
    match (id, identifier) {
        (Some(_), Some(_)) => Err(format!(
            "provide either {kind} id or --identifier, not both"
        )),
        (Some(id), None) => Ok(ResourceLocator::Id(id)),
        (None, Some(identifier)) => Ok(ResourceLocator::Identifier(identifier)),
        (None, None) => Err(format!("provide {kind} id or --identifier")),
    }
}

async fn cmd_entry(command: EntryCmd) -> Result<(), String> {
    match command {
        EntryCmd::Add(args) => {
            let socket = resolve_socket(args.socket);
            let password = prompt_secret("Entry password: ")?;
            let input = EntryInput {
                identifier: args.identifier,
                title: args.title,
                username: args.username,
                password: password.to_string(),
                url: args.url,
                notes: args.notes,
                attributes: parse_attributes(&args.attributes)?,
            };
            match send(&socket, Command::EntryAdd(input)).await? {
                ResponseData::EntryId(id) => {
                    println!("{id}");
                    Ok(())
                }
                _ => Err("unexpected response from daemon".into()),
            }
        }
        EntryCmd::Get(args) => {
            let socket = resolve_socket(args.socket);
            let locator = resource_locator("an entry", args.id, args.identifier)?;
            let command = match locator {
                ResourceLocator::Id(id) => Command::EntryGet { id },
                ResourceLocator::Identifier(identifier) => {
                    Command::EntryGetByIdentifier { identifier }
                }
            };
            match send(&socket, command).await? {
                ResponseData::Entry(mut view) => {
                    let value = match args.field.as_str() {
                        "password" => Zeroizing::new(std::mem::take(&mut view.password)),
                        "username" => Zeroizing::new(view.username.clone()),
                        "url" => Zeroizing::new(view.url.clone()),
                        "notes" => Zeroizing::new(view.notes.clone()),
                        "title" => Zeroizing::new(view.title.clone()),
                        "id" => Zeroizing::new(view.id.clone()),
                        "identifier" => Zeroizing::new(std::mem::take(&mut view.identifier)),
                        other => return Err(format!("unknown field '{other}'")),
                    };
                    print!("{}", value.as_str());
                    if !value.ends_with('\n') {
                        println!();
                    }
                    Ok(())
                }
                _ => Err("unexpected response from daemon".into()),
            }
        }
        EntryCmd::Edit(args) => {
            let socket = resolve_socket(args.socket);
            let locator = resource_locator("an entry", args.id, args.identifier)?;
            let password = prompt_secret("New entry password: ")?;
            let identifier = match args.new_identifier {
                Some(value) => value,
                None => match &locator {
                    ResourceLocator::Identifier(value) => value.clone(),
                    ResourceLocator::Id(id) => {
                        match send(&socket, Command::EntryGet { id: id.clone() }).await? {
                            ResponseData::Entry(mut view) => std::mem::take(&mut view.identifier),
                            _ => return Err("unexpected response from daemon".into()),
                        }
                    }
                },
            };
            let input = EntryInput {
                identifier,
                title: args.title,
                username: args.username,
                password: password.to_string(),
                url: args.url,
                notes: args.notes,
                attributes: parse_attributes(&args.attributes)?,
            };
            let command = match locator {
                ResourceLocator::Id(id) => Command::EntryEdit { id, input },
                ResourceLocator::Identifier(identifier) => {
                    Command::EntryEditByIdentifier { identifier, input }
                }
            };
            cmd_simple(
                SocketArgs {
                    socket: Some(socket),
                },
                command,
            )
            .await
        }
        EntryCmd::Delete(args) => {
            let locator = resource_locator("an entry", args.id, args.identifier)?;
            let command = match locator {
                ResourceLocator::Id(id) => Command::EntryDelete { id },
                ResourceLocator::Identifier(identifier) => {
                    Command::EntryDeleteByIdentifier { identifier }
                }
            };
            cmd_simple(
                SocketArgs {
                    socket: args.socket,
                },
                command,
            )
            .await
        }
        EntryCmd::Search(args) => {
            let socket = resolve_socket(args.socket);
            let filter = EntryFilter {
                query: args.query,
                identifier: args.identifier,
                key: args.key,
                value: args.value,
            };
            let has_filter = filter.query.is_some()
                || filter.identifier.is_some()
                || filter.key.is_some()
                || filter.value.is_some();
            let command = if has_filter {
                Command::EntryFind(filter)
            } else {
                Command::EntryList
            };
            match send(&socket, command).await? {
                ResponseData::Entries(list) => {
                    print_entries(&list);
                    Ok(())
                }
                _ => Err("unexpected response from daemon".into()),
            }
        }
        EntryCmd::List(args) => {
            let socket = resolve_socket(args.socket);
            match send(&socket, Command::EntryList).await? {
                ResponseData::Entries(list) => {
                    print_entries(&list);
                    Ok(())
                }
                _ => Err("unexpected response from daemon".into()),
            }
        }
    }
}

async fn cmd_factor(command: FactorCmd) -> Result<(), String> {
    match command {
        FactorCmd::Add(args) => {
            let socket = resolve_socket(args.socket);
            ensure_unlocked(&socket).await?;
            let kind: FactorKind = args.kind.into();
            let mut secret = None;
            let password_mode = match kind {
                FactorKind::Password => {
                    if args.file.is_some() {
                        return Err("--file is only valid for file factors".into());
                    }
                    let mode = args
                        .password_mode
                        .unwrap_or(PasswordModeArg::Session)
                        .into();
                    let password = prompt_secret("New factor password: ")?;
                    let confirm = prompt_secret("Confirm factor password: ")?;
                    if password.as_str() != confirm.as_str() {
                        return Err("passwords do not match".into());
                    }
                    if password.is_empty() {
                        return Err("factor password must not be empty".into());
                    }
                    secret = Some(password.as_bytes().to_vec());
                    Some(mode)
                }
                FactorKind::File => {
                    if args.password_mode.is_some() {
                        return Err("--password-mode is only valid for password factors".into());
                    }
                    let path = args
                        .file
                        .ok_or_else(|| "--file is required for file factors".to_string())?;
                    secret = Some(read_factor_file(&path)?.to_vec());
                    None
                }
                FactorKind::Bluetooth | FactorKind::Fingerprint => {
                    if args.file.is_some() || args.password_mode.is_some() {
                        return Err(
                            "this factor type does not accept a file or password mode".into()
                        );
                    }
                    None
                }
            };
            let input = FactorInput {
                identifier: args.identifier,
                name: args.name,
                description: args.description,
                kind,
                password_mode,
            };
            match send(&socket, Command::FactorAdd { input, secret }).await? {
                ResponseData::FactorId(id) => {
                    println!("{id}");
                    Ok(())
                }
                _ => Err("unexpected response from daemon".into()),
            }
        }
        FactorCmd::Edit(args) => {
            let socket = resolve_socket(args.socket);
            ensure_unlocked(&socket).await?;
            let factor = resolve_factor(&socket, args.id, args.identifier).await?;
            let mut old_secret = None;
            let mut new_secret = None;

            if args.password {
                if factor.kind != FactorKind::Password {
                    return Err("--password is only valid for password factors".into());
                }
                let old = prompt_secret("Current factor password: ")?;
                let new = prompt_secret("New factor password: ")?;
                let confirm = prompt_secret("Confirm new factor password: ")?;
                if new.as_str() != confirm.as_str() {
                    return Err("passwords do not match".into());
                }
                if new.is_empty() {
                    return Err("factor password must not be empty".into());
                }
                old_secret = Some(old.as_bytes().to_vec());
                new_secret = Some(new.as_bytes().to_vec());
            }

            match (args.old_file, args.new_file) {
                (Some(old), Some(new)) => {
                    if factor.kind != FactorKind::File {
                        return Err("--old-file/--new-file are only valid for file factors".into());
                    }
                    if args.password {
                        return Err(
                            "choose either --password or --old-file/--new-file, not both".into(),
                        );
                    }
                    old_secret = Some(read_factor_file(&old)?.to_vec());
                    new_secret = Some(read_factor_file(&new)?.to_vec());
                }
                (None, None) => {}
                _ => return Err("--old-file and --new-file must be provided together".into()),
            }

            if args.new_identifier.is_none()
                && args.name.is_none()
                && args.description.is_none()
                && args.password_mode.is_none()
                && old_secret.is_none()
            {
                return Err("no factor changes requested".into());
            }

            let command = Command::FactorEdit {
                id: factor.id,
                identifier: args.new_identifier,
                name: args.name,
                description: args.description,
                password_mode: args.password_mode.map(Into::into),
                old_secret,
                new_secret,
            };
            cmd_simple(
                SocketArgs {
                    socket: Some(socket),
                },
                command,
            )
            .await
        }
        FactorCmd::Delete(args) => {
            let socket = resolve_socket(args.socket);
            ensure_unlocked(&socket).await?;
            let factor = resolve_factor(&socket, args.id, args.identifier).await?;
            cmd_simple(
                SocketArgs {
                    socket: Some(socket),
                },
                Command::FactorDelete { id: factor.id },
            )
            .await
        }
        FactorCmd::List(args) => {
            let socket = resolve_socket(args.socket);
            match send(&socket, Command::FactorList).await? {
                ResponseData::Factors(list) => {
                    print_factors(&list);
                    Ok(())
                }
                _ => Err("unexpected response from daemon".into()),
            }
        }
    }
}

async fn cmd_profile(command: ProfileCmd) -> Result<(), String> {
    match command {
        ProfileCmd::Add(args) => {
            let socket = resolve_socket(args.socket);
            ensure_unlocked(&socket).await?;
            let specs = parse_factor_specs(&args.factor)?;
            if specs.is_empty() {
                return Err("provide at least one --factor IDENTIFIER".into());
            }
            let available = list_factors(&socket).await?;
            let mut selected = Vec::with_capacity(specs.len());
            for spec in &specs {
                let factor = available
                    .iter()
                    .find(|factor| factor.identifier == spec.identifier)
                    .ok_or_else(|| format!("factor '{}' not found", spec.identifier))?;
                if spec.file.is_some() && factor.kind != FactorKind::File {
                    return Err(format!("factor '{}' is not a file factor", spec.identifier));
                }
                selected.push(factor.clone());
            }
            if !selected.iter().any(|factor| factor.functional) {
                return Err("profile requires at least one functional factor".into());
            }
            let factor_files = factor_file_paths(&specs);
            let credentials = factor_credentials(&selected, &factor_files, true)?;
            let factor_ids = selected.iter().map(|factor| factor.id.clone()).collect();
            match send(
                &socket,
                Command::ProfileAdd {
                    identifier: args.identifier,
                    name: args.name,
                    description: args.description,
                    unlock_window_secs: args.unlock_window_secs,
                    factor_ids,
                    credentials,
                },
            )
            .await?
            {
                ResponseData::ProfileId(id) => {
                    println!("{id}");
                    Ok(())
                }
                _ => Err("unexpected response from daemon".into()),
            }
        }
        ProfileCmd::Edit(args) => {
            let socket = resolve_socket(args.socket);
            ensure_unlocked(&socket).await?;
            let profile = resolve_profile(&socket, args.id, args.identifier).await?;
            cmd_simple(
                SocketArgs {
                    socket: Some(socket),
                },
                Command::ProfileEdit {
                    id: profile.id,
                    identifier: args.new_identifier,
                    name: args.name,
                    description: args.description,
                    unlock_window_secs: args.unlock_window_secs,
                },
            )
            .await
        }
        ProfileCmd::Delete(args) => {
            let locator = resource_locator("a profile", args.id, args.identifier)?;
            let command = match locator {
                ResourceLocator::Id(id) => Command::ProfileDelete { id },
                ResourceLocator::Identifier(identifier) => {
                    Command::ProfileDeleteByIdentifier { identifier }
                }
            };
            cmd_simple(
                SocketArgs {
                    socket: args.socket,
                },
                command,
            )
            .await
        }
        ProfileCmd::Enable(args) => {
            let locator = resource_locator("a profile", args.id, args.identifier)?;
            let command = match locator {
                ResourceLocator::Id(id) => Command::ProfileEnable { id },
                ResourceLocator::Identifier(identifier) => {
                    Command::ProfileEnableByIdentifier { identifier }
                }
            };
            cmd_simple(
                SocketArgs {
                    socket: args.socket,
                },
                command,
            )
            .await
        }
        ProfileCmd::Disable(args) => {
            let locator = resource_locator("a profile", args.id, args.identifier)?;
            let command = match locator {
                ResourceLocator::Id(id) => Command::ProfileDisable { id },
                ResourceLocator::Identifier(identifier) => {
                    Command::ProfileDisableByIdentifier { identifier }
                }
            };
            cmd_simple(
                SocketArgs {
                    socket: args.socket,
                },
                command,
            )
            .await
        }
        ProfileCmd::List(args) => {
            let socket = resolve_socket(args.socket);
            match send(&socket, Command::ProfileList).await? {
                ResponseData::Profiles(list) => {
                    print_profiles(&list);
                    Ok(())
                }
                _ => Err("unexpected response from daemon".into()),
            }
        }
    }
}

fn parse_attributes(items: &[String]) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    for item in items {
        let (key, value) = item
            .split_once('=')
            .ok_or_else(|| format!("attribute '{item}' must be KEY=VALUE"))?;
        if key.is_empty() {
            return Err("attribute key must not be empty".into());
        }
        map.insert(key.to_string(), value.to_string());
    }
    Ok(map)
}

fn path_string(path: &Path) -> Result<String, String> {
    path.to_str()
        .map(str::to_string)
        .ok_or_else(|| "path is not valid UTF-8".to_string())
}

fn print_status(info: &StatusInfo) {
    println!("state: {}", info.vault_state);
    println!("factors: {}", info.factors);
    println!("profiles: {}", info.profiles);
    println!("entries: {}", info.entries);
    println!("session_ttl_secs: {}", info.session_ttl_secs);
    println!(
        "screen_idle_secs: {}",
        info.screen_idle_secs
            .map(|idle| idle.to_string())
            .unwrap_or_else(|| "unknown".into())
    );
    println!("unlock_window_secs: {}", info.unlock_window_secs);
    println!("master_unlock_allowed: {}", info.master_unlock_allowed);
}

fn print_entries(entries: &[EntrySummary]) {
    for entry in entries {
        println!(
            "{}\t{}\t{}\t{}\t{}",
            entry.id, entry.identifier, entry.title, entry.username, entry.url
        );
    }
}

fn print_factors(factors: &[FactorSummary]) {
    for factor in factors {
        let mode = factor
            .password_mode
            .map(|mode| mode.to_string())
            .unwrap_or_else(|| "-".to_string());
        println!(
            "{}\t{}\t{}\tmode={}\tfunctional={}\tcached={}\tprofiles={}\t{}",
            factor.id,
            factor.identifier,
            factor.kind,
            mode,
            factor.functional,
            factor.cached,
            factor.profile_count,
            factor.name
        );
    }
}

fn print_profiles(profiles: &[ProfileSummary]) {
    for profile in profiles {
        let factors = profile
            .factors
            .iter()
            .map(|factor| {
                if factor.functional {
                    format!("{}:{}", factor.identifier, factor.kind)
                } else {
                    format!("{}:{}(non-functional)", factor.identifier, factor.kind)
                }
            })
            .collect::<Vec<_>>()
            .join(",");
        println!(
            "{}\t{}\t{}\t{}\twindow={}s\tfactors={}",
            profile.id,
            profile.identifier,
            if profile.enabled {
                "enabled"
            } else {
                "disabled"
            },
            profile.name,
            profile.unlock_window_secs,
            factors
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn factor_summary(identifier: &str, kind: FactorKind) -> FactorSummary {
        FactorSummary {
            id: format!("{identifier}-id"),
            identifier: identifier.into(),
            name: identifier.into(),
            description: String::new(),
            kind,
            password_mode: (kind == FactorKind::Password).then_some(PasswordMode::Session),
            functional: kind == FactorKind::Password || kind == FactorKind::File,
            cached: false,
            profile_count: 0,
        }
    }

    #[test]
    fn unlock_gui_selection_honors_mode_and_force() {
        use crate::config::UnlockGuiMode;
        assert!(select_unlock_gui(UnlockGuiMode::Always, false, true, true));
        assert!(!select_unlock_gui(
            UnlockGuiMode::Always,
            false,
            false,
            true
        ));
        assert!(!select_unlock_gui(UnlockGuiMode::Auto, false, true, true));
        assert!(select_unlock_gui(UnlockGuiMode::Auto, false, true, false));
        assert!(!select_unlock_gui(UnlockGuiMode::Never, false, true, false));
        assert!(select_unlock_gui(UnlockGuiMode::Never, true, false, true));
    }

    #[test]
    fn factor_specs_accept_identifier_and_optional_path() {
        let specs = parse_factor_specs(&[
            "laptop-pw".into(),
            "recovery=/tmp/recovery.key".into(),
            "other=/tmp/a=b".into(),
        ])
        .unwrap();
        assert_eq!(specs[0].identifier, "laptop-pw");
        assert!(specs[0].file.is_none());
        assert_eq!(
            specs[1].file.as_deref(),
            Some(Path::new("/tmp/recovery.key"))
        );
        assert_eq!(specs[2].file.as_deref(), Some(Path::new("/tmp/a=b")));

        let files = factor_file_paths(&specs);
        assert_eq!(
            files.get("recovery"),
            Some(&PathBuf::from("/tmp/recovery.key"))
        );
        assert!(!files.contains_key("laptop-pw"));
    }

    #[test]
    fn factor_specs_reject_invalid_forms() {
        for items in [
            vec!["".to_string()],
            vec!["=path".to_string()],
            vec!["identifier=".to_string()],
            vec!["identifier".to_string(), "identifier=path".to_string()],
        ] {
            assert!(parse_factor_specs(&items).is_err());
        }
    }

    #[test]
    fn unlock_factor_files_require_file_factors_and_paths() {
        let factors = vec![
            factor_summary("recovery", FactorKind::File),
            factor_summary("laptop-pw", FactorKind::Password),
        ];
        let specs = parse_factor_specs(&["recovery=/tmp/recovery.key".into()]).unwrap();
        let files = unlock_factor_files(&factors, &specs).unwrap();
        assert_eq!(
            files.get("recovery"),
            Some(&PathBuf::from("/tmp/recovery.key"))
        );

        for item in [
            "recovery",
            "laptop-pw=/tmp/recovery.key",
            "missing=/tmp/key",
        ] {
            let specs = parse_factor_specs(&[item.to_string()]).unwrap();
            assert!(unlock_factor_files(&factors, &specs).is_err());
        }
    }
}

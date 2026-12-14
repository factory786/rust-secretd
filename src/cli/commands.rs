use std::collections::BTreeMap;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};

use clap::{Args, Parser, Subcommand};
use zeroize::Zeroizing;

use crate::auth::profile::{FactorKind, ProfileSummary};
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
    /// Authentication profile operations.
    Profile {
        #[command(subcommand)]
        command: ProfileCmd,
    },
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
pub enum ProfileCmd {
    Add(ProfileAddArgs),
    ChangePassword(ProfileChangePasswordArgs),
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
    /// Authentication factor type; repeat for multiple factors.
    #[arg(long = "factor", value_enum)]
    pub factor: Vec<FactorKindArg>,
    /// Number of password factors (shorthand for repeated --factor password).
    #[arg(long)]
    pub factors: Option<usize>,
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum FactorKindArg {
    Password,
    Bluetooth,
    Fido,
    Fingerprint,
}

impl From<FactorKindArg> for FactorKind {
    fn from(value: FactorKindArg) -> Self {
        match value {
            FactorKindArg::Password => FactorKind::Password,
            FactorKindArg::Bluetooth => FactorKind::Bluetooth,
            FactorKindArg::Fido => FactorKind::Fido,
            FactorKindArg::Fingerprint => FactorKind::Fingerprint,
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

#[derive(Args)]
pub struct ProfileChangePasswordArgs {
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
        Commands::Profile { command } => cmd_profile(command).await,
    }
}

fn default_socket_path() -> PathBuf {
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
    let response = client::send_request(socket, &request)
        .await
        .map_err(|e| e.to_string())?;
    if response.version != PROTOCOL_VERSION {
        return Err("protocol version mismatch".into());
    }
    response.result.map_err(|e| e.to_string())
}

fn prompt_secret(prompt: &str) -> Result<Zeroizing<String>, String> {
    if !io::stdin().is_terminal() {
        return Err("refusing to read a secret without a TTY".into());
    }
    rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .map_err(|e| format!("failed to read secret: {e}"))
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
) -> Result<(String, usize), String> {
    if id.is_some() && identifier.is_some() {
        return Err("provide either --profile or --profile-identifier, not both".into());
    }
    let profiles = match send(socket, Command::ProfileList).await? {
        ResponseData::Profiles(profiles) => profiles,
        _ => return Err("unexpected response from daemon".into()),
    };
    match (id, identifier) {
        (Some(id), None) => profiles
            .iter()
            .find(|profile| profile.id == id)
            .map(|profile| (profile.id.clone(), functional_factor_count(profile)))
            .ok_or_else(|| format!("profile '{id}' not found")),
        (None, Some(identifier)) => profiles
            .iter()
            .find(|profile| profile.identifier == identifier)
            .map(|profile| (profile.id.clone(), functional_factor_count(profile)))
            .ok_or_else(|| format!("profile '{identifier}' not found")),
        _ => Err("no profile selected".into()),
    }
}

fn functional_factor_count(profile: &ProfileSummary) -> usize {
    profile
        .factors
        .iter()
        .filter(|factor| factor.functional)
        .count()
}

async fn cmd_unlock(args: UnlockArgs) -> Result<(), String> {
    let socket = resolve_socket(args.socket);
    let command = match (args.profile, args.profile_identifier) {
        (None, None) => {
            let password = prompt_secret("MASTERKEY: ")?;
            Command::Unlock(UnlockMethod::Master {
                password: password.to_string(),
            })
        }
        (profile, profile_identifier) => {
            let (id, factors) = resolve_profile(&socket, profile, profile_identifier).await?;
            let mut credentials = Vec::with_capacity(factors);
            for index in 0..factors {
                let prompt = if factors == 1 {
                    "Profile password: ".to_string()
                } else {
                    format!("Profile factor {} password: ", index + 1)
                };
                credentials.push(prompt_secret(&prompt)?.to_string());
            }
            Command::Unlock(UnlockMethod::Profile { id, credentials })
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

async fn cmd_profile(command: ProfileCmd) -> Result<(), String> {
    match command {
        ProfileCmd::Add(args) => {
            let socket = resolve_socket(args.socket);
            let kinds = if args.factor.is_empty() {
                vec![FactorKind::Password; args.factors.unwrap_or(1).max(1)]
            } else {
                if args.factors.is_some() {
                    return Err("provide either --factor or --factors, not both".into());
                }
                args.factor
                    .into_iter()
                    .map(FactorKind::from)
                    .collect::<Vec<_>>()
            };
            let password_count = kinds.iter().filter(|kind| kind.is_functional()).count();
            if password_count == 0 {
                return Err("at least one password factor is required".into());
            }
            let mut passwords = Vec::with_capacity(password_count);
            for index in 0..password_count {
                let prompt = if password_count == 1 {
                    "New profile password: ".to_string()
                } else {
                    format!("Password for password factor {}: ", index + 1)
                };
                let password = prompt_secret(&prompt)?;
                let confirm = prompt_secret("Confirm password: ")?;
                if password.as_str() != confirm.as_str() {
                    return Err("passwords do not match".into());
                }
                if password.is_empty() {
                    return Err("profile password must not be empty".into());
                }
                passwords.push(password.to_string());
            }
            match send(
                &socket,
                Command::ProfileAdd {
                    identifier: args.identifier,
                    name: args.name,
                    description: args.description,
                    factors: kinds,
                    passwords,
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
        ProfileCmd::ChangePassword(args) => {
            let socket = resolve_socket(args.socket);
            let locator = resource_locator("a profile", args.id, args.identifier)?;
            let old = prompt_secret("Current profile password: ")?;
            let new = prompt_secret("New profile password: ")?;
            let confirm = prompt_secret("Confirm new profile password: ")?;
            if new.as_str() != confirm.as_str() {
                return Err("passwords do not match".into());
            }
            if new.is_empty() {
                return Err("profile password must not be empty".into());
            }
            let command = match locator {
                ResourceLocator::Id(id) => Command::ProfileChangePassword {
                    id,
                    old_password: old.to_string(),
                    new_password: new.to_string(),
                },
                ResourceLocator::Identifier(identifier) => {
                    Command::ProfileChangePasswordByIdentifier {
                        identifier,
                        old_password: old.to_string(),
                        new_password: new.to_string(),
                    }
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
    println!("profiles: {}", info.profiles);
    println!("entries: {}", info.entries);
    println!("session_ttl_secs: {}", info.session_ttl_secs);
}

fn print_entries(entries: &[EntrySummary]) {
    for entry in entries {
        println!(
            "{}\t{}\t{}\t{}\t{}",
            entry.id, entry.identifier, entry.title, entry.username, entry.url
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
                    factor.kind.to_string()
                } else {
                    format!("{}(dummy)", factor.kind)
                }
            })
            .collect::<Vec<_>>()
            .join(",");
        println!(
            "{}\t{}\t{}\t{}\tfactors={}",
            profile.id,
            profile.identifier,
            if profile.enabled {
                "enabled"
            } else {
                "disabled"
            },
            profile.name,
            factors
        );
    }
}

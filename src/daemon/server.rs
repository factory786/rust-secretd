use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bincode::Options;
use tokio::net::UnixStream;
use tokio::sync::watch;
use zeroize::{Zeroize, Zeroizing};

use crate::auth::FactorUpdate;
use crate::ipc::protocol::{
    Command, ProtocolError, Request, Response, ResponseData, StatusInfo, UnlockMethod,
};
use crate::ipc::server as ipc_server;
use crate::ipc::{read_frame, write_frame, MAX_FRAME};
use crate::vault::store::{Vault, VaultError};

use super::session::Session;
use super::state::VaultState;

pub struct DaemonState {
    pub vault: Vault,
    pub session: Session,
}

impl DaemonState {
    fn vault_state(&self) -> VaultState {
        if self.vault.is_unlocked() {
            VaultState::Unlocked
        } else {
            VaultState::Locked
        }
    }
}

type Shared = Arc<Mutex<DaemonState>>;

pub async fn run_server(
    vault_path: PathBuf,
    socket_path: PathBuf,
    session_ttl_secs: u64,
) -> Result<(), String> {
    super::harden_process();

    let vault = Vault::load(&vault_path).map_err(|e| format!("failed to load vault: {e}"))?;
    let session = Session::new(Duration::from_secs(session_ttl_secs));
    let state: Shared = Arc::new(Mutex::new(DaemonState { vault, session }));

    let listener =
        ipc_server::bind(&socket_path).map_err(|e| format!("failed to bind socket: {e}"))?;
    let (stop_tx, mut stop_rx) = watch::channel(false);

    let monitor_state = Arc::clone(&state);
    let mut monitor_stop = stop_rx.clone();
    let monitor = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    if let Ok(mut st) = monitor_state.lock() {
                        if st.vault.is_unlocked() && st.session.is_expired() {
                            st.vault.lock();
                            eprintln!("secretd: vault auto-locked after inactivity");
                        }
                    }
                }
                changed = monitor_stop.changed() => {
                    if changed.is_err() || *monitor_stop.borrow() {
                        break;
                    }
                }
            }
        }
    });

    eprintln!("secretd: listening on {}", socket_path.display());

    loop {
        tokio::select! {
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() {
                    break;
                }
            }
            _ = tokio::signal::ctrl_c() => {
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _addr)) => {
                        let state = Arc::clone(&state);
                        let stop_tx = stop_tx.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_connection(stream, state, stop_tx).await {
                                eprintln!("secretd: connection error: {e}");
                            }
                        });
                    }
                    Err(e) => eprintln!("secretd: accept error: {e}"),
                }
            }
        }
    }

    let _ = stop_tx.send(true);
    let _ = monitor.await;
    ipc_server::cleanup(&socket_path);
    eprintln!("secretd: stopped");
    Ok(())
}

async fn handle_connection(
    mut stream: UnixStream,
    state: Shared,
    stop_tx: watch::Sender<bool>,
) -> std::io::Result<()> {
    ipc_server::verify_peer(&stream)?;

    let mut payload = read_frame(&mut stream).await?;
    let request: Request = match bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .allow_trailing_bytes()
        .with_limit(MAX_FRAME as u64)
        .deserialize(&payload)
    {
        Ok(request) => request,
        Err(_) => {
            payload.zeroize();
            eprintln!("secretd: rejected malformed request");
            return Ok(());
        }
    };
    payload.zeroize();

    let version = request.version;
    let request_id = request.request_id.clone();

    let response =
        match tokio::task::spawn_blocking(move || dispatch(request, &state, &stop_tx)).await {
            Ok(response) => response,
            Err(_) => Response {
                version,
                request_id,
                result: Err(ProtocolError::Internal),
            },
        };

    let mut bytes = bincode::serialize(&response).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "response encode failed")
    })?;
    let write_result = write_frame(&mut stream, &bytes).await;
    bytes.zeroize();
    write_result
}

fn dispatch(request: Request, state: &Shared, stop_tx: &watch::Sender<bool>) -> Response {
    let version = request.version;
    let request_id = request.request_id.clone();
    let result = if version != crate::PROTOCOL_VERSION {
        Err(ProtocolError::UnsupportedVersion)
    } else {
        handle_command(request.command, state, stop_tx)
    };
    Response {
        version,
        request_id,
        result,
    }
}

fn handle_command(
    command: Command,
    state: &Shared,
    stop_tx: &watch::Sender<bool>,
) -> Result<ResponseData, ProtocolError> {
    let mut guard = state.lock().map_err(|_| ProtocolError::Internal)?;
    let st = &mut *guard;

    let status = |st: &DaemonState, screen_idle: Option<Duration>| StatusInfo {
        vault_state: st.vault_state().label().to_string(),
        unlocked: st.vault.is_unlocked(),
        factors: st.vault.factor_count(),
        profiles: st.vault.profile_count(),
        entries: st.vault.entry_count(),
        session_ttl_secs: st.session.session_ttl.as_secs(),
        screen_idle_secs: screen_idle.map(|idle| idle.as_secs()),
        unlock_window_secs: st.vault.effective_unlock_window_secs(),
        master_unlock_allowed: st.vault.master_unlock_allowed(screen_idle),
    };

    match command {
        Command::Status => {
            let screen_idle = super::idle::screen_idle();
            Ok(ResponseData::Status(status(st, screen_idle)))
        }

        Command::Unlock(method) => {
            if !st.session.can_attempt() {
                return Err(ProtocolError::TooManyAttempts);
            }
            let result = match method {
                UnlockMethod::Master { password } => {
                    let password = Zeroizing::new(password);
                    if !st.vault.master_unlock_allowed(super::idle::screen_idle()) {
                        return Err(ProtocolError::ProfileUnlockRequired);
                    }
                    st.vault.unlock_master(&password)
                }
                UnlockMethod::Profile { id, credentials } => {
                    let mut credentials = credentials;
                    let result = st.vault.unlock_profile(&id, &credentials);
                    for credential in credentials.iter_mut() {
                        credential.secret.zeroize();
                    }
                    result
                }
            };
            match result {
                Ok(()) => {
                    st.session.record_success();
                    Ok(ResponseData::Ok)
                }
                Err(e) => {
                    st.session.record_failure();
                    Err(map_vault_error(&e))
                }
            }
        }

        Command::Lock => {
            st.vault.lock();
            Ok(ResponseData::Ok)
        }

        Command::Stop => {
            let _ = stop_tx.send(true);
            Ok(ResponseData::Ok)
        }

        Command::EntryAdd(input) => {
            let id = st.vault.add_entry(input).map_err(|e| map_vault_error(&e))?;
            st.session.touch();
            Ok(ResponseData::EntryId(id))
        }

        Command::EntryGet { id } => {
            let view = st.vault.get_entry(&id).map_err(|e| map_vault_error(&e))?;
            st.session.touch();
            Ok(ResponseData::Entry(view))
        }

        Command::EntryGetByIdentifier { identifier } => {
            let view = st
                .vault
                .get_entry_by_identifier(&identifier)
                .map_err(|e| map_vault_error(&e))?;
            st.session.touch();
            Ok(ResponseData::Entry(view))
        }

        Command::EntryEdit { id, input } => {
            st.vault
                .edit_entry(&id, input)
                .map_err(|e| map_vault_error(&e))?;
            st.session.touch();
            Ok(ResponseData::Ok)
        }

        Command::EntryEditByIdentifier { identifier, input } => {
            st.vault
                .edit_entry_by_identifier(&identifier, input)
                .map_err(|e| map_vault_error(&e))?;
            st.session.touch();
            Ok(ResponseData::Ok)
        }

        Command::EntryDelete { id } => {
            st.vault
                .delete_entry(&id)
                .map_err(|e| map_vault_error(&e))?;
            st.session.touch();
            Ok(ResponseData::Ok)
        }

        Command::EntryDeleteByIdentifier { identifier } => {
            st.vault
                .delete_entry_by_identifier(&identifier)
                .map_err(|e| map_vault_error(&e))?;
            st.session.touch();
            Ok(ResponseData::Ok)
        }

        Command::EntryFind(filter) => {
            let results = st
                .vault
                .find_entries(&filter)
                .map_err(|e| map_vault_error(&e))?;
            st.session.touch();
            Ok(ResponseData::Entries(results))
        }

        Command::EntrySearch { query } => {
            let results = st
                .vault
                .search_entries(&query)
                .map_err(|e| map_vault_error(&e))?;
            st.session.touch();
            Ok(ResponseData::Entries(results))
        }

        Command::EntryList => {
            let results = st.vault.list_entries().map_err(|e| map_vault_error(&e))?;
            st.session.touch();
            Ok(ResponseData::Entries(results))
        }

        Command::FactorAdd { input, secret } => {
            let mut secret = secret;
            let result = st.vault.add_factor(input, secret.as_deref());
            if let Some(secret) = secret.as_mut() {
                secret.zeroize();
            }
            let id = result.map_err(|e| map_vault_error(&e))?;
            st.session.touch();
            Ok(ResponseData::FactorId(id))
        }

        Command::FactorEdit {
            id,
            identifier,
            name,
            description,
            password_mode,
            old_secret,
            new_secret,
        } => {
            let mut old_secret = old_secret;
            let mut new_secret = new_secret;
            let result = st.vault.update_factor(
                &id,
                FactorUpdate {
                    identifier,
                    name,
                    description,
                    password_mode,
                    old_secret: old_secret.as_deref(),
                    new_secret: new_secret.as_deref(),
                },
            );
            if let Some(secret) = old_secret.as_mut() {
                secret.zeroize();
            }
            if let Some(secret) = new_secret.as_mut() {
                secret.zeroize();
            }
            result.map_err(|e| map_vault_error(&e))?;
            st.session.touch();
            Ok(ResponseData::Ok)
        }

        Command::FactorDelete { id } => {
            st.vault
                .delete_factor(&id)
                .map_err(|e| map_vault_error(&e))?;
            st.session.touch();
            Ok(ResponseData::Ok)
        }

        Command::FactorList => Ok(ResponseData::Factors(st.vault.list_factors())),

        Command::ProfileAdd {
            identifier,
            name,
            description,
            unlock_window_secs,
            factor_ids,
            credentials,
        } => {
            let mut credentials = credentials;
            let result = st.vault.create_profile_with_window(
                identifier,
                name,
                description,
                &factor_ids,
                &credentials,
                unlock_window_secs,
            );
            for credential in credentials.iter_mut() {
                credential.secret.zeroize();
            }
            let id = result.map_err(|e| map_vault_error(&e))?;
            st.session.touch();
            Ok(ResponseData::ProfileId(id))
        }

        Command::ProfileEdit {
            id,
            identifier,
            name,
            description,
            unlock_window_secs,
        } => {
            st.vault
                .update_profile(&id, identifier, name, description, unlock_window_secs)
                .map_err(|e| map_vault_error(&e))?;
            st.session.touch();
            Ok(ResponseData::Ok)
        }

        Command::ProfileDelete { id } => {
            st.vault
                .delete_profile(&id)
                .map_err(|e| map_vault_error(&e))?;
            Ok(ResponseData::Ok)
        }

        Command::ProfileDeleteByIdentifier { identifier } => {
            st.vault
                .delete_profile_by_identifier(&identifier)
                .map_err(|e| map_vault_error(&e))?;
            Ok(ResponseData::Ok)
        }

        Command::ProfileEnable { id } => {
            st.vault
                .set_profile_enabled(&id, true)
                .map_err(|e| map_vault_error(&e))?;
            Ok(ResponseData::Ok)
        }

        Command::ProfileEnableByIdentifier { identifier } => {
            st.vault
                .set_profile_enabled_by_identifier(&identifier, true)
                .map_err(|e| map_vault_error(&e))?;
            Ok(ResponseData::Ok)
        }

        Command::ProfileDisable { id } => {
            st.vault
                .set_profile_enabled(&id, false)
                .map_err(|e| map_vault_error(&e))?;
            Ok(ResponseData::Ok)
        }

        Command::ProfileDisableByIdentifier { identifier } => {
            st.vault
                .set_profile_enabled_by_identifier(&identifier, false)
                .map_err(|e| map_vault_error(&e))?;
            Ok(ResponseData::Ok)
        }

        Command::ProfileList => Ok(ResponseData::Profiles(st.vault.list_profiles())),

        Command::VaultSave => {
            st.vault.save().map_err(|e| map_vault_error(&e))?;
            Ok(ResponseData::Ok)
        }

        Command::VaultLoad => {
            st.vault.reload().map_err(|e| map_vault_error(&e))?;
            Ok(ResponseData::Ok)
        }

        Command::VaultBackup { path } => {
            st.vault
                .backup(std::path::Path::new(&path))
                .map_err(|e| map_vault_error(&e))?;
            Ok(ResponseData::Ok)
        }

        Command::VaultRestore { path } => {
            st.vault
                .restore(std::path::Path::new(&path))
                .map_err(|e| map_vault_error(&e))?;
            Ok(ResponseData::Ok)
        }
    }
}

fn map_vault_error(error: &VaultError) -> ProtocolError {
    match error {
        VaultError::Locked => ProtocolError::Locked,
        VaultError::Auth => ProtocolError::AuthenticationFailed,
        VaultError::EntryNotFound => ProtocolError::EntryNotFound,
        VaultError::IdentifierExists => ProtocolError::IdentifierExists,
        VaultError::InvalidIdentifier => ProtocolError::InvalidIdentifier,
        VaultError::ProfileIdentifierExists => ProtocolError::ProfileIdentifierExists,
        VaultError::InvalidProfileIdentifier => ProtocolError::InvalidProfileIdentifier,
        VaultError::FactorIdentifierExists => ProtocolError::FactorIdentifierExists,
        VaultError::InvalidFactorIdentifier => ProtocolError::InvalidFactorIdentifier,
        VaultError::NoFunctionalFactor => ProtocolError::NoFunctionalFactor,
        VaultError::FactorCount => ProtocolError::FactorCount,
        VaultError::ProfileNotFound => ProtocolError::ProfileNotFound,
        VaultError::FactorNotFound => ProtocolError::FactorNotFound,
        VaultError::FactorInUse => ProtocolError::FactorInUse,
        VaultError::CredentialRequired(factor) => ProtocolError::CredentialRequired(factor.clone()),
        VaultError::LastRecovery => ProtocolError::LastRecovery,
        VaultError::Corrupt | VaultError::UnsupportedVersion => ProtocolError::VaultCorrupt,
        VaultError::NotFound => ProtocolError::Storage("vault file not found".into()),
        VaultError::AlreadyExists => ProtocolError::InvalidRequest("vault already exists".into()),
        VaultError::Io(_) | VaultError::Codec(_) => {
            ProtocolError::Storage("storage operation failed".into())
        }
        VaultError::AuthError(error) => match error {
            crate::auth::AuthError::InvalidFactor(_)
            | crate::auth::AuthError::MissingFactorSecret
            | crate::auth::AuthError::UnsupportedFactor(_) => {
                ProtocolError::InvalidRequest(error.to_string())
            }
            _ => ProtocolError::Internal,
        },
        VaultError::Crypto(_) => ProtocolError::Internal,
    }
}

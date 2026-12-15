use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;

use eframe::egui;
use zeroize::Zeroize;

use crate::auth::factor::{FactorCredential, FactorInput, FactorKind, FactorSummary, PasswordMode};
use crate::auth::profile::ProfileSummary;
use crate::crypto::random_bytes;
use crate::ipc::client;
use crate::ipc::protocol::{Command, Request, ResponseData, StatusInfo, UnlockMethod};
use crate::PROTOCOL_VERSION;

#[derive(Clone, Copy, PartialEq, Eq)]
enum GuiMode {
    Manage,
    Unlock,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Unlock,
    Factors,
    Profiles,
}

#[derive(Clone, PartialEq, Eq)]
enum UnlockChoice {
    Master,
    Profile(String),
}

#[derive(Clone, PartialEq, Eq)]
enum FocusTarget {
    Master,
    Factor(String),
}

struct FileEntry {
    path: PathBuf,
    name: String,
    is_dir: bool,
}

struct FilePicker {
    profile_id: String,
    factor_id: String,
    factor_identifier: String,
    directory: PathBuf,
    entries: Vec<FileEntry>,
    selected: Option<PathBuf>,
    error: Option<String>,
    focus_cleared: bool,
}

enum FilePickerAction {
    None,
    Navigate(PathBuf),
    Select(PathBuf),
    Use(PathBuf),
    Cancel,
}

impl FilePicker {
    fn new(profile_id: &str, factor: &FactorSummary, current: Option<&str>) -> Self {
        let directory = current
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)
            .and_then(|path| {
                if path.is_dir() {
                    Some(path)
                } else {
                    path.parent()
                        .filter(|parent| !parent.as_os_str().is_empty())
                        .map(PathBuf::from)
                }
            })
            .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")));
        let mut picker = Self {
            profile_id: profile_id.to_string(),
            factor_id: factor.id.clone(),
            factor_identifier: factor.identifier.clone(),
            directory,
            entries: Vec::new(),
            selected: None,
            error: None,
            focus_cleared: false,
        };
        picker.refresh();
        picker
    }

    fn refresh(&mut self) {
        self.entries.clear();
        self.error = None;
        let read_dir = match fs::read_dir(&self.directory) {
            Ok(read_dir) => read_dir,
            Err(error) => {
                self.error = Some(format!("cannot read {}: {error}", self.directory.display()));
                return;
            }
        };
        for entry in read_dir.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            let is_dir = fs::metadata(&path)
                .map(|metadata| metadata.is_dir())
                .unwrap_or(false);
            self.entries.push(FileEntry { path, name, is_dir });
        }
        self.entries.sort_by(|left, right| {
            right
                .is_dir
                .cmp(&left.is_dir)
                .then_with(|| left.name.to_lowercase().cmp(&right.name.to_lowercase()))
        });
    }

    fn navigate(&mut self, directory: PathBuf) {
        self.directory = directory;
        self.selected = None;
        self.refresh();
    }
}

#[derive(Clone)]
enum DeleteTarget {
    Factor(String),
    Profile(String),
}

struct Notice {
    text: String,
    error: bool,
}

struct FactorForm {
    editing_id: Option<String>,
    identifier: String,
    name: String,
    description: String,
    kind: FactorKind,
    password_mode: PasswordMode,
    password: String,
    password_confirm: String,
    file_path: String,
    old_secret: String,
    new_secret: String,
    new_secret_confirm: String,
}

impl Default for FactorForm {
    fn default() -> Self {
        Self {
            editing_id: None,
            identifier: String::new(),
            name: String::new(),
            description: String::new(),
            kind: FactorKind::Password,
            password_mode: PasswordMode::Session,
            password: String::new(),
            password_confirm: String::new(),
            file_path: String::new(),
            old_secret: String::new(),
            new_secret: String::new(),
            new_secret_confirm: String::new(),
        }
    }
}

impl Drop for FactorForm {
    fn drop(&mut self) {
        self.clear_secrets();
    }
}

impl FactorForm {
    fn from_factor(factor: &FactorSummary) -> Self {
        Self {
            editing_id: Some(factor.id.clone()),
            identifier: factor.identifier.clone(),
            name: factor.name.clone(),
            description: factor.description.clone(),
            kind: factor.kind,
            password_mode: factor.password_mode.unwrap_or(PasswordMode::Session),
            password: String::new(),
            password_confirm: String::new(),
            file_path: String::new(),
            old_secret: String::new(),
            new_secret: String::new(),
            new_secret_confirm: String::new(),
        }
    }

    fn clear_secrets(&mut self) {
        self.password.zeroize();
        self.password_confirm.zeroize();
        self.file_path.zeroize();
        self.old_secret.zeroize();
        self.new_secret.zeroize();
        self.new_secret_confirm.zeroize();
    }
}

struct ProfileForm {
    editing_id: Option<String>,
    identifier: String,
    name: String,
    description: String,
    unlock_window_secs: String,
    selected: BTreeMap<String, bool>,
    credentials: BTreeMap<String, String>,
}

impl Default for ProfileForm {
    fn default() -> Self {
        Self {
            editing_id: None,
            identifier: String::new(),
            name: String::new(),
            description: String::new(),
            unlock_window_secs: "0".into(),
            selected: BTreeMap::new(),
            credentials: BTreeMap::new(),
        }
    }
}

impl Drop for ProfileForm {
    fn drop(&mut self) {
        self.clear_credentials();
    }
}

impl ProfileForm {
    fn from_profile(profile: &ProfileSummary) -> Self {
        Self {
            editing_id: Some(profile.id.clone()),
            identifier: profile.identifier.clone(),
            name: profile.name.clone(),
            description: profile.description.clone(),
            unlock_window_secs: profile.unlock_window_secs.to_string(),
            selected: BTreeMap::new(),
            credentials: BTreeMap::new(),
        }
    }

    fn clear_credentials(&mut self) {
        for secret in self.credentials.values_mut() {
            secret.zeroize();
        }
        self.credentials.clear();
    }
}

struct GuiApp {
    socket: PathBuf,
    status: Option<StatusInfo>,
    factors: Vec<FactorSummary>,
    profiles: Vec<ProfileSummary>,
    mode: GuiMode,
    tab: Tab,
    notice: Option<Notice>,
    factor_form: FactorForm,
    profile_form: ProfileForm,
    unlock_choice: Option<UnlockChoice>,
    focus_target: Option<FocusTarget>,
    master_password: String,
    unlock_credentials: BTreeMap<String, String>,
    factor_paths: BTreeMap<String, PathBuf>,
    file_picker: Option<FilePicker>,
    result_sender: Option<std::sync::mpsc::Sender<Result<(), String>>>,
    pending_delete: Option<DeleteTarget>,
}

impl Drop for GuiApp {
    fn drop(&mut self) {
        self.master_password.zeroize();
        for secret in self.unlock_credentials.values_mut() {
            secret.zeroize();
        }
        if self.mode == GuiMode::Unlock {
            self.finish(Err("GUI unlock was cancelled".into()));
        }
    }
}

impl GuiApp {
    fn new(socket: PathBuf) -> Self {
        let mut app = Self {
            socket,
            status: None,
            factors: Vec::new(),
            profiles: Vec::new(),
            mode: GuiMode::Manage,
            tab: Tab::Unlock,
            notice: None,
            factor_form: FactorForm::default(),
            profile_form: ProfileForm::default(),
            unlock_choice: None,
            focus_target: None,
            master_password: String::new(),
            unlock_credentials: BTreeMap::new(),
            factor_paths: BTreeMap::new(),
            file_picker: None,
            result_sender: None,
            pending_delete: None,
        };
        app.refresh();
        app
    }

    fn new_unlock(
        socket: PathBuf,
        profile_id: Option<String>,
        factor_paths: BTreeMap<String, PathBuf>,
        result_sender: std::sync::mpsc::Sender<Result<(), String>>,
    ) -> Result<Self, String> {
        let mut app = Self {
            socket,
            status: None,
            factors: Vec::new(),
            profiles: Vec::new(),
            mode: GuiMode::Unlock,
            tab: Tab::Unlock,
            notice: None,
            factor_form: FactorForm::default(),
            profile_form: ProfileForm::default(),
            unlock_choice: None,
            focus_target: None,
            master_password: String::new(),
            unlock_credentials: BTreeMap::new(),
            factor_paths,
            file_picker: None,
            result_sender: Some(result_sender),
            pending_delete: None,
        };
        app.refresh();
        if app.status.is_none() {
            return Err(app
                .notice
                .as_ref()
                .map(|notice| notice.text.clone())
                .unwrap_or_else(|| "daemon unavailable".into()));
        }
        if let Some(id) = profile_id {
            let Some(profile) = app.profile_by_id(&id) else {
                return Err(format!("profile '{id}' not found"));
            };
            if !profile.enabled {
                return Err(format!("profile '{}' is disabled", profile.identifier));
            }
            app.select_profile(&id);
        }
        Ok(app)
    }

    fn finish(&mut self, result: Result<(), String>) {
        if let Some(sender) = self.result_sender.take() {
            let _ = sender.send(result);
        }
    }

    fn send(&self, command: Command) -> Result<ResponseData, String> {
        let request = Request {
            version: PROTOCOL_VERSION,
            request_id: new_request_id(),
            command,
        };
        let response = client::send_request_blocking(&self.socket, &request)
            .map_err(|error| error.to_string())?;
        if response.version != PROTOCOL_VERSION {
            return Err("daemon protocol version mismatch".into());
        }
        response.result.map_err(|error| error.to_string())
    }

    fn refresh(&mut self) {
        match self.send(Command::Status) {
            Ok(ResponseData::Status(status)) => self.status = Some(status),
            Ok(_) => self.set_error("unexpected status response"),
            Err(error) => {
                self.status = None;
                self.set_error(format!("daemon unavailable: {error}"));
                return;
            }
        }
        match self.send(Command::FactorList) {
            Ok(ResponseData::Factors(factors)) => self.factors = factors,
            Ok(_) => self.set_error("unexpected factor list response"),
            Err(error) => self.set_error(format!("failed to load factors: {error}")),
        }
        match self.send(Command::ProfileList) {
            Ok(ResponseData::Profiles(profiles)) => self.profiles = profiles,
            Ok(_) => self.set_error("unexpected profile list response"),
            Err(error) => self.set_error(format!("failed to load profiles: {error}")),
        }
        self.sync_forms();
    }

    fn sync_forms(&mut self) {
        let factor_ids = self
            .factors
            .iter()
            .map(|factor| factor.id.clone())
            .collect::<HashSet<_>>();
        self.profile_form
            .selected
            .retain(|id, _| factor_ids.contains(id));
        self.profile_form
            .credentials
            .retain(|id, _| factor_ids.contains(id));
        if let Some(UnlockChoice::Profile(id)) = &self.unlock_choice {
            if !self
                .profiles
                .iter()
                .any(|profile| profile.id == *id && profile.enabled)
            {
                self.unlock_choice = None;
                self.unlock_credentials.clear();
            }
        }
        if let Some(DeleteTarget::Factor(id)) = &self.pending_delete {
            if !factor_ids.contains(id) {
                self.pending_delete = None;
            }
        }
        if let Some(DeleteTarget::Profile(id)) = &self.pending_delete {
            if !self.profiles.iter().any(|profile| profile.id == *id) {
                self.pending_delete = None;
            }
        }
    }

    fn set_error(&mut self, text: impl Into<String>) {
        self.notice = Some(Notice {
            text: text.into(),
            error: true,
        });
    }

    fn set_ok(&mut self, text: impl Into<String>) {
        self.notice = Some(Notice {
            text: text.into(),
            error: false,
        });
    }

    fn factor_by_id(&self, id: &str) -> Option<&FactorSummary> {
        self.factors.iter().find(|factor| factor.id == id)
    }

    fn profile_by_id(&self, id: &str) -> Option<&ProfileSummary> {
        self.profiles.iter().find(|profile| profile.id == id)
    }

    fn create_factor(&mut self) {
        let form = &self.factor_form;
        let secret = match form.kind {
            FactorKind::Password => {
                if form.password.is_empty() {
                    self.set_error("password must not be empty");
                    return;
                }
                if form.password != form.password_confirm {
                    self.set_error("password confirmation does not match");
                    return;
                }
                Some(form.password.as_bytes().to_vec())
            }
            FactorKind::File => {
                if form.file_path.is_empty() {
                    self.set_error("file path must not be empty");
                    return;
                }
                match fs::read(&form.file_path) {
                    Ok(bytes) => Some(bytes),
                    Err(error) => {
                        self.set_error(format!("failed to read factor file: {error}"));
                        return;
                    }
                }
            }
            FactorKind::Bluetooth | FactorKind::Fingerprint => None,
        };
        let command = Command::FactorAdd {
            input: FactorInput {
                identifier: form.identifier.clone(),
                name: form.name.clone(),
                description: form.description.clone(),
                kind: form.kind,
                password_mode: (form.kind == FactorKind::Password).then_some(form.password_mode),
            },
            secret,
        };
        match self.send(command) {
            Ok(ResponseData::FactorId(_)) => {
                self.factor_form.clear_secrets();
                self.factor_form = FactorForm::default();
                self.set_ok("factor created");
                self.refresh();
            }
            Ok(_) => self.set_error("unexpected factor response"),
            Err(error) => self.set_error(error),
        }
    }

    fn update_factor_metadata(&mut self) {
        let Some(id) = self.factor_form.editing_id.clone() else {
            return;
        };
        let kind = self.factor_form.kind;
        let command = Command::FactorEdit {
            id,
            identifier: Some(self.factor_form.identifier.clone()),
            name: Some(self.factor_form.name.clone()),
            description: Some(self.factor_form.description.clone()),
            password_mode: (kind == FactorKind::Password).then_some(self.factor_form.password_mode),
            old_secret: None,
            new_secret: None,
        };
        match self.send(command) {
            Ok(ResponseData::Ok) => {
                self.set_ok("factor updated");
                self.refresh();
            }
            Ok(_) => self.set_error("unexpected factor response"),
            Err(error) => self.set_error(error),
        }
    }

    fn change_factor_secret(&mut self) {
        let Some(id) = self.factor_form.editing_id.clone() else {
            return;
        };
        let Some(factor) = self.factor_by_id(&id).cloned() else {
            self.set_error("factor no longer exists");
            return;
        };
        let (old_secret, new_secret) = match factor.kind {
            FactorKind::Password => {
                if self.factor_form.old_secret.is_empty() || self.factor_form.new_secret.is_empty()
                {
                    self.set_error("old and new passwords are required");
                    return;
                }
                if self.factor_form.new_secret != self.factor_form.new_secret_confirm {
                    self.set_error("new password confirmation does not match");
                    return;
                }
                (
                    self.factor_form.old_secret.as_bytes().to_vec(),
                    self.factor_form.new_secret.as_bytes().to_vec(),
                )
            }
            FactorKind::File => {
                let old = fs::read(&self.factor_form.old_secret);
                let new = fs::read(&self.factor_form.new_secret);
                match (old, new) {
                    (Ok(old), Ok(new)) => (old, new),
                    _ => {
                        self.set_error("old and new factor files are required");
                        return;
                    }
                }
            }
            FactorKind::Bluetooth | FactorKind::Fingerprint => {
                self.set_error("this factor has no secret");
                return;
            }
        };
        let command = Command::FactorEdit {
            id,
            identifier: None,
            name: None,
            description: None,
            password_mode: None,
            old_secret: Some(old_secret),
            new_secret: Some(new_secret),
        };
        match self.send(command) {
            Ok(ResponseData::Ok) => {
                self.factor_form.clear_secrets();
                self.set_ok("factor secret changed");
                self.refresh();
            }
            Ok(_) => self.set_error("unexpected factor response"),
            Err(error) => self.set_error(error),
        }
    }

    fn delete_factor(&mut self, id: &str) {
        match self.send(Command::FactorDelete { id: id.into() }) {
            Ok(ResponseData::Ok) => {
                self.set_ok("factor deleted");
                self.refresh();
            }
            Ok(_) => self.set_error("unexpected factor response"),
            Err(error) => self.set_error(error),
        }
    }

    fn create_profile(&mut self) {
        let form = &self.profile_form;
        let mut factor_ids = Vec::new();
        let mut credentials = Vec::new();
        for (factor_id, selected) in &form.selected {
            if !*selected {
                continue;
            }
            let Some(factor) = self.factor_by_id(factor_id) else {
                continue;
            };
            factor_ids.push(factor.id.clone());
            if !factor.functional {
                continue;
            }
            let secret = match factor.kind {
                FactorKind::Password => match form.credentials.get(factor_id) {
                    Some(secret) if !secret.is_empty() => secret.as_bytes().to_vec(),
                    _ => {
                        self.set_error(format!(
                            "password required for factor '{}'",
                            factor.identifier
                        ));
                        return;
                    }
                },
                FactorKind::File => match form.credentials.get(factor_id) {
                    Some(path) if !path.is_empty() => match fs::read(path) {
                        Ok(bytes) => bytes,
                        Err(error) => {
                            self.set_error(format!(
                                "failed to read file for factor '{}': {error}",
                                factor.identifier
                            ));
                            return;
                        }
                    },
                    _ => {
                        self.set_error(format!(
                            "file path required for factor '{}'",
                            factor.identifier
                        ));
                        return;
                    }
                },
                FactorKind::Bluetooth | FactorKind::Fingerprint => continue,
            };
            credentials.push(FactorCredential {
                factor_id: factor.id.clone(),
                secret,
            });
        }
        if factor_ids.is_empty() {
            self.set_error("select at least one factor");
            return;
        }
        let unlock_window_secs = match form.unlock_window_secs.trim().parse::<u64>() {
            Ok(value) => value,
            Err(_) => {
                self.set_error("unlock window must be a non-negative integer");
                return;
            }
        };
        let command = Command::ProfileAdd {
            identifier: form.identifier.clone(),
            name: form.name.clone(),
            description: form.description.clone(),
            unlock_window_secs,
            factor_ids,
            credentials,
        };
        match self.send(command) {
            Ok(ResponseData::ProfileId(_)) => {
                self.profile_form.clear_credentials();
                self.profile_form = ProfileForm::default();
                self.set_ok("profile created");
                self.refresh();
            }
            Ok(_) => self.set_error("unexpected profile response"),
            Err(error) => self.set_error(error),
        }
    }

    fn update_profile(&mut self) {
        let Some(id) = self.profile_form.editing_id.clone() else {
            return;
        };
        let unlock_window_secs = match self.profile_form.unlock_window_secs.trim().parse::<u64>() {
            Ok(value) => value,
            Err(_) => {
                self.set_error("unlock window must be a non-negative integer");
                return;
            }
        };
        let command = Command::ProfileEdit {
            id,
            identifier: Some(self.profile_form.identifier.clone()),
            name: Some(self.profile_form.name.clone()),
            description: Some(self.profile_form.description.clone()),
            unlock_window_secs: Some(unlock_window_secs),
        };
        match self.send(command) {
            Ok(ResponseData::Ok) => {
                self.set_ok("profile updated");
                self.refresh();
            }
            Ok(_) => self.set_error("unexpected profile response"),
            Err(error) => self.set_error(error),
        }
    }

    fn set_profile_enabled(&mut self, id: &str, enabled: bool) {
        let command = if enabled {
            Command::ProfileEnable { id: id.into() }
        } else {
            Command::ProfileDisable { id: id.into() }
        };
        match self.send(command) {
            Ok(ResponseData::Ok) => {
                self.set_ok(if enabled {
                    "profile enabled"
                } else {
                    "profile disabled"
                });
                self.refresh();
            }
            Ok(_) => self.set_error("unexpected profile response"),
            Err(error) => self.set_error(error),
        }
    }

    fn delete_profile(&mut self, id: &str) {
        match self.send(Command::ProfileDelete { id: id.into() }) {
            Ok(ResponseData::Ok) => {
                self.set_ok("profile deleted");
                self.refresh();
            }
            Ok(_) => self.set_error("unexpected profile response"),
            Err(error) => self.set_error(error),
        }
    }

    fn select_profile(&mut self, id: &str) {
        self.unlock_choice = Some(UnlockChoice::Profile(id.to_string()));
        for secret in self.unlock_credentials.values_mut() {
            secret.zeroize();
        }
        self.unlock_credentials.clear();
        let Some(profile) = self.profile_by_id(id).cloned() else {
            self.focus_target = None;
            return;
        };
        self.focus_target = profile
            .factors
            .iter()
            .find(|factor| factor.functional)
            .map(|factor| FocusTarget::Factor(factor.id.clone()));
        for factor in &profile.factors {
            if factor.kind == FactorKind::File {
                if let Some(path) = self.factor_paths.get(&factor.identifier) {
                    self.unlock_credentials
                        .insert(factor.id.clone(), path.display().to_string());
                }
            }
        }
    }

    fn ensure_unlock_choice(&mut self, master_allowed: bool) {
        if self.unlock_choice.is_some() {
            return;
        }
        if master_allowed {
            self.unlock_choice = Some(UnlockChoice::Master);
            self.focus_target = Some(FocusTarget::Master);
            return;
        }
        if let Some(profile) = self
            .profiles
            .iter()
            .find(|profile| {
                profile.enabled && profile.factors.iter().any(|factor| factor.functional)
            })
            .cloned()
        {
            self.select_profile(&profile.id);
        }
    }

    fn factor_filled(&self, factor: &FactorSummary) -> bool {
        self.unlock_credentials
            .get(&factor.id)
            .is_some_and(|value| !value.is_empty())
    }

    fn advance_after_factor(&mut self, profile_id: &str, factor_id: &str) {
        let Some(profile) = self.profile_by_id(profile_id).cloned() else {
            return;
        };
        let functional = profile
            .factors
            .iter()
            .filter(|factor| factor.functional)
            .collect::<Vec<_>>();
        if let Some(index) = functional.iter().position(|factor| factor.id == factor_id) {
            if let Some(next) = functional.get(index + 1) {
                self.focus_target = Some(FocusTarget::Factor(next.id.clone()));
                return;
            }
        }
        if let Some(missing) = functional.iter().find(|factor| !self.factor_filled(factor)) {
            self.focus_target = Some(FocusTarget::Factor(missing.id.clone()));
            return;
        }
        self.unlock_profile(profile_id);
    }

    fn open_file_picker(&mut self, profile_id: &str, factor: &FactorSummary) {
        let current = self.unlock_credentials.get(&factor.id).cloned();
        self.file_picker = Some(FilePicker::new(profile_id, factor, current.as_deref()));
    }

    fn unlock_master(&mut self) {
        if self.master_password.is_empty() {
            self.focus_target = Some(FocusTarget::Master);
            self.set_error("MASTERKEY password is required");
            return;
        }
        let command = Command::Unlock(UnlockMethod::Master {
            password: self.master_password.clone(),
        });
        match self.send(command) {
            Ok(ResponseData::Ok) => {
                self.master_password.zeroize();
                self.set_ok("vault unlocked");
                self.refresh();
            }
            Ok(_) => {
                self.focus_target = Some(FocusTarget::Master);
                self.set_error("unexpected unlock response");
            }
            Err(error) => {
                self.focus_target = Some(FocusTarget::Master);
                self.set_error(error);
            }
        }
    }

    fn unlock_profile(&mut self, id: &str) {
        let Some(profile) = self.profile_by_id(id).cloned() else {
            self.set_error("profile no longer exists");
            return;
        };
        if !profile.enabled {
            self.set_error(format!("profile '{}' is disabled", profile.identifier));
            return;
        }
        for identifier in self.factor_paths.keys() {
            let Some(factor) = profile
                .factors
                .iter()
                .find(|factor| &factor.identifier == identifier)
            else {
                self.set_error(format!("factor '{identifier}' is not part of this profile"));
                return;
            };
            if factor.kind != FactorKind::File {
                self.set_error(format!("factor '{identifier}' is not a file factor"));
                return;
            }
        }
        let mut credentials = Vec::new();
        for factor in &profile.factors {
            if !factor.functional {
                continue;
            }
            let secret = match factor.kind {
                FactorKind::Password => match self.unlock_credentials.get(&factor.id) {
                    Some(secret) if !secret.is_empty() => secret.as_bytes().to_vec(),
                    _ => {
                        self.focus_target = Some(FocusTarget::Factor(factor.id.clone()));
                        self.set_error(format!(
                            "password required for factor '{}'",
                            factor.identifier
                        ));
                        return;
                    }
                },
                FactorKind::File => match self.unlock_credentials.get(&factor.id) {
                    Some(path) if !path.is_empty() => match fs::read(path) {
                        Ok(bytes) => bytes,
                        Err(error) => {
                            self.focus_target = Some(FocusTarget::Factor(factor.id.clone()));
                            self.set_error(format!(
                                "failed to read file for factor '{}': {error}",
                                factor.identifier
                            ));
                            return;
                        }
                    },
                    _ => {
                        self.focus_target = Some(FocusTarget::Factor(factor.id.clone()));
                        self.set_error(format!(
                            "file path required for factor '{}'",
                            factor.identifier
                        ));
                        return;
                    }
                },
                FactorKind::Bluetooth | FactorKind::Fingerprint => continue,
            };
            credentials.push(FactorCredential {
                factor_id: factor.id.clone(),
                secret,
            });
        }
        let first_factor = profile
            .factors
            .iter()
            .find(|factor| factor.functional)
            .map(|factor| factor.id.clone());
        match self.send(Command::Unlock(UnlockMethod::Profile {
            id: id.into(),
            credentials,
        })) {
            Ok(ResponseData::Ok) => {
                for secret in self.unlock_credentials.values_mut() {
                    secret.zeroize();
                }
                self.unlock_credentials.clear();
                self.focus_target = None;
                self.set_ok("vault unlocked");
                self.refresh();
            }
            Ok(_) => {
                self.focus_target = first_factor.map(FocusTarget::Factor);
                self.set_error("unexpected unlock response");
            }
            Err(error) => {
                self.focus_target = first_factor.map(FocusTarget::Factor);
                self.set_error(error);
            }
        }
    }

    fn lock(&mut self) {
        match self.send(Command::Lock) {
            Ok(ResponseData::Ok) => {
                self.unlock_choice = None;
                self.focus_target = None;
                self.master_password.zeroize();
                self.unlock_credentials.clear();
                self.set_ok("vault locked");
                self.refresh();
            }
            Ok(_) => self.set_error("unexpected lock response"),
            Err(error) => self.set_error(error),
        }
    }

    fn render_file_picker(&mut self, ctx: &egui::Context) {
        let Some(mut picker) = self.file_picker.take() else {
            return;
        };
        if !picker.focus_cleared {
            if let Some(focused) = ctx.memory(|memory| memory.focused()) {
                ctx.memory_mut(|memory| memory.surrender_focus(focused));
            }
            picker.focus_cleared = true;
        }
        let mut action = FilePickerAction::None;
        let modal = egui::Modal::new(egui::Id::unique("unlock-file-picker")).show(ctx, |ui| {
            ui.set_min_width(560.0);
            ui.heading(format!("Select file for '{}'", picker.factor_identifier));
            ui.horizontal(|ui| {
                if ui.button("Up").clicked() {
                    if let Some(parent) = picker.directory.parent() {
                        action = FilePickerAction::Navigate(parent.to_path_buf());
                    }
                }
                if ui.button("Home").clicked() {
                    if let Some(home) = std::env::var_os("HOME") {
                        action = FilePickerAction::Navigate(PathBuf::from(home));
                    }
                }
                ui.monospace(picker.directory.display().to_string());
            });
            if let Some(error) = &picker.error {
                ui.colored_label(egui::Color32::LIGHT_RED, error);
            }
            ui.separator();
            egui::ScrollArea::vertical()
                .id_salt("unlock-file-picker-list")
                .max_height(300.0)
                .show(ui, |ui| {
                    if picker.entries.is_empty() {
                        ui.label("(empty directory)");
                    }
                    for entry in &picker.entries {
                        let selected = picker.selected.as_ref() == Some(&entry.path);
                        let label = if entry.is_dir {
                            format!("[dir]  {}", entry.name)
                        } else {
                            format!("       {}", entry.name)
                        };
                        let response = ui.selectable_label(selected, label);
                        if response.clicked() {
                            action = if entry.is_dir {
                                FilePickerAction::Navigate(entry.path.clone())
                            } else {
                                FilePickerAction::Select(entry.path.clone())
                            };
                        }
                        if response.double_clicked() && !entry.is_dir {
                            action = FilePickerAction::Use(entry.path.clone());
                        }
                    }
                });
            ui.separator();
            if let Some(selected) = &picker.selected {
                ui.label(format!("Selected: {}", selected.display()));
            }
            let mut use_file = false;
            ui.horizontal(|ui| {
                use_file = ui
                    .add_enabled(picker.selected.is_some(), egui::Button::new("Use file"))
                    .clicked();
                if ui.button("Cancel").clicked() {
                    action = FilePickerAction::Cancel;
                }
            });
            if use_file {
                if let Some(path) = picker.selected.clone() {
                    action = FilePickerAction::Use(path);
                }
            }
            if matches!(action, FilePickerAction::None)
                && ui.input(|input| input.key_pressed(egui::Key::Enter))
            {
                if let Some(path) = picker.selected.clone() {
                    action = FilePickerAction::Use(path);
                }
            }
        });
        if modal.should_close() && matches!(action, FilePickerAction::None) {
            action = FilePickerAction::Cancel;
        }
        match action {
            FilePickerAction::None => self.file_picker = Some(picker),
            FilePickerAction::Navigate(path) => {
                picker.navigate(path);
                self.file_picker = Some(picker);
            }
            FilePickerAction::Select(path) => {
                picker.selected = Some(path);
                self.file_picker = Some(picker);
            }
            FilePickerAction::Use(path) => {
                self.unlock_credentials
                    .insert(picker.factor_id.clone(), path.display().to_string());
                self.advance_after_factor(&picker.profile_id, &picker.factor_id);
            }
            FilePickerAction::Cancel => {
                self.focus_target = Some(FocusTarget::Factor(picker.factor_id));
            }
        }
    }

    fn render_unlock(&mut self, ui: &mut egui::Ui) {
        let Some(status) = self.status.clone() else {
            ui.label("Start the secretd daemon, then refresh.");
            return;
        };
        ui.heading(if status.unlocked {
            "Vault unlocked"
        } else {
            "Unlock vault"
        });
        ui.label(format!(
            "state: {}   idle: {}   unlock window: {}s",
            status.vault_state,
            status
                .screen_idle_secs
                .map(|idle| format!("{idle}s"))
                .unwrap_or_else(|| "unknown".into()),
            status.unlock_window_secs
        ));
        if status.unlocked {
            if ui.button("Lock vault").clicked() {
                self.lock();
            }
            return;
        }

        let master_allowed = status.master_unlock_allowed;
        if !master_allowed && matches!(self.unlock_choice, Some(UnlockChoice::Master)) {
            self.unlock_choice = None;
            self.master_password.zeroize();
        }
        if let Some(UnlockChoice::Profile(id)) = &self.unlock_choice {
            if !self
                .profile_by_id(id)
                .is_some_and(|profile| profile.enabled)
            {
                self.unlock_choice = None;
            }
        }
        self.ensure_unlock_choice(master_allowed);
        let picker_open = self.file_picker.is_some();

        let mut unlock_master = false;
        ui.separator();
        ui.horizontal(|ui| {
            let selected = matches!(self.unlock_choice, Some(UnlockChoice::Master));
            if master_allowed {
                if ui.selectable_label(selected, "MASTERKEY").clicked() {
                    self.unlock_choice = Some(UnlockChoice::Master);
                    self.focus_target = Some(FocusTarget::Master);
                }
            } else {
                ui.add_enabled(
                    false,
                    egui::Button::selectable(false, "MASTERKEY (profile unlock required)"),
                );
            }
        });
        if !master_allowed {
            ui.label(
                "MASTERKEY is disabled while the screen is active and an enabled profile exists.",
            );
        }
        if matches!(self.unlock_choice, Some(UnlockChoice::Master)) {
            ui.horizontal(|ui| {
                ui.label("MASTERKEY:");
                let response = ui.add(
                    egui::TextEdit::singleline(&mut self.master_password)
                        .password(true)
                        .hint_text("master password"),
                );
                if !picker_open && matches!(self.focus_target, Some(FocusTarget::Master)) {
                    response.request_focus();
                    self.focus_target = None;
                }
                let enter = !picker_open
                    && (response.has_focus() || response.lost_focus())
                    && ui.input(|input| input.key_pressed(egui::Key::Enter));
                unlock_master = ui.button("Unlock with MASTERKEY").clicked() || enter;
            });
        }

        ui.separator();
        ui.heading("Profiles");
        for profile in self.profiles.clone() {
            let selected =
                matches!(&self.unlock_choice, Some(UnlockChoice::Profile(id)) if *id == profile.id);
            let label = format!(
                "{}  [{}]  window={}s  factors={}",
                profile.identifier,
                if profile.enabled {
                    "enabled"
                } else {
                    "disabled"
                },
                profile.unlock_window_secs,
                profile
                    .factors
                    .iter()
                    .map(|factor| factor.identifier.clone())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            ui.horizontal(|ui| {
                if profile.enabled {
                    if ui.selectable_label(selected, label).clicked() {
                        self.select_profile(&profile.id);
                    }
                } else {
                    ui.add_enabled(
                        false,
                        egui::Button::selectable(
                            false,
                            egui::RichText::new(label).color(egui::Color32::GRAY),
                        ),
                    );
                }
            });
            if selected {
                let functional_count = profile
                    .factors
                    .iter()
                    .filter(|factor| factor.functional)
                    .count();
                let mut functional_index = 0;
                let mut enter_handled = false;
                for factor in &profile.factors {
                    if !factor.functional {
                        continue;
                    }
                    functional_index += 1;
                    let is_last = functional_index == functional_count;
                    let mut browse = false;
                    let mut advance = false;
                    ui.horizontal(|ui| {
                        ui.label(format!("{} ({}):", factor.identifier, factor.kind));
                        let value = self
                            .unlock_credentials
                            .entry(factor.id.clone())
                            .or_default();
                        let hint = match factor.kind {
                            FactorKind::File => "file path",
                            _ => "password",
                        };
                        let response = ui.add(
                            egui::TextEdit::singleline(value)
                                .password(factor.kind == FactorKind::Password)
                                .hint_text(hint),
                        );
                        if !picker_open
                            && matches!(&self.focus_target, Some(FocusTarget::Factor(id)) if id == &factor.id)
                        {
                            response.request_focus();
                            self.focus_target = None;
                        }
                        let enter = !picker_open
                            && !enter_handled
                            && (response.has_focus() || response.lost_focus())
                            && ui.input(|input| input.key_pressed(egui::Key::Enter));
                        enter_handled = enter_handled || enter;
                        if factor.kind == FactorKind::File {
                            browse = ui.button("Browse...").clicked();
                        }
                        let clicked = ui
                            .button(if is_last { "Unlock" } else { "Next" })
                            .clicked();
                        advance = enter || clicked;
                    });
                    if browse {
                        self.open_file_picker(&profile.id, factor);
                    } else if advance {
                        if self.factor_filled(factor) {
                            self.advance_after_factor(&profile.id, &factor.id);
                        } else if factor.kind == FactorKind::File {
                            self.open_file_picker(&profile.id, factor);
                        } else {
                            self.focus_target = Some(FocusTarget::Factor(factor.id.clone()));
                        }
                    }
                }
                if functional_count == 0 {
                    ui.label("This profile has no functional factors.");
                }
            }
        }
        if unlock_master {
            self.unlock_master();
        }
    }

    fn render_factors(&mut self, ui: &mut egui::Ui) {
        ui.heading("Factors");
        let mut edit = None;
        let mut delete = None;
        egui::ScrollArea::vertical()
            .id_salt("factor-list")
            .max_height(220.0)
            .show(ui, |ui| {
                for factor in self.factors.clone() {
                    ui.horizontal(|ui| {
                        ui.label(format!(
                            "{}  [{}]{}  profiles={}  {}",
                            factor.identifier,
                            factor.kind,
                            factor
                                .password_mode
                                .map(|mode| format!(" mode={mode}"))
                                .unwrap_or_default(),
                            factor.profile_count,
                            if factor.functional {
                                "functional"
                            } else {
                                "non-functional"
                            }
                        ));
                        if ui.small_button("Edit").clicked() {
                            edit = Some(factor.id.clone());
                        }
                        if ui.small_button("Delete").clicked() {
                            delete = Some(factor.id.clone());
                        }
                    });
                }
            });
        if let Some(id) = edit {
            if let Some(factor) = self.factor_by_id(&id).cloned() {
                self.factor_form = FactorForm::from_factor(&factor);
            }
        }
        if let Some(id) = delete {
            self.pending_delete = Some(DeleteTarget::Factor(id));
        }

        ui.separator();
        let editing = self.factor_form.editing_id.is_some();
        ui.heading(if editing { "Edit factor" } else { "New factor" });
        egui::Grid::new("factor-form")
            .num_columns(2)
            .show(ui, |ui| {
                ui.label("Identifier");
                ui.text_edit_singleline(&mut self.factor_form.identifier);
                ui.end_row();
                ui.label("Name");
                ui.text_edit_singleline(&mut self.factor_form.name);
                ui.end_row();
                ui.label("Description");
                ui.text_edit_singleline(&mut self.factor_form.description);
                ui.end_row();
                ui.label("Kind");
                ui.add_enabled_ui(!editing, |ui| {
                    egui::ComboBox::from_id_salt("factor-kind")
                        .selected_text(self.factor_form.kind.as_str())
                        .show_ui(ui, |ui| {
                            for kind in [
                                FactorKind::Password,
                                FactorKind::File,
                                FactorKind::Bluetooth,
                                FactorKind::Fingerprint,
                            ] {
                                ui.selectable_value(
                                    &mut self.factor_form.kind,
                                    kind,
                                    kind.as_str(),
                                );
                            }
                        });
                });
                ui.end_row();
                if self.factor_form.kind == FactorKind::Password {
                    ui.label("Password mode");
                    egui::ComboBox::from_id_salt("password-mode")
                        .selected_text(self.factor_form.password_mode.as_str())
                        .show_ui(ui, |ui| {
                            ui.selectable_value(
                                &mut self.factor_form.password_mode,
                                PasswordMode::Session,
                                "session",
                            );
                            ui.selectable_value(
                                &mut self.factor_form.password_mode,
                                PasswordMode::Retained,
                                "retained",
                            );
                        });
                    ui.end_row();
                }
            });

        let mut create = false;
        let mut update = false;
        let mut change_secret = false;
        if editing {
            ui.horizontal(|ui| {
                update = ui.button("Update metadata").clicked();
            });
            ui.separator();
            ui.label("Change secret");
            egui::Grid::new("factor-secret-form")
                .num_columns(2)
                .show(ui, |ui| {
                    ui.label("Old secret");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.factor_form.old_secret)
                            .password(self.factor_form.kind == FactorKind::Password)
                            .hint_text(if self.factor_form.kind == FactorKind::File {
                                "old file path"
                            } else {
                                "old password"
                            }),
                    );
                    ui.end_row();
                    ui.label("New secret");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.factor_form.new_secret)
                            .password(self.factor_form.kind == FactorKind::Password)
                            .hint_text(if self.factor_form.kind == FactorKind::File {
                                "new file path"
                            } else {
                                "new password"
                            }),
                    );
                    ui.end_row();
                    if self.factor_form.kind == FactorKind::Password {
                        ui.label("Confirm new secret");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.factor_form.new_secret_confirm)
                                .password(true),
                        );
                        ui.end_row();
                    }
                });
            if ui.button("Change secret").clicked() {
                change_secret = true;
            }
        } else {
            match self.factor_form.kind {
                FactorKind::Password => {
                    egui::Grid::new("factor-password-form")
                        .num_columns(2)
                        .show(ui, |ui| {
                            ui.label("Password");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.factor_form.password)
                                    .password(true),
                            );
                            ui.end_row();
                            ui.label("Confirm password");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.factor_form.password_confirm)
                                    .password(true),
                            );
                            ui.end_row();
                        });
                }
                FactorKind::File => {
                    ui.horizontal(|ui| {
                        ui.label("File path");
                        ui.text_edit_singleline(&mut self.factor_form.file_path);
                    });
                }
                FactorKind::Bluetooth | FactorKind::Fingerprint => {
                    ui.label("This factor is metadata-only until a provider is implemented.");
                }
            }
            create = ui.button("Create factor").clicked();
        }

        if create {
            self.create_factor();
        }
        if update {
            self.update_factor_metadata();
        }
        if change_secret {
            self.change_factor_secret();
        }
        if editing && ui.button("New factor").clicked() {
            self.factor_form = FactorForm::default();
        }
    }

    fn render_profiles(&mut self, ui: &mut egui::Ui) {
        ui.heading("Profiles");
        let mut edit = None;
        let mut delete = None;
        let mut enable = None;
        let mut disable = None;
        egui::ScrollArea::vertical()
            .id_salt("profile-list")
            .max_height(220.0)
            .show(ui, |ui| {
                for profile in self.profiles.clone() {
                    ui.horizontal(|ui| {
                        ui.label(format!(
                            "{}  [{}]  window={}s  factors={}",
                            profile.identifier,
                            if profile.enabled {
                                "enabled"
                            } else {
                                "disabled"
                            },
                            profile.unlock_window_secs,
                            profile
                                .factors
                                .iter()
                                .map(|factor| factor.identifier.clone())
                                .collect::<Vec<_>>()
                                .join(", ")
                        ));
                        if ui.small_button("Edit").clicked() {
                            edit = Some(profile.id.clone());
                        }
                        if profile.enabled {
                            if ui.small_button("Disable").clicked() {
                                disable = Some(profile.id.clone());
                            }
                        } else if ui.small_button("Enable").clicked() {
                            enable = Some(profile.id.clone());
                        }
                        if ui.small_button("Delete").clicked() {
                            delete = Some(profile.id.clone());
                        }
                    });
                }
            });
        if let Some(id) = edit {
            if let Some(profile) = self.profile_by_id(&id).cloned() {
                self.profile_form = ProfileForm::from_profile(&profile);
            }
        }
        if let Some(id) = enable {
            self.set_profile_enabled(&id, true);
        }
        if let Some(id) = disable {
            self.set_profile_enabled(&id, false);
        }
        if let Some(id) = delete {
            self.pending_delete = Some(DeleteTarget::Profile(id));
        }

        ui.separator();
        let editing = self.profile_form.editing_id.is_some();
        ui.heading(if editing {
            "Edit profile"
        } else {
            "New profile"
        });
        egui::Grid::new("profile-form")
            .num_columns(2)
            .show(ui, |ui| {
                ui.label("Identifier");
                ui.text_edit_singleline(&mut self.profile_form.identifier);
                ui.end_row();
                ui.label("Name");
                ui.text_edit_singleline(&mut self.profile_form.name);
                ui.end_row();
                ui.label("Description");
                ui.text_edit_singleline(&mut self.profile_form.description);
                ui.end_row();
                ui.label("Unlock window (seconds)");
                ui.text_edit_singleline(&mut self.profile_form.unlock_window_secs);
                ui.end_row();
            });

        let mut create = false;
        let mut update = false;
        if editing {
            update = ui.button("Update profile").clicked();
            if ui.button("New profile").clicked() {
                self.profile_form = ProfileForm::default();
            }
        } else {
            ui.separator();
            ui.label("Factors (AND within this profile)");
            egui::ScrollArea::vertical()
                .id_salt("profile-factor-picker")
                .max_height(180.0)
                .show(ui, |ui| {
                    for factor in self.factors.clone() {
                        let selected = self
                            .profile_form
                            .selected
                            .entry(factor.id.clone())
                            .or_insert(false);
                        ui.horizontal(|ui| {
                            ui.checkbox(
                                selected,
                                format!(
                                    "{}  [{}]{}",
                                    factor.identifier,
                                    factor.kind,
                                    if factor.functional {
                                        ""
                                    } else {
                                        " (non-functional)"
                                    }
                                ),
                            );
                        });
                        if *selected && factor.functional {
                            ui.horizontal(|ui| {
                                ui.label(format!("  {}:", factor.identifier));
                                let value = self
                                    .profile_form
                                    .credentials
                                    .entry(factor.id.clone())
                                    .or_default();
                                let hint = match factor.kind {
                                    FactorKind::File => "file path",
                                    _ => "password",
                                };
                                ui.add(
                                    egui::TextEdit::singleline(value)
                                        .password(factor.kind == FactorKind::Password)
                                        .hint_text(hint),
                                );
                            });
                        }
                    }
                });
            create = ui.button("Create profile").clicked();
        }
        if create {
            self.create_profile();
        }
        if update {
            self.update_profile();
        }
    }

    fn render_delete_confirmation(&mut self, ui: &mut egui::Ui) {
        let Some(target) = self.pending_delete.clone() else {
            return;
        };
        let (kind, label) = match &target {
            DeleteTarget::Factor(id) => (
                "factor",
                self.factor_by_id(id)
                    .map(|factor| factor.identifier.clone())
                    .unwrap_or_else(|| id.clone()),
            ),
            DeleteTarget::Profile(id) => (
                "profile",
                self.profile_by_id(id)
                    .map(|profile| profile.identifier.clone())
                    .unwrap_or_else(|| id.clone()),
            ),
        };
        ui.separator();
        ui.colored_label(egui::Color32::YELLOW, format!("Delete {kind} '{label}'?"));
        let mut confirm = false;
        let mut cancel = false;
        ui.horizontal(|ui| {
            confirm = ui.button("Confirm delete").clicked();
            cancel = ui.button("Cancel").clicked();
        });
        if confirm {
            match target {
                DeleteTarget::Factor(id) => self.delete_factor(&id),
                DeleteTarget::Profile(id) => self.delete_profile(&id),
            }
            self.pending_delete = None;
        } else if cancel {
            self.pending_delete = None;
        }
    }
}

impl eframe::App for GuiApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let frame = egui::Frame::new()
            .fill(egui::Color32::from_black_alpha(180))
            .inner_margin(egui::Margin::same(12))
            .corner_radius(10.0);
        frame.show(ui, |ui| self.render_app(ui));
    }
}

impl GuiApp {
    fn render_app(&mut self, ui: &mut egui::Ui) {
        let unlock_only = self.mode == GuiMode::Unlock;
        if unlock_only && self.status.as_ref().is_some_and(|status| status.unlocked) {
            self.finish(Ok(()));
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        let mut refresh = false;
        let mut close = false;
        ui.horizontal(|ui| {
            let drag = ui.add(egui::Label::new("::").sense(egui::Sense::drag()));
            if drag.drag_started() {
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::StartDrag);
            }
            ui.heading(if unlock_only {
                "secretd unlock"
            } else {
                "secretd"
            });
            if let Some(status) = &self.status {
                ui.label(format!(
                    "{}  factors={}  profiles={}  entries={}",
                    status.vault_state, status.factors, status.profiles, status.entries
                ));
            } else {
                ui.label("daemon unavailable");
            }
            if ui.button("Refresh").clicked() {
                refresh = true;
            }
            if ui
                .button(if unlock_only { "Cancel" } else { "Exit" })
                .clicked()
            {
                close = true;
            }
        });
        ui.separator();
        if !unlock_only {
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, Tab::Unlock, "Unlock");
                ui.selectable_value(&mut self.tab, Tab::Factors, "Factors");
                ui.selectable_value(&mut self.tab, Tab::Profiles, "Profiles");
            });
            ui.separator();
        }
        match self.tab {
            Tab::Unlock => self.render_unlock(ui),
            Tab::Factors => self.render_factors(ui),
            Tab::Profiles => self.render_profiles(ui),
        }
        if unlock_only {
            if self.status.as_ref().is_some_and(|status| status.unlocked) {
                self.finish(Ok(()));
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                return;
            }
        } else {
            self.render_delete_confirmation(ui);
        }
        if let Some(notice) = &self.notice {
            ui.separator();
            let color = if notice.error {
                egui::Color32::LIGHT_RED
            } else {
                egui::Color32::LIGHT_GREEN
            };
            ui.colored_label(color, &notice.text);
        }
        let ctx = ui.ctx().clone();
        self.render_file_picker(&ctx);
        if unlock_only && self.status.as_ref().is_some_and(|status| status.unlocked) {
            self.finish(Ok(()));
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        if refresh {
            self.refresh();
            if unlock_only && self.status.as_ref().is_some_and(|status| status.unlocked) {
                self.finish(Ok(()));
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                return;
            }
        }
        if close {
            if unlock_only {
                self.finish(Err("GUI unlock was cancelled".into()));
            }
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }
}

fn new_request_id() -> String {
    random_bytes::<8>()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Shared borderless, transparent overlay viewport for GUI windows.
pub(crate) fn overlay_viewport(
    title: &str,
    size: [f32; 2],
    resizable: bool,
) -> egui::ViewportBuilder {
    let viewport = egui::ViewportBuilder::default()
        .with_title(title)
        .with_inner_size(size)
        .with_resizable(resizable)
        .with_decorations(false)
        .with_transparent(true)
        .with_active(true);
    #[cfg(target_os = "linux")]
    let viewport =
        if std::env::var_os("DISPLAY").is_some() && std::env::var_os("WAYLAND_DISPLAY").is_none() {
            // StumpWM and other tiling WMs otherwise re-tile the window away from
            // the requested center. Override-redirect keeps the overlay unmanaged.
            viewport
                .with_override_redirect(true)
                .with_window_type(egui::X11WindowType::Dialog)
        } else {
            viewport
        };
    viewport
}

#[cfg(target_os = "linux")]
pub(crate) fn focus_overlay_window(title: &str) {
    if std::env::var_os("DISPLAY").is_none() || std::env::var_os("WAYLAND_DISPLAY").is_some() {
        return;
    }
    let title = title.to_string();
    std::thread::spawn(move || {
        use std::time::Duration;

        use x11rb::connection::Connection;
        use x11rb::protocol::xproto::{AtomEnum, ConnectionExt as _, InputFocus, MapState};
        use x11rb::wrapper::ConnectionExt as _;

        let pid = std::process::id();
        for _ in 0..40 {
            std::thread::sleep(Duration::from_millis(50));
            let Ok((connection, screen)) = x11rb::connect(None) else {
                continue;
            };
            let root = connection.setup().roots[screen].root;
            let Ok(pid_atom) = connection.intern_atom(false, b"_NET_WM_PID") else {
                continue;
            };
            let Ok(pid_atom) = pid_atom.reply() else {
                continue;
            };
            let Ok(tree) = connection.query_tree(root) else {
                continue;
            };
            let Ok(tree) = tree.reply() else {
                continue;
            };
            let mut stack = tree.children;
            while let Some(window) = stack.pop() {
                let matches_pid = connection
                    .get_property(false, window, pid_atom.atom, AtomEnum::CARDINAL, 0, 1)
                    .ok()
                    .and_then(|cookie| cookie.reply().ok())
                    .and_then(|reply| reply.value32().and_then(|mut values| values.next()))
                    .is_some_and(|value| value == pid);
                let matches_title = connection
                    .get_property(false, window, AtomEnum::WM_NAME, AtomEnum::STRING, 0, 1024)
                    .ok()
                    .and_then(|cookie| cookie.reply().ok())
                    .is_some_and(|reply| reply.value == title.as_bytes());
                let viewable = connection
                    .get_window_attributes(window)
                    .ok()
                    .and_then(|cookie| cookie.reply().ok())
                    .is_some_and(|attributes| attributes.map_state == MapState::VIEWABLE);
                if matches_pid && matches_title && viewable {
                    let _ =
                        connection.set_input_focus(InputFocus::PARENT, window, x11rb::CURRENT_TIME);
                    let _ = connection.flush();
                    let _ = connection.sync();
                    return;
                }
                if let Ok(children) = connection.query_tree(window) {
                    if let Ok(children) = children.reply() {
                        stack.extend(children.children);
                    }
                }
            }
        }
    });
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn focus_overlay_window(_title: &str) {}

/// Start the standalone unlock view used by `unlock --gui`.
pub fn run_unlock(
    socket: PathBuf,
    profile_id: Option<String>,
    factor_paths: BTreeMap<String, PathBuf>,
) -> Result<(), String> {
    if !crate::cli::commands::gui_session_available() {
        return Err("no graphical session available for unlock".into());
    }
    let (sender, receiver) = std::sync::mpsc::channel();
    let app = GuiApp::new_unlock(socket, profile_id, factor_paths, sender)?;
    let options = eframe::NativeOptions {
        viewport: overlay_viewport("secretd unlock", [760.0, 640.0], true)
            .with_min_inner_size([560.0, 420.0]),
        centered: true,
        ..Default::default()
    };
    focus_overlay_window("secretd unlock");
    eframe::run_native(
        "secretd unlock",
        options,
        Box::new(move |_creation_context| Ok(Box::new(app))),
    )
    .map_err(|error| format!("failed to open GUI unlock: {error}"))?;
    receiver
        .try_recv()
        .map_err(|_| "GUI unlock closed without a result".to_string())?
}

/// Start the general graphical client.
pub fn run(socket: Option<PathBuf>) -> Result<(), String> {
    if !crate::cli::commands::gui_session_available() {
        return Err("no graphical session available".into());
    }
    let socket = socket.unwrap_or_else(crate::cli::commands::default_socket_path);
    let app = GuiApp::new(socket);
    let options = eframe::NativeOptions {
        viewport: overlay_viewport("secretd", [1100.0, 800.0], true)
            .with_min_inner_size([860.0, 600.0]),
        centered: true,
        ..Default::default()
    };
    focus_overlay_window("secretd");
    eframe::run_native(
        "secretd",
        options,
        Box::new(move |_creation_context| Ok(Box::new(app))),
    )
    .map_err(|error| format!("failed to open GUI: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gui_starts_without_daemon_and_reports_error() {
        let app = GuiApp::new(PathBuf::from("/nonexistent/secretd.sock"));
        assert!(app.status.is_none());
        assert!(app.notice.as_ref().is_some_and(|notice| notice.error));
    }

    #[test]
    fn unlock_app_requires_daemon() {
        let (sender, _receiver) = std::sync::mpsc::channel();
        let result = GuiApp::new_unlock(
            PathBuf::from("/nonexistent/secretd.sock"),
            None,
            BTreeMap::new(),
            sender,
        );
        assert!(result.is_err());
    }

    fn file_factor() -> FactorSummary {
        FactorSummary {
            id: "factor-id".into(),
            identifier: "recovery-file".into(),
            name: "Recovery file".into(),
            description: String::new(),
            kind: FactorKind::File,
            password_mode: None,
            functional: true,
            cached: false,
            profile_count: 1,
        }
    }

    #[test]
    fn file_picker_lists_directories_before_files() {
        let directory = tempfile::tempdir().unwrap();
        fs::create_dir(directory.path().join("nested")).unwrap();
        fs::write(directory.path().join("recovery.key"), b"secret").unwrap();
        let picker = FilePicker::new(
            "profile-id",
            &file_factor(),
            Some(directory.path().to_str().unwrap()),
        );
        assert_eq!(picker.directory, directory.path());
        assert_eq!(
            picker.entries.first().map(|entry| entry.name.as_str()),
            Some("nested")
        );
        assert!(picker
            .entries
            .iter()
            .any(|entry| entry.name == "recovery.key" && !entry.is_dir));
    }

    #[test]
    fn file_picker_starts_in_parent_of_current_file() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("recovery.key");
        fs::write(&file, b"secret").unwrap();
        let picker = FilePicker::new("profile-id", &file_factor(), Some(file.to_str().unwrap()));
        assert_eq!(picker.directory, directory.path());
    }

    #[test]
    fn overlay_viewport_is_borderless_and_transparent() {
        let viewport = overlay_viewport("test", [100.0, 100.0], false);
        assert_eq!(viewport.decorations, Some(false));
        assert_eq!(viewport.transparent, Some(true));
        assert_eq!(viewport.active, Some(true));
        assert_eq!(viewport.resizable, Some(false));
    }

    #[test]
    fn request_ids_are_unique_and_hex_encoded() {
        let first = new_request_id();
        let second = new_request_id();
        assert_eq!(first.len(), 16);
        assert_ne!(first, second);
        assert!(first.chars().all(|ch| ch.is_ascii_hexdigit()));
    }
}

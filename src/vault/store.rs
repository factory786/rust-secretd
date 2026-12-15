use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use zeroize::Zeroizing;

use crate::auth::{
    self,
    factor::{
        Factor, FactorCredential, FactorInput, FactorKind, FactorSummary, FactorUpdate,
        PasswordMode,
    },
    manager, master,
    profile::{Profile, ProfileInput, ProfileSummary},
};
use crate::crypto::{self, encryption, kdf, key_wrapping, Key};
use crate::vault::entry::{
    new_id, now_unix, Entry, EntryFilter, EntryInput, EntrySummary, EntryView, MAX_IDENTIFIER_LEN,
};
use crate::vault::format::{EncryptedEntry, VaultFile, VaultFileV5, MAGIC};
use crate::vault::persistence;
use crate::VAULT_FORMAT_VERSION;

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("vault file not found")]
    NotFound,
    #[error("vault already exists")]
    AlreadyExists,
    #[error("vault is locked")]
    Locked,
    #[error("entry not found")]
    EntryNotFound,
    #[error("entry identifier already exists")]
    IdentifierExists,
    #[error("invalid entry identifier")]
    InvalidIdentifier,
    #[error("profile identifier already exists")]
    ProfileIdentifierExists,
    #[error("invalid profile identifier")]
    InvalidProfileIdentifier,
    #[error("factor identifier already exists")]
    FactorIdentifierExists,
    #[error("invalid factor identifier")]
    InvalidFactorIdentifier,
    #[error("profile requires at least one functional factor")]
    NoFunctionalFactor,
    #[error("authentication factor count mismatch")]
    FactorCount,
    #[error("profile not found")]
    ProfileNotFound,
    #[error("factor not found")]
    FactorNotFound,
    #[error("factor is referenced by a profile")]
    FactorInUse,
    #[error("credential required for factor '{0}'")]
    CredentialRequired(String),
    #[error("cannot remove the final recovery mechanism")]
    LastRecovery,
    #[error("corrupt or unsupported vault file")]
    Corrupt,
    #[error("unsupported vault format version")]
    UnsupportedVersion,
    #[error("authentication failed")]
    Auth,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] crypto::CryptoError),
    #[error("serialization error: {0}")]
    Codec(String),
    #[error("auth error: {0}")]
    AuthError(#[from] auth::AuthError),
}

#[derive(serde::Deserialize)]
struct VaultHeader {
    magic: [u8; 8],
    format_version: u16,
}

fn normalize_identifier(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_IDENTIFIER_LEN
        || trimmed.chars().any(char::is_control)
    {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn supported_version(version: u16) -> bool {
    (crate::MIN_SUPPORTED_VAULT_FORMAT_VERSION..=VAULT_FORMAT_VERSION).contains(&version)
}

fn matches_text(entry: &Entry, needle: &str) -> bool {
    entry.identifier.to_lowercase().contains(needle)
        || entry.title.to_lowercase().contains(needle)
        || entry.username.to_lowercase().contains(needle)
        || entry.url.to_lowercase().contains(needle)
        || entry.notes.to_lowercase().contains(needle)
        || entry.attributes.iter().any(|(key, value)| {
            key.to_lowercase().contains(needle) || value.to_lowercase().contains(needle)
        })
}

fn matches_filter(entry: &Entry, filter: &EntryFilter) -> bool {
    if let Some(identifier) = &filter.identifier {
        if entry.identifier != *identifier {
            return false;
        }
    }

    match (&filter.key, &filter.value) {
        (Some(key), value) => {
            let key = key.to_lowercase();
            let value = value.as_ref().map(|v| v.to_lowercase());
            let found = entry.attributes.iter().any(|(entry_key, entry_value)| {
                entry_key.to_lowercase() == key
                    && value
                        .as_ref()
                        .is_none_or(|needle| entry_value.to_lowercase().contains(needle))
            });
            if !found {
                return false;
            }
        }
        (None, Some(value)) => {
            let needle = value.to_lowercase();
            if !entry
                .attributes
                .values()
                .any(|entry_value| entry_value.to_lowercase().contains(&needle))
            {
                return false;
            }
        }
        (None, None) => {}
    }

    if let Some(query) = &filter.query {
        if !matches_text(entry, &query.to_lowercase()) {
            return false;
        }
    }

    true
}

struct Unlocked {
    imk: Key,
    vek: Key,
    entries: HashMap<String, Entry>,
}

/// In-memory vault manager. Owns the persistent (encrypted) representation and,
/// while unlocked, the IMK, VEK and decrypted entries.
pub struct Vault {
    path: PathBuf,
    file: VaultFile,
    unlocked: Option<Unlocked>,
    /// Verified factor keys for retained password factors. This cache is
    /// memory-only and is cleared on lock and reload.
    factor_cache: HashMap<String, Key>,
}

impl Vault {
    pub fn create(path: &Path, master_password: &str) -> Result<Self, VaultError> {
        if path.exists() {
            return Err(VaultError::AlreadyExists);
        }
        let vault_id = crypto::random_bytes::<16>();
        let imk = Key::generate();
        let vek = Key::generate();
        let master = master::create(master_password, &vault_id, &imk)?;
        let vek_kek = kdf::hkdf_sha256(imk.as_bytes(), &[], b"secretd/vek-kek")?;
        let wrapped_vek = key_wrapping::wrap(&vek_kek, &vek, &crypto::aad_vek(&vault_id))?;

        let file = VaultFile {
            magic: MAGIC,
            format_version: VAULT_FORMAT_VERSION,
            vault_id,
            master,
            wrapped_vek,
            factors: Vec::new(),
            profiles: Vec::new(),
            entries: Vec::new(),
        };
        let vault = Self {
            path: path.to_path_buf(),
            file,
            unlocked: Some(Unlocked {
                imk,
                vek,
                entries: HashMap::new(),
            }),
            factor_cache: HashMap::new(),
        };
        vault.write_file()?;
        Ok(vault)
    }

    pub fn load(path: &Path) -> Result<Self, VaultError> {
        let bytes = persistence::read(path)?;
        let file = Self::decode_file(&bytes)?;
        Self::validate(&file)?;
        Ok(Self {
            path: path.to_path_buf(),
            file,
            unlocked: None,
            factor_cache: HashMap::new(),
        })
    }

    fn decode_file(bytes: &[u8]) -> Result<VaultFile, VaultError> {
        let header: VaultHeader = Self::decode(bytes)?;
        if header.magic != MAGIC {
            return Err(VaultError::Corrupt);
        }
        if !supported_version(header.format_version) {
            return Err(VaultError::UnsupportedVersion);
        }
        if header.format_version == 5 {
            let legacy: VaultFileV5 = Self::decode(bytes)?;
            return Ok(legacy.upgrade());
        }
        Self::decode(bytes)
    }

    fn validate(file: &VaultFile) -> Result<(), VaultError> {
        if file.magic != MAGIC {
            return Err(VaultError::Corrupt);
        }
        if !supported_version(file.format_version) {
            return Err(VaultError::UnsupportedVersion);
        }

        let mut factor_ids = HashSet::with_capacity(file.factors.len());
        let mut factor_identifiers = HashSet::with_capacity(file.factors.len());
        for factor in &file.factors {
            if factor.format_version != VAULT_FORMAT_VERSION {
                return Err(VaultError::UnsupportedVersion);
            }
            if !factor_ids.insert(factor.id.as_str())
                || !factor_identifiers.insert(factor.identifier.as_str())
            {
                return Err(VaultError::Corrupt);
            }
            let has_mode = factor.password_mode.is_some();
            if has_mode != (factor.kind == FactorKind::Password) {
                return Err(VaultError::Corrupt);
            }
            if factor.kind.is_functional() != factor.protection.is_some() {
                return Err(VaultError::Corrupt);
            }
        }

        let mut profile_identifiers = HashSet::with_capacity(file.profiles.len());
        for profile in &file.profiles {
            if profile.format_version != VAULT_FORMAT_VERSION {
                return Err(VaultError::UnsupportedVersion);
            }
            if !profile_identifiers.insert(profile.identifier.as_str()) {
                return Err(VaultError::Corrupt);
            }
            if profile.factor_ids.is_empty() {
                return Err(VaultError::Corrupt);
            }
            let mut referenced = HashSet::with_capacity(profile.factor_ids.len());
            let mut functional = 0;
            for factor_id in &profile.factor_ids {
                if !referenced.insert(factor_id.as_str()) {
                    return Err(VaultError::Corrupt);
                }
                let factor = file
                    .factors
                    .iter()
                    .find(|factor| factor.id == *factor_id)
                    .ok_or(VaultError::Corrupt)?;
                if factor.kind.is_functional() {
                    functional += 1;
                }
            }
            if functional == 0 {
                return Err(VaultError::Corrupt);
            }
            if profile.wrapped_shares.len() != functional {
                return Err(VaultError::Corrupt);
            }
            let mut share_ids = HashSet::with_capacity(profile.wrapped_shares.len());
            for share in &profile.wrapped_shares {
                if !share_ids.insert(share.factor_id.as_str())
                    || !referenced.contains(share.factor_id.as_str())
                {
                    return Err(VaultError::Corrupt);
                }
                let factor = file
                    .factors
                    .iter()
                    .find(|factor| factor.id == share.factor_id)
                    .ok_or(VaultError::Corrupt)?;
                if !factor.kind.is_functional() {
                    return Err(VaultError::Corrupt);
                }
            }
        }
        Ok(())
    }

    /// Decode with the same configuration used by `bincode::serialize`, but
    /// bound allocations by the input length so corrupt length fields cannot
    /// request unbounded memory.
    fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, VaultError> {
        use bincode::Options;
        bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .allow_trailing_bytes()
            .with_limit(bytes.len() as u64)
            .deserialize(bytes)
            .map_err(|_| VaultError::Corrupt)
    }

    pub fn reload(&mut self) -> Result<(), VaultError> {
        let loaded = Self::load(&self.path)?;
        self.file = loaded.file;
        self.unlocked = None;
        self.factor_cache.clear();
        Ok(())
    }

    pub fn is_unlocked(&self) -> bool {
        self.unlocked.is_some()
    }

    pub fn profile_count(&self) -> usize {
        self.file.profiles.len()
    }

    /// Maximum unlock window over enabled profiles that contain a functional
    /// factor. Zero means MASTERKEY is always available.
    pub fn effective_unlock_window_secs(&self) -> u64 {
        self.file
            .profiles
            .iter()
            .filter(|profile| profile.enabled)
            .filter(|profile| {
                profile.factor_ids.iter().any(|factor_id| {
                    self.file
                        .factors
                        .iter()
                        .any(|factor| factor.id == *factor_id && factor.kind.is_functional())
                })
            })
            .map(|profile| profile.unlock_window_secs)
            .max()
            .unwrap_or(0)
    }

    /// MASTERKEY is denied only while an enabled usable profile exists and the
    /// screen idle time is below the effective unlock window.
    pub fn master_unlock_allowed(&self, screen_idle: Option<Duration>) -> bool {
        let has_usable_profile = self.file.profiles.iter().any(|profile| {
            profile.enabled
                && profile.factor_ids.iter().any(|factor_id| {
                    self.file
                        .factors
                        .iter()
                        .any(|factor| factor.id == *factor_id && factor.kind.is_functional())
                })
        });
        if !has_usable_profile {
            return true;
        }
        match screen_idle {
            Some(idle) => idle.as_secs() >= self.effective_unlock_window_secs(),
            None => true,
        }
    }

    pub fn factor_count(&self) -> usize {
        self.file.factors.len()
    }

    pub fn entry_count(&self) -> usize {
        self.unlocked.as_ref().map_or(0, |u| u.entries.len())
    }

    pub fn unlock_master(&mut self, password: &str) -> Result<(), VaultError> {
        let imk = master::recover(password, &self.file.vault_id, &self.file.master)
            .map_err(|_| VaultError::Auth)?;
        self.factor_cache.clear();
        self.finish_unlock(imk)
    }

    pub fn unlock_profile(
        &mut self,
        profile_id: &str,
        credentials: &[FactorCredential],
    ) -> Result<(), VaultError> {
        let profile = self
            .file
            .profiles
            .iter()
            .find(|p| p.id == profile_id)
            .cloned()
            .ok_or(VaultError::ProfileNotFound)?;
        if !profile.enabled {
            return Err(VaultError::Auth);
        }
        let factor_keys = self.resolve_factor_keys(&profile.factor_ids, credentials, true)?;
        let imk = profile
            .unlock(&self.file.vault_id, &factor_keys)
            .map_err(|_| VaultError::Auth)?;
        self.finish_unlock(imk)?;
        self.cache_retained_keys(&profile.factor_ids, &factor_keys);
        Ok(())
    }

    /// Resolve a verified key for every functional factor referenced by a
    /// profile. Retained password factors may use the in-memory cache.
    fn resolve_factor_keys(
        &self,
        factor_ids: &[String],
        credentials: &[FactorCredential],
        allow_cache: bool,
    ) -> Result<HashMap<String, Key>, VaultError> {
        let mut supplied = HashMap::with_capacity(credentials.len());
        for credential in credentials {
            if supplied
                .insert(credential.factor_id.as_str(), credential.secret.as_slice())
                .is_some()
            {
                return Err(VaultError::FactorCount);
            }
            if !factor_ids.iter().any(|id| id == &credential.factor_id) {
                return Err(VaultError::FactorCount);
            }
        }

        let mut keys = HashMap::new();
        let mut used = HashSet::new();
        for factor_id in factor_ids {
            let factor = self
                .file
                .factors
                .iter()
                .find(|factor| factor.id == *factor_id)
                .ok_or(VaultError::Corrupt)?;
            if !factor.kind.is_functional() {
                if supplied.contains_key(factor_id.as_str()) {
                    return Err(VaultError::FactorCount);
                }
                continue;
            }
            if let Some(secret) = supplied.get(factor_id.as_str()) {
                let key = factor
                    .unlock_key(secret, &self.file.vault_id)
                    .map_err(|_| VaultError::Auth)?;
                keys.insert(factor.id.clone(), key);
                used.insert(factor.id.as_str());
            } else if allow_cache && factor.password_mode == Some(PasswordMode::Retained) {
                let key = self
                    .factor_cache
                    .get(&factor.id)
                    .cloned()
                    .ok_or_else(|| VaultError::CredentialRequired(factor.identifier.clone()))?;
                keys.insert(factor.id.clone(), key);
            } else {
                return Err(VaultError::CredentialRequired(factor.identifier.clone()));
            }
        }
        if used.len() != supplied.len() {
            return Err(VaultError::FactorCount);
        }
        Ok(keys)
    }

    fn cache_retained_keys(&mut self, factor_ids: &[String], factor_keys: &HashMap<String, Key>) {
        for factor_id in factor_ids {
            let Some(factor) = self
                .file
                .factors
                .iter()
                .find(|factor| factor.id == *factor_id)
            else {
                continue;
            };
            if factor.password_mode == Some(PasswordMode::Retained) {
                if let Some(key) = factor_keys.get(&factor.id) {
                    self.factor_cache.insert(factor.id.clone(), key.clone());
                }
            }
        }
    }

    fn finish_unlock(&mut self, imk: Key) -> Result<(), VaultError> {
        let vek_kek = kdf::hkdf_sha256(imk.as_bytes(), &[], b"secretd/vek-kek")?;
        let vek = key_wrapping::unwrap(
            &vek_kek,
            &self.file.wrapped_vek,
            &crypto::aad_vek(&self.file.vault_id),
        )
        .map_err(|_| VaultError::Corrupt)?;

        let mut entries = HashMap::with_capacity(self.file.entries.len());
        for encrypted in &self.file.entries {
            let aad = crypto::aad_entry(&self.file.vault_id, &encrypted.id);
            let plaintext = Zeroizing::new(
                encryption::decrypt(&vek, &encrypted.nonce, &encrypted.ciphertext, &aad)
                    .map_err(|_| VaultError::Corrupt)?,
            );
            let entry: Entry = Self::decode(&plaintext)?;
            if entry.format_version != VAULT_FORMAT_VERSION {
                return Err(VaultError::UnsupportedVersion);
            }
            if entry.id != encrypted.id {
                return Err(VaultError::Corrupt);
            }
            entries.insert(entry.id.clone(), entry);
        }

        let unique: HashSet<&str> = entries.values().map(|e| e.identifier.as_str()).collect();
        if unique.len() != entries.len() {
            return Err(VaultError::Corrupt);
        }

        self.file.format_version = VAULT_FORMAT_VERSION;
        self.unlocked = Some(Unlocked { imk, vek, entries });
        Ok(())
    }

    pub fn lock(&mut self) {
        self.unlocked = None;
        self.factor_cache.clear();
    }

    fn unlocked(&self) -> Result<&Unlocked, VaultError> {
        self.unlocked.as_ref().ok_or(VaultError::Locked)
    }

    fn unlocked_mut(&mut self) -> Result<&mut Unlocked, VaultError> {
        self.unlocked.as_mut().ok_or(VaultError::Locked)
    }

    fn identifier_conflict(
        &self,
        identifier: &str,
        except_id: Option<&str>,
    ) -> Result<bool, VaultError> {
        Ok(self
            .unlocked()?
            .entries
            .values()
            .any(|entry| entry.identifier == identifier && except_id != Some(entry.id.as_str())))
    }

    fn id_for_identifier(&self, identifier: &str) -> Result<String, VaultError> {
        self.unlocked()?
            .entries
            .values()
            .find(|entry| entry.identifier == identifier)
            .map(|entry| entry.id.clone())
            .ok_or(VaultError::EntryNotFound)
    }

    pub fn add_entry(&mut self, input: EntryInput) -> Result<String, VaultError> {
        self.unlocked()?;
        let identifier =
            normalize_identifier(&input.identifier).ok_or(VaultError::InvalidIdentifier)?;
        if self.identifier_conflict(&identifier, None)? {
            return Err(VaultError::IdentifierExists);
        }
        let id = new_id();
        let now = now_unix();
        let entry = Entry {
            id: id.clone(),
            identifier,
            title: input.title,
            username: input.username,
            password: input.password,
            url: input.url,
            notes: input.notes,
            attributes: input.attributes,
            created: now,
            modified: now,
            format_version: VAULT_FORMAT_VERSION,
        };
        self.unlocked_mut()?.entries.insert(id.clone(), entry);
        self.save()?;
        Ok(id)
    }

    pub fn get_entry(&self, id: &str) -> Result<EntryView, VaultError> {
        self.unlocked()?
            .entries
            .get(id)
            .map(Entry::view)
            .ok_or(VaultError::EntryNotFound)
    }

    pub fn get_entry_by_identifier(&self, identifier: &str) -> Result<EntryView, VaultError> {
        self.unlocked()?
            .entries
            .values()
            .find(|entry| entry.identifier == identifier)
            .map(Entry::view)
            .ok_or(VaultError::EntryNotFound)
    }

    pub fn edit_entry(&mut self, id: &str, input: EntryInput) -> Result<(), VaultError> {
        self.unlocked()?;
        let identifier =
            normalize_identifier(&input.identifier).ok_or(VaultError::InvalidIdentifier)?;
        if self.identifier_conflict(&identifier, Some(id))? {
            return Err(VaultError::IdentifierExists);
        }
        {
            let entry = self
                .unlocked_mut()?
                .entries
                .get_mut(id)
                .ok_or(VaultError::EntryNotFound)?;
            entry.identifier = identifier;
            entry.title = input.title;
            entry.username = input.username;
            entry.password = input.password;
            entry.url = input.url;
            entry.notes = input.notes;
            entry.attributes = input.attributes;
            entry.modified = now_unix();
        }
        self.save()
    }

    pub fn edit_entry_by_identifier(
        &mut self,
        identifier: &str,
        input: EntryInput,
    ) -> Result<(), VaultError> {
        let id = self.id_for_identifier(identifier)?;
        self.edit_entry(&id, input)
    }

    pub fn delete_entry(&mut self, id: &str) -> Result<(), VaultError> {
        if self.unlocked_mut()?.entries.remove(id).is_none() {
            return Err(VaultError::EntryNotFound);
        }
        self.save()
    }

    pub fn delete_entry_by_identifier(&mut self, identifier: &str) -> Result<(), VaultError> {
        let id = self.id_for_identifier(identifier)?;
        self.delete_entry(&id)
    }

    pub fn search_entries(&self, query: &str) -> Result<Vec<EntrySummary>, VaultError> {
        self.find_entries(&EntryFilter {
            query: Some(query.to_string()),
            ..EntryFilter::default()
        })
    }

    /// Search decrypted entries with structured filters combined using AND.
    pub fn find_entries(&self, filter: &EntryFilter) -> Result<Vec<EntrySummary>, VaultError> {
        let mut out: Vec<EntrySummary> = self
            .unlocked()?
            .entries
            .values()
            .filter(|entry| matches_filter(entry, filter))
            .map(Entry::summary)
            .collect();
        out.sort_by(|a, b| {
            a.title
                .cmp(&b.title)
                .then_with(|| a.identifier.cmp(&b.identifier))
        });
        Ok(out)
    }

    pub fn list_entries(&self) -> Result<Vec<EntrySummary>, VaultError> {
        let mut out: Vec<EntrySummary> = self
            .unlocked()?
            .entries
            .values()
            .map(Entry::summary)
            .collect();
        out.sort_by(|a, b| {
            a.title
                .cmp(&b.title)
                .then_with(|| a.identifier.cmp(&b.identifier))
        });
        Ok(out)
    }

    fn profile_identifier_conflict(&self, identifier: &str, except_id: Option<&str>) -> bool {
        self.file.profiles.iter().any(|profile| {
            profile.identifier == identifier && except_id != Some(profile.id.as_str())
        })
    }

    fn profile_id_for_identifier(&self, identifier: &str) -> Result<String, VaultError> {
        manager::find_by_identifier(&self.file.profiles, identifier)
            .map(|profile| profile.id.clone())
            .ok_or(VaultError::ProfileNotFound)
    }

    fn factor_identifier_conflict(&self, identifier: &str, except_id: Option<&str>) -> bool {
        self.file
            .factors
            .iter()
            .any(|factor| factor.identifier == identifier && except_id != Some(factor.id.as_str()))
    }

    fn factor_by_id(&self, id: &str) -> Option<&Factor> {
        self.file.factors.iter().find(|factor| factor.id == id)
    }

    fn factor_index(&self, id: &str) -> Option<usize> {
        self.file.factors.iter().position(|factor| factor.id == id)
    }

    fn factor_profile_count(&self, factor_id: &str) -> usize {
        self.file
            .profiles
            .iter()
            .filter(|profile| profile.factor_ids.iter().any(|id| id == factor_id))
            .count()
    }

    fn factor_profile_counts(&self) -> HashMap<String, usize> {
        self.file
            .factors
            .iter()
            .map(|factor| (factor.id.clone(), self.factor_profile_count(&factor.id)))
            .collect()
    }

    pub fn add_factor(
        &mut self,
        input: FactorInput,
        secret: Option<&[u8]>,
    ) -> Result<String, VaultError> {
        self.unlocked()?;
        let identifier =
            normalize_identifier(&input.identifier).ok_or(VaultError::InvalidFactorIdentifier)?;
        if self.factor_identifier_conflict(&identifier, None) {
            return Err(VaultError::FactorIdentifierExists);
        }
        let id = new_id();
        let mut input = input;
        input.identifier = identifier;
        let factor = Factor::new(id.clone(), input, secret, &self.file.vault_id)?;
        let retained_key = if factor.password_mode == Some(PasswordMode::Retained) {
            match secret {
                Some(secret) => Some(
                    factor
                        .unlock_key(secret, &self.file.vault_id)
                        .map_err(|_| VaultError::Auth)?,
                ),
                None => None,
            }
        } else {
            None
        };
        self.file.factors.push(factor);
        self.save()?;
        if let Some(key) = retained_key {
            self.factor_cache.insert(id.clone(), key);
        }
        Ok(id)
    }

    pub fn edit_factor(
        &mut self,
        id: &str,
        identifier: Option<String>,
        name: Option<String>,
        description: Option<String>,
        password_mode: Option<PasswordMode>,
    ) -> Result<(), VaultError> {
        self.update_factor(
            id,
            FactorUpdate {
                identifier,
                name,
                description,
                password_mode,
                ..Default::default()
            },
        )
    }

    pub fn change_factor_secret(
        &mut self,
        id: &str,
        old_secret: &[u8],
        new_secret: &[u8],
    ) -> Result<(), VaultError> {
        self.update_factor(
            id,
            FactorUpdate {
                old_secret: Some(old_secret),
                new_secret: Some(new_secret),
                ..Default::default()
            },
        )
    }

    /// Apply metadata and/or secret changes in one operation so a failed
    /// validation cannot leave a partially updated factor.
    pub fn update_factor(&mut self, id: &str, update: FactorUpdate<'_>) -> Result<(), VaultError> {
        let FactorUpdate {
            identifier,
            name,
            description,
            password_mode,
            old_secret,
            new_secret,
        } = update;
        self.unlocked()?;
        let index = self.factor_index(id).ok_or(VaultError::FactorNotFound)?;
        let factor = self.file.factors[index].clone();
        if old_secret.is_some() != new_secret.is_some() {
            return Err(VaultError::FactorCount);
        }

        let new_identifier = match identifier {
            Some(identifier) => {
                let identifier =
                    normalize_identifier(&identifier).ok_or(VaultError::InvalidFactorIdentifier)?;
                if self.factor_identifier_conflict(&identifier, Some(id)) {
                    return Err(VaultError::FactorIdentifierExists);
                }
                identifier
            }
            None => factor.identifier.clone(),
        };
        let new_name = name.unwrap_or_else(|| factor.name.clone());
        let new_description = description.unwrap_or_else(|| factor.description.clone());
        if password_mode.is_some() && factor.kind != FactorKind::Password {
            return Err(VaultError::AuthError(auth::AuthError::InvalidFactor(
                "only password factors use a password mode".into(),
            )));
        }
        let new_mode = password_mode.or(factor.password_mode);
        if new_mode.is_some() != (factor.kind == FactorKind::Password) {
            return Err(VaultError::AuthError(auth::AuthError::InvalidFactor(
                "password mode does not match factor type".into(),
            )));
        }

        match (old_secret, new_secret) {
            (Some(old_secret), Some(new_secret)) => {
                if !factor.kind.is_functional() {
                    return Err(VaultError::AuthError(auth::AuthError::UnsupportedFactor(
                        factor.kind.to_string(),
                    )));
                }
                let old_key = factor
                    .unlock_key(old_secret, &self.file.vault_id)
                    .map_err(|_| VaultError::Auth)?;
                let replacement = Factor::new(
                    factor.id.clone(),
                    FactorInput {
                        identifier: new_identifier,
                        name: new_name,
                        description: new_description,
                        kind: factor.kind,
                        password_mode: new_mode,
                    },
                    Some(new_secret),
                    &self.file.vault_id,
                )?;
                let new_key = replacement
                    .unlock_key(new_secret, &self.file.vault_id)
                    .map_err(|_| VaultError::Auth)?;

                let mut profiles = Vec::with_capacity(self.file.profiles.len());
                for profile in &self.file.profiles {
                    profiles.push(profile.rewrap_factor_share(
                        &self.file.vault_id,
                        id,
                        &old_key,
                        &new_key,
                    )?);
                }
                self.file.profiles = profiles;
                self.file.factors[index] = replacement;
                if new_mode == Some(PasswordMode::Retained) {
                    self.factor_cache.insert(id.to_string(), new_key);
                } else {
                    self.factor_cache.remove(id);
                }
            }
            (None, None) => {
                {
                    let factor = &mut self.file.factors[index];
                    factor.identifier = new_identifier;
                    factor.name = new_name;
                    factor.description = new_description;
                    factor.password_mode = new_mode;
                }
                if new_mode == Some(PasswordMode::Session) {
                    self.factor_cache.remove(id);
                }
            }
            _ => unreachable!("secret presence was checked above"),
        }

        self.save()
    }

    pub fn delete_factor(&mut self, id: &str) -> Result<(), VaultError> {
        self.unlocked()?;
        let index = self.factor_index(id).ok_or(VaultError::FactorNotFound)?;
        if self.factor_profile_count(id) > 0 {
            return Err(VaultError::FactorInUse);
        }
        self.file.factors.remove(index);
        self.factor_cache.remove(id);
        self.save()
    }

    pub fn list_factors(&self) -> Vec<FactorSummary> {
        let counts = self.factor_profile_counts();
        let mut factors = self
            .file
            .factors
            .iter()
            .map(|factor| {
                factor.summary(
                    self.factor_cache.contains_key(&factor.id),
                    counts.get(&factor.id).copied().unwrap_or(0),
                )
            })
            .collect::<Vec<_>>();
        factors.sort_by(|a, b| a.identifier.cmp(&b.identifier));
        factors
    }

    /// Create a profile from existing factor entities. Credentials are bound to
    /// factor ids; retained password factors may use the in-memory cache.
    pub fn create_profile(
        &mut self,
        identifier: String,
        name: String,
        description: String,
        factor_ids: &[String],
        credentials: &[FactorCredential],
    ) -> Result<String, VaultError> {
        self.create_profile_with_window(identifier, name, description, factor_ids, credentials, 0)
    }

    pub fn create_profile_with_window(
        &mut self,
        identifier: String,
        name: String,
        description: String,
        factor_ids: &[String],
        credentials: &[FactorCredential],
        unlock_window_secs: u64,
    ) -> Result<String, VaultError> {
        self.unlocked()?;
        if factor_ids.is_empty() {
            return Err(VaultError::FactorCount);
        }
        let mut seen = HashSet::with_capacity(factor_ids.len());
        for factor_id in factor_ids {
            if !seen.insert(factor_id.as_str()) {
                return Err(VaultError::FactorCount);
            }
        }
        let factors = factor_ids
            .iter()
            .map(|id| {
                self.factor_by_id(id)
                    .cloned()
                    .ok_or(VaultError::FactorNotFound)
            })
            .collect::<Result<Vec<_>, _>>()?;
        if !factors.iter().any(|factor| factor.kind.is_functional()) {
            return Err(VaultError::NoFunctionalFactor);
        }
        let identifier =
            normalize_identifier(&identifier).ok_or(VaultError::InvalidProfileIdentifier)?;
        if self.profile_identifier_conflict(&identifier, None) {
            return Err(VaultError::ProfileIdentifierExists);
        }
        let factor_keys = self.resolve_factor_keys(factor_ids, credentials, true)?;
        let id = new_id();
        let imk = self.unlocked()?.imk.clone();
        let profile = Profile::create(
            ProfileInput {
                id: id.clone(),
                identifier,
                name,
                description,
                unlock_window_secs,
            },
            &self.file.vault_id,
            &imk,
            &factors,
            &factor_keys,
        )?;
        self.file.profiles.push(profile);
        self.save()?;
        self.cache_retained_keys(factor_ids, &factor_keys);
        Ok(id)
    }

    pub fn update_profile(
        &mut self,
        id: &str,
        identifier: Option<String>,
        name: Option<String>,
        description: Option<String>,
        unlock_window_secs: Option<u64>,
    ) -> Result<(), VaultError> {
        self.unlocked()?;
        let index = self
            .file
            .profiles
            .iter()
            .position(|profile| profile.id == id)
            .ok_or(VaultError::ProfileNotFound)?;
        let new_identifier = match identifier {
            Some(identifier) => {
                let identifier = normalize_identifier(&identifier)
                    .ok_or(VaultError::InvalidProfileIdentifier)?;
                if self.profile_identifier_conflict(&identifier, Some(id)) {
                    return Err(VaultError::ProfileIdentifierExists);
                }
                Some(identifier)
            }
            None => None,
        };
        let profile = &mut self.file.profiles[index];
        if let Some(identifier) = new_identifier {
            profile.identifier = identifier;
        }
        if let Some(name) = name {
            profile.name = name;
        }
        if let Some(description) = description {
            profile.description = description;
        }
        if let Some(unlock_window_secs) = unlock_window_secs {
            profile.unlock_window_secs = unlock_window_secs;
        }
        self.save()
    }

    pub fn delete_profile(&mut self, id: &str) -> Result<(), VaultError> {
        self.unlocked()?;
        if manager::find(&self.file.profiles, id).is_none() {
            return Err(VaultError::ProfileNotFound);
        }
        // The MASTERKEYS wrapper is always present, so it is always a valid
        // recovery path.
        if !manager::can_remove(&self.file.profiles, id, true) {
            return Err(VaultError::LastRecovery);
        }
        manager::remove(&mut self.file.profiles, id);
        self.save()
    }

    pub fn delete_profile_by_identifier(&mut self, identifier: &str) -> Result<(), VaultError> {
        let id = self.profile_id_for_identifier(identifier)?;
        self.delete_profile(&id)
    }

    pub fn set_profile_enabled(&mut self, id: &str, enabled: bool) -> Result<(), VaultError> {
        self.unlocked()?;
        {
            let profile = self
                .file
                .profiles
                .iter_mut()
                .find(|p| p.id == id)
                .ok_or(VaultError::ProfileNotFound)?;
            profile.enabled = enabled;
        }
        self.save()
    }

    pub fn set_profile_enabled_by_identifier(
        &mut self,
        identifier: &str,
        enabled: bool,
    ) -> Result<(), VaultError> {
        let id = self.profile_id_for_identifier(identifier)?;
        self.set_profile_enabled(&id, enabled)
    }

    pub fn list_profiles(&self) -> Vec<ProfileSummary> {
        let cached_ids = self.factor_cache.keys().cloned().collect::<HashSet<_>>();
        let counts = self.factor_profile_counts();
        self.file
            .profiles
            .iter()
            .map(|profile| profile.summary(&self.file.factors, &cached_ids, &counts))
            .collect()
    }

    pub fn save(&mut self) -> Result<(), VaultError> {
        let vault_id = self.file.vault_id;
        let mut encrypted = Vec::new();
        {
            let unlocked = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
            encrypted.reserve(unlocked.entries.len());
            for entry in unlocked.entries.values() {
                let aad = crypto::aad_entry(&vault_id, &entry.id);
                let plaintext = Zeroizing::new(
                    bincode::serialize(entry).map_err(|e| VaultError::Codec(e.to_string()))?,
                );
                let (nonce, ciphertext) = encryption::encrypt(&unlocked.vek, &plaintext, &aad)?;
                encrypted.push(EncryptedEntry {
                    id: entry.id.clone(),
                    nonce,
                    ciphertext,
                });
            }
        }
        self.file.entries = encrypted;
        self.write_file()
    }

    fn write_file(&self) -> Result<(), VaultError> {
        let bytes = bincode::serialize(&self.file).map_err(|e| VaultError::Codec(e.to_string()))?;
        persistence::write_atomic(&self.path, &bytes)
    }

    pub fn backup(&mut self, destination: &Path) -> Result<(), VaultError> {
        if self.unlocked.is_some() {
            self.save()?;
        }
        let bytes = persistence::read(&self.path)?;
        persistence::write_atomic(destination, &bytes)
    }

    pub fn restore(&mut self, source: &Path) -> Result<(), VaultError> {
        let bytes = persistence::read(source)?;
        let file = Self::decode_file(&bytes)?;
        Self::validate(&file)?;
        persistence::write_atomic(&self.path, &bytes)?;
        self.file = file;
        self.unlocked = None;
        self.factor_cache.clear();
        Ok(())
    }
}

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::auth::{
    self, manager, master,
    profile::{Profile, ProfileSummary},
};
use crate::crypto::{self, encryption, kdf, key_wrapping, Key};
use crate::vault::entry::{
    new_id, now_unix, Entry, EntryFilter, EntryInput, EntrySummary, EntryView, MAX_IDENTIFIER_LEN,
};
use crate::vault::format::{EncryptedEntry, VaultFile, MAGIC};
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
    #[error("profile not found")]
    ProfileNotFound,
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

/// Entry layout written by container format version 1 (before user-supplied
/// identifiers existed). Used only to read and migrate legacy vaults.
#[derive(serde::Deserialize)]
struct LegacyEntry {
    id: String,
    title: String,
    username: String,
    password: String,
    url: String,
    notes: String,
    attributes: BTreeMap<String, String>,
    created: u64,
    modified: u64,
    format_version: u16,
}

impl LegacyEntry {
    fn migrate(self) -> Result<Entry, VaultError> {
        if self.format_version != crate::MIN_SUPPORTED_VAULT_FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion);
        }
        let identifier = self.id.clone();
        Ok(Entry {
            id: self.id,
            identifier,
            title: self.title,
            username: self.username,
            password: self.password,
            url: self.url,
            notes: self.notes,
            attributes: self.attributes,
            created: self.created,
            modified: self.modified,
            format_version: VAULT_FORMAT_VERSION,
        })
    }
}

fn normalize_identifier(raw: &str) -> Result<String, VaultError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_IDENTIFIER_LEN
        || trimmed.chars().any(char::is_control)
    {
        return Err(VaultError::InvalidIdentifier);
    }
    Ok(trimmed.to_string())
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
        };
        vault.write_file()?;
        Ok(vault)
    }

    pub fn load(path: &Path) -> Result<Self, VaultError> {
        let bytes = persistence::read(path)?;
        let file: VaultFile = Self::decode(&bytes)?;
        Self::validate(&file)?;
        Ok(Self {
            path: path.to_path_buf(),
            file,
            unlocked: None,
        })
    }

    fn validate(file: &VaultFile) -> Result<(), VaultError> {
        if file.magic != MAGIC {
            return Err(VaultError::Corrupt);
        }
        if !supported_version(file.format_version) {
            return Err(VaultError::UnsupportedVersion);
        }
        let unsupported = file
            .profiles
            .iter()
            .any(|p| !supported_version(p.format_version));
        if unsupported {
            return Err(VaultError::UnsupportedVersion);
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
        Ok(())
    }

    pub fn is_unlocked(&self) -> bool {
        self.unlocked.is_some()
    }

    pub fn profile_count(&self) -> usize {
        self.file.profiles.len()
    }

    pub fn entry_count(&self) -> usize {
        self.unlocked.as_ref().map_or(0, |u| u.entries.len())
    }

    pub fn unlock_master(&mut self, password: &str) -> Result<(), VaultError> {
        let imk = master::recover(password, &self.file.vault_id, &self.file.master)
            .map_err(|_| VaultError::Auth)?;
        self.finish_unlock(imk)
    }

    pub fn unlock_profile(
        &mut self,
        profile_id: &str,
        credentials: &[String],
    ) -> Result<(), VaultError> {
        let profile = self
            .file
            .profiles
            .iter()
            .find(|p| p.id == profile_id)
            .ok_or(VaultError::ProfileNotFound)?;
        if !profile.enabled {
            return Err(VaultError::Auth);
        }
        let imk = profile
            .unlock(&self.file.vault_id, credentials)
            .map_err(|_| VaultError::Auth)?;
        self.finish_unlock(imk)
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
        let legacy = self.file.format_version < VAULT_FORMAT_VERSION;
        for encrypted in &self.file.entries {
            let aad = crypto::aad_entry(&self.file.vault_id, &encrypted.id);
            let plaintext = Zeroizing::new(
                encryption::decrypt(&vek, &encrypted.nonce, &encrypted.ciphertext, &aad)
                    .map_err(|_| VaultError::Corrupt)?,
            );
            let entry = if legacy {
                Self::decode::<LegacyEntry>(&plaintext)?.migrate()?
            } else {
                let entry: Entry = Self::decode(&plaintext)?;
                if entry.format_version != VAULT_FORMAT_VERSION {
                    return Err(VaultError::UnsupportedVersion);
                }
                entry
            };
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
        let identifier = normalize_identifier(&input.identifier)?;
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
        let identifier = normalize_identifier(&input.identifier)?;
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

    pub fn create_password_profile(
        &mut self,
        name: String,
        description: String,
        password: &str,
    ) -> Result<String, VaultError> {
        self.create_password_profile_factors(name, description, &[password.to_string()])
    }

    pub fn create_password_profile_factors(
        &mut self,
        name: String,
        description: String,
        passwords: &[String],
    ) -> Result<String, VaultError> {
        let id = new_id();
        let profile = {
            let unlocked = self.unlocked()?;
            Profile::create_password_factors(
                id.clone(),
                name,
                description,
                &self.file.vault_id,
                &unlocked.imk,
                passwords,
            )?
        };
        self.file.profiles.push(profile);
        self.save()?;
        Ok(id)
    }

    pub fn change_profile_password(
        &mut self,
        id: &str,
        old_password: &str,
        new_password: &str,
    ) -> Result<(), VaultError> {
        self.unlocked()?;
        let updated = {
            let profile =
                manager::find(&self.file.profiles, id).ok_or(VaultError::ProfileNotFound)?;
            profile.change_password(&self.file.vault_id, old_password, new_password)?
        };
        if let Some(slot) = self.file.profiles.iter_mut().find(|p| p.id == id) {
            *slot = updated;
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

    pub fn list_profiles(&self) -> Vec<ProfileSummary> {
        self.file.profiles.iter().map(Profile::summary).collect()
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
        let file: VaultFile = Self::decode(&bytes)?;
        Self::validate(&file)?;
        persistence::write_atomic(&self.path, &bytes)?;
        self.file = file;
        self.unlocked = None;
        Ok(())
    }
}

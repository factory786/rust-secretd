use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// A decrypted vault entry. Sensitive string fields are zeroized on drop.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Entry {
    pub id: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    pub attributes: BTreeMap<String, String>,
    pub created: u64,
    pub modified: u64,
    pub format_version: u16,
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
        self.notes.zeroize();
        for value in self.attributes.values_mut() {
            value.zeroize();
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct EntryInput {
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    pub attributes: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct EntrySummary {
    pub id: String,
    pub title: String,
    pub username: String,
    pub url: String,
}

/// A full entry returned to an authorized client. Zeroized on drop.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct EntryView {
    pub id: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    pub attributes: BTreeMap<String, String>,
    pub created: u64,
    pub modified: u64,
}

impl Drop for EntryView {
    fn drop(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
        self.notes.zeroize();
        for value in self.attributes.values_mut() {
            value.zeroize();
        }
    }
}

impl Entry {
    pub fn summary(&self) -> EntrySummary {
        EntrySummary {
            id: self.id.clone(),
            title: self.title.clone(),
            username: self.username.clone(),
            url: self.url.clone(),
        }
    }

    pub fn view(&self) -> EntryView {
        EntryView {
            id: self.id.clone(),
            title: self.title.clone(),
            username: self.username.clone(),
            password: self.password.clone(),
            url: self.url.clone(),
            notes: self.notes.clone(),
            attributes: self.attributes.clone(),
            created: self.created,
            modified: self.modified,
        }
    }
}

pub fn new_id() -> String {
    let bytes = crate::crypto::random_bytes::<16>();
    let mut out = String::with_capacity(32);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

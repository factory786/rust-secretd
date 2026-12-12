use std::fs;

use secretd::vault::entry::EntryInput;
use secretd::vault::store::{Vault, VaultError};
use tempfile::tempdir;

fn input(title: &str, password: &str) -> EntryInput {
    EntryInput {
        title: title.into(),
        username: "user".into(),
        password: password.into(),
        url: "https://example.test".into(),
        notes: String::new(),
        attributes: Default::default(),
    }
}

#[test]
fn create_unlock_persist_and_wrong_password() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");

    {
        let mut vault = Vault::create(&path, "master").unwrap();
        let id = vault.add_entry(input("mail", "s3cret")).unwrap();
        assert_eq!(vault.get_entry(&id).unwrap().password, "s3cret");
        vault.lock();
        assert!(matches!(
            vault.add_entry(input("x", "y")),
            Err(VaultError::Locked)
        ));
    }

    let mut vault = Vault::load(&path).unwrap();
    assert!(!vault.is_unlocked());
    vault.unlock_master("master").unwrap();
    let entries = vault.list_entries().unwrap();
    assert_eq!(entries.len(), 1);
    let id = entries[0].id.clone();
    assert_eq!(vault.get_entry(&id).unwrap().password, "s3cret");

    vault.lock();
    assert!(vault.unlock_master("wrong").is_err());
    assert!(!vault.is_unlocked());
}

#[test]
fn vault_file_does_not_contain_plaintext() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();
    vault
        .add_entry(input("mail", "UNIQUE_SECRET_VALUE"))
        .unwrap();

    let bytes = fs::read(&path).unwrap();
    let needle = b"UNIQUE_SECRET_VALUE";
    assert!(!bytes.windows(needle.len()).any(|window| window == needle));
}

#[test]
fn profiles_recover_same_imk_independently() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();
    let id = vault.add_entry(input("mail", "pw")).unwrap();

    let profile1 = vault
        .create_password_profile("p1".into(), String::new(), "pass1")
        .unwrap();
    let profile2 = vault
        .create_password_profile("p2".into(), String::new(), "pass2")
        .unwrap();

    vault.lock();
    vault
        .unlock_profile(&profile1, &["pass1".to_string()])
        .unwrap();
    assert_eq!(vault.get_entry(&id).unwrap().password, "pw");

    vault.lock();
    vault
        .unlock_profile(&profile2, &["pass2".to_string()])
        .unwrap();
    assert_eq!(vault.get_entry(&id).unwrap().password, "pw");

    // Removing one profile leaves the other usable.
    vault.lock();
    vault.unlock_master("master").unwrap();
    vault.delete_profile(&profile1).unwrap();
    vault.lock();
    vault
        .unlock_profile(&profile2, &["pass2".to_string()])
        .unwrap();
    assert_eq!(vault.get_entry(&id).unwrap().password, "pw");

    vault.lock();
    assert!(vault
        .unlock_profile(&profile1, &["pass1".to_string()])
        .is_err());
}

#[test]
fn wrong_profile_password_fails() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();
    let profile = vault
        .create_password_profile("p".into(), String::new(), "right")
        .unwrap();
    vault.lock();
    assert!(vault
        .unlock_profile(&profile, &["wrong".to_string()])
        .is_err());
    assert!(!vault.is_unlocked());
}

#[test]
fn lock_clears_entries() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();
    vault.add_entry(input("a", "b")).unwrap();
    assert_eq!(vault.entry_count(), 1);
    vault.lock();
    assert_eq!(vault.entry_count(), 0);
    assert!(matches!(vault.list_entries(), Err(VaultError::Locked)));
}

#[test]
fn backup_and_restore() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let backup = dir.path().join("backup.bin");

    let mut vault = Vault::create(&path, "master").unwrap();
    vault.add_entry(input("a", "b")).unwrap();
    vault.backup(&backup).unwrap();
    vault.add_entry(input("c", "d")).unwrap();
    assert_eq!(vault.list_entries().unwrap().len(), 2);

    vault.restore(&backup).unwrap();
    assert!(!vault.is_unlocked());
    vault.unlock_master("master").unwrap();
    assert_eq!(vault.list_entries().unwrap().len(), 1);
}

#[test]
fn tampering_is_detected() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();
    vault.add_entry(input("a", "b")).unwrap();
    drop(vault);

    let mut bytes = fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    fs::write(&path, &bytes).unwrap();

    if let Ok(mut vault) = Vault::load(&path) {
        assert!(vault.unlock_master("master").is_err());
    }
}

#[test]
fn changing_profile_password_keeps_entries_readable() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();
    let id = vault.add_entry(input("mail", "pw")).unwrap();
    let profile = vault
        .create_password_profile("p".into(), String::new(), "old")
        .unwrap();

    vault
        .change_profile_password(&profile, "old", "new")
        .unwrap();
    vault.lock();
    assert!(vault
        .unlock_profile(&profile, &["old".to_string()])
        .is_err());
    vault
        .unlock_profile(&profile, &["new".to_string()])
        .unwrap();
    assert_eq!(vault.get_entry(&id).unwrap().password, "pw");
}

#[test]
fn multi_factor_profile_requires_all_passwords() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();
    let id = vault.add_entry(input("mail", "pw")).unwrap();

    let profile = vault
        .create_password_profile_factors(
            "multi".into(),
            String::new(),
            &["first".to_string(), "second".to_string()],
        )
        .unwrap();

    vault.lock();
    // Missing one factor fails.
    assert!(vault
        .unlock_profile(&profile, &["first".to_string()])
        .is_err());
    // One wrong factor fails.
    assert!(vault
        .unlock_profile(&profile, &["first".to_string(), "wrong".to_string()])
        .is_err());
    assert!(!vault.is_unlocked());

    // All factors recover the same vault.
    vault
        .unlock_profile(&profile, &["first".to_string(), "second".to_string()])
        .unwrap();
    assert_eq!(vault.get_entry(&id).unwrap().password, "pw");
}

#[test]
fn disabled_profile_cannot_unlock() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();
    let profile = vault
        .create_password_profile("p".into(), String::new(), "pass")
        .unwrap();
    vault.set_profile_enabled(&profile, false).unwrap();

    vault.lock();
    assert!(vault
        .unlock_profile(&profile, &["pass".to_string()])
        .is_err());
    assert!(!vault.is_unlocked());

    vault.unlock_master("master").unwrap();
    vault.set_profile_enabled(&profile, true).unwrap();
    vault.lock();
    vault
        .unlock_profile(&profile, &["pass".to_string()])
        .unwrap();
}

#[test]
fn save_while_locked_is_rejected_and_preserves_entries() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();
    vault.add_entry(input("mail", "pw")).unwrap();
    vault.lock();
    assert!(matches!(vault.save(), Err(VaultError::Locked)));

    let mut reloaded = Vault::load(&path).unwrap();
    reloaded.unlock_master("master").unwrap();
    assert_eq!(reloaded.list_entries().unwrap().len(), 1);
}

#[test]
fn corrupt_restore_does_not_destroy_vault() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let bad_backup = dir.path().join("bad.bin");
    fs::write(&bad_backup, b"not a vault").unwrap();

    let mut vault = Vault::create(&path, "master").unwrap();
    vault.add_entry(input("mail", "pw")).unwrap();
    assert!(vault.restore(&bad_backup).is_err());
    assert_eq!(vault.list_entries().unwrap().len(), 1);

    drop(vault);
    let mut reloaded = Vault::load(&path).unwrap();
    reloaded.unlock_master("master").unwrap();
    assert_eq!(reloaded.list_entries().unwrap().len(), 1);
}

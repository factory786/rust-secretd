use std::fs;

use secretd::auth::profile::FactorKind;
use secretd::vault::entry::{EntryFilter, EntryInput};
use secretd::vault::store::{Vault, VaultError};
use tempfile::tempdir;

fn input(identifier: &str, password: &str) -> EntryInput {
    EntryInput {
        identifier: identifier.into(),
        title: identifier.into(),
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
        .create_password_profile("profile-1".into(), "p1".into(), String::new(), "pass1")
        .unwrap();
    let profile2 = vault
        .create_password_profile("profile-2".into(), "p2".into(), String::new(), "pass2")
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
        .create_password_profile("profile-p".into(), "p".into(), String::new(), "right")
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
        .create_password_profile("profile-p".into(), "p".into(), String::new(), "old")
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
            "profile-multi".into(),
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
        .create_password_profile("profile-p".into(), "p".into(), String::new(), "pass")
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

#[test]
fn identifiers_must_be_unique_and_non_empty() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();
    vault.add_entry(input("mail", "pw")).unwrap();

    assert!(matches!(
        vault.add_entry(input("mail", "other")),
        Err(VaultError::IdentifierExists)
    ));

    let mut empty = input("x", "pw");
    empty.identifier = "   ".into();
    assert!(matches!(
        vault.add_entry(empty),
        Err(VaultError::InvalidIdentifier)
    ));

    let mut control = input("y", "pw");
    control.identifier = "bad\tid".into();
    assert!(matches!(
        vault.add_entry(control),
        Err(VaultError::InvalidIdentifier)
    ));
}

#[test]
fn lookup_and_mutation_by_identifier() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();
    let id = vault.add_entry(input("work-mail", "pw")).unwrap();

    let view = vault.get_entry_by_identifier("work-mail").unwrap();
    assert_eq!(view.id, id);
    assert_eq!(view.identifier, "work-mail");
    assert_eq!(view.password, "pw");
    assert!(matches!(
        vault.get_entry_by_identifier("missing"),
        Err(VaultError::EntryNotFound)
    ));

    let mut updated = input("work-mail", "new");
    updated.title = "Mail".into();
    vault
        .edit_entry_by_identifier("work-mail", updated)
        .unwrap();
    assert_eq!(vault.get_entry(&id).unwrap().password, "new");

    let mut renamed = input("personal-mail", "new");
    renamed.title = "Mail".into();
    vault
        .edit_entry_by_identifier("work-mail", renamed)
        .unwrap();
    assert!(matches!(
        vault.get_entry_by_identifier("work-mail"),
        Err(VaultError::EntryNotFound)
    ));
    assert_eq!(
        vault.get_entry_by_identifier("personal-mail").unwrap().id,
        id
    );

    vault.delete_entry_by_identifier("personal-mail").unwrap();
    assert!(vault.list_entries().unwrap().is_empty());
}

#[test]
fn search_by_identifier_attribute_and_text() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();

    let mut mail = input("work-mail", "pw");
    mail.attributes.insert("env".into(), "production".into());
    mail.attributes.insert("team".into(), "platform".into());
    vault.add_entry(mail).unwrap();

    let mut db = input("prod-db", "pw2");
    db.attributes.insert("env".into(), "production".into());
    db.attributes.insert("team".into(), "data".into());
    vault.add_entry(db).unwrap();

    let by_identifier = vault
        .find_entries(&EntryFilter {
            identifier: Some("work-mail".into()),
            ..EntryFilter::default()
        })
        .unwrap();
    assert_eq!(by_identifier.len(), 1);
    assert_eq!(by_identifier[0].identifier, "work-mail");

    let by_pair = vault
        .find_entries(&EntryFilter {
            key: Some("env".into()),
            value: Some("prod".into()),
            ..EntryFilter::default()
        })
        .unwrap();
    assert_eq!(by_pair.len(), 2);

    let by_exact_pair = vault
        .find_entries(&EntryFilter {
            key: Some("team".into()),
            value: Some("data".into()),
            ..EntryFilter::default()
        })
        .unwrap();
    assert_eq!(by_exact_pair.len(), 1);
    assert_eq!(by_exact_pair[0].identifier, "prod-db");

    let by_attribute_value = vault
        .find_entries(&EntryFilter {
            value: Some("platform".into()),
            ..EntryFilter::default()
        })
        .unwrap();
    assert_eq!(by_attribute_value.len(), 1);
    assert_eq!(by_attribute_value[0].identifier, "work-mail");

    let by_text = vault.search_entries("platform").unwrap();
    assert_eq!(by_text.len(), 1);
    assert_eq!(by_text[0].identifier, "work-mail");

    let by_identifier_text = vault.search_entries("prod-db").unwrap();
    assert_eq!(by_identifier_text.len(), 1);
    assert_eq!(by_identifier_text[0].identifier, "prod-db");
}

#[test]
fn identifier_persists_across_reload() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    {
        let mut vault = Vault::create(&path, "master").unwrap();
        vault.add_entry(input("work-mail", "pw")).unwrap();
    }

    let mut vault = Vault::load(&path).unwrap();
    vault.unlock_master("master").unwrap();
    let view = vault.get_entry_by_identifier("work-mail").unwrap();
    assert_eq!(view.password, "pw");
    assert_eq!(view.identifier, "work-mail");
}

#[test]
fn legacy_v1_entries_are_migrated_to_identifiers() {
    use std::collections::BTreeMap;

    use secretd::auth::master;
    use secretd::crypto::{self, encryption, kdf, key_wrapping, Key};
    use secretd::vault::format::{EncryptedEntry, VaultFile, MAGIC};
    use serde::Serialize;

    #[derive(Serialize)]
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

    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");

    let vault_id = crypto::random_bytes::<16>();
    let imk = Key::generate();
    let vek = Key::generate();
    let master = master::create("master", &vault_id, &imk).unwrap();
    let vek_kek = kdf::hkdf_sha256(imk.as_bytes(), &[], b"secretd/vek-kek").unwrap();
    let wrapped_vek = key_wrapping::wrap(&vek_kek, &vek, &crypto::aad_vek(&vault_id)).unwrap();

    let entry_id = "legacy-entry-id".to_string();
    let legacy = LegacyEntry {
        id: entry_id.clone(),
        title: "mail".into(),
        username: "user".into(),
        password: "pw".into(),
        url: String::new(),
        notes: String::new(),
        attributes: BTreeMap::new(),
        created: 1,
        modified: 1,
        format_version: 1,
    };
    let plaintext = bincode::serialize(&legacy).unwrap();
    let (nonce, ciphertext) =
        encryption::encrypt(&vek, &plaintext, &crypto::aad_entry(&vault_id, &entry_id)).unwrap();

    let file = VaultFile {
        magic: MAGIC,
        format_version: 1,
        vault_id,
        master,
        wrapped_vek,
        profiles: Vec::new(),
        entries: vec![EncryptedEntry {
            id: entry_id.clone(),
            nonce,
            ciphertext,
        }],
    };
    fs::write(&path, bincode::serialize(&file).unwrap()).unwrap();

    let mut vault = Vault::load(&path).unwrap();
    vault.unlock_master("master").unwrap();
    let view = vault.get_entry_by_identifier(&entry_id).unwrap();
    assert_eq!(view.password, "pw");
    assert_eq!(view.identifier, entry_id);

    // Saving rewrites the container in the current format; it stays readable.
    vault.save().unwrap();
    drop(vault);

    let mut reloaded = Vault::load(&path).unwrap();
    reloaded.unlock_master("master").unwrap();
    assert_eq!(
        reloaded
            .get_entry_by_identifier(&entry_id)
            .unwrap()
            .password,
        "pw"
    );
}

#[test]
fn profile_identifiers_must_be_unique_and_non_empty() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();

    vault
        .create_password_profile("laptop".into(), "laptop".into(), String::new(), "pw")
        .unwrap();
    assert!(matches!(
        vault.create_password_profile("laptop".into(), "duplicate".into(), String::new(), "pw"),
        Err(VaultError::ProfileIdentifierExists)
    ));
    assert!(matches!(
        vault.create_password_profile("   ".into(), "blank".into(), String::new(), "pw"),
        Err(VaultError::InvalidProfileIdentifier)
    ));
    assert!(matches!(
        vault.create_password_profile("bad\nname".into(), "control".into(), String::new(), "pw"),
        Err(VaultError::InvalidProfileIdentifier)
    ));

    vault
        .create_password_profile("  trimmed  ".into(), "trim".into(), String::new(), "pw")
        .unwrap();
    assert!(vault
        .list_profiles()
        .iter()
        .any(|profile| profile.identifier == "trimmed"));
}

#[test]
fn profile_lookup_and_mutation_by_identifier() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();
    let entry = vault.add_entry(input("mail", "pw")).unwrap();
    let profile = vault
        .create_password_profile("laptop".into(), "laptop".into(), String::new(), "old")
        .unwrap();

    vault
        .change_profile_password_by_identifier("laptop", "old", "new")
        .unwrap();
    vault
        .set_profile_enabled_by_identifier("laptop", false)
        .unwrap();
    vault.lock();
    assert!(vault
        .unlock_profile(&profile, &["new".to_string()])
        .is_err());

    vault.unlock_master("master").unwrap();
    vault
        .set_profile_enabled_by_identifier("laptop", true)
        .unwrap();
    vault.lock();
    vault
        .unlock_profile(&profile, &["new".to_string()])
        .unwrap();
    assert_eq!(vault.get_entry(&entry).unwrap().password, "pw");

    vault.lock();
    vault.unlock_master("master").unwrap();
    vault.delete_profile_by_identifier("laptop").unwrap();
    assert!(vault.list_profiles().is_empty());
    assert!(matches!(
        vault.delete_profile_by_identifier("laptop"),
        Err(VaultError::ProfileNotFound)
    ));
}

#[test]
fn profile_identifier_persists_across_reload() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let profile = {
        let mut vault = Vault::create(&path, "master").unwrap();
        let profile = vault
            .create_password_profile("laptop".into(), "laptop".into(), String::new(), "pw")
            .unwrap();
        vault.lock();
        profile
    };

    let mut vault = Vault::load(&path).unwrap();
    let profiles = vault.list_profiles();
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0].identifier, "laptop");
    assert_eq!(profiles[0].id, profile);
    vault.unlock_profile(&profile, &["pw".to_string()]).unwrap();
}

#[test]
fn legacy_v2_profiles_are_migrated_to_identifiers() {
    use secretd::auth::master;
    use secretd::auth::profile::{FactorKind, Profile};
    use secretd::crypto::{self, kdf, key_wrapping, key_wrapping::WrappedKey, Key};
    use secretd::vault::format::{EncryptedEntry, MAGIC};
    use serde::Serialize;

    #[derive(Serialize)]
    struct LegacyFactorProtection {
        provider: FactorKind,
        salt: Vec<u8>,
        kdf: kdf::KdfParams,
        wrapped_share: WrappedKey,
    }

    #[derive(Serialize)]
    struct LegacyProfile {
        id: String,
        name: String,
        description: String,
        enabled: bool,
        factors: Vec<LegacyFactorProtection>,
        wrapped_imk: WrappedKey,
        format_version: u16,
    }

    #[derive(Serialize)]
    struct LegacyVaultFile {
        magic: [u8; 8],
        format_version: u16,
        vault_id: [u8; 16],
        master: master::MasterWrapper,
        wrapped_vek: WrappedKey,
        profiles: Vec<LegacyProfile>,
        entries: Vec<EncryptedEntry>,
    }

    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");

    let vault_id = crypto::random_bytes::<16>();
    let imk = Key::generate();
    let vek = Key::generate();
    let master = master::create("master", &vault_id, &imk).unwrap();
    let vek_kek = kdf::hkdf_sha256(imk.as_bytes(), &[], b"secretd/vek-kek").unwrap();
    let wrapped_vek = key_wrapping::wrap(&vek_kek, &vek, &crypto::aad_vek(&vault_id)).unwrap();

    let profile_id = "legacy-profile-id".to_string();
    let created = Profile::create_password_factors(
        profile_id.clone(),
        "temporary-identifier".into(),
        "legacy".into(),
        String::new(),
        &vault_id,
        &imk,
        &["pw".to_string()],
    )
    .unwrap();
    let legacy = LegacyProfile {
        id: created.id.clone(),
        name: created.name.clone(),
        description: created.description.clone(),
        enabled: created.enabled,
        factors: created
            .factors
            .iter()
            .map(|factor| {
                let protection = factor.protection.as_ref().unwrap();
                LegacyFactorProtection {
                    provider: factor.kind,
                    salt: protection.salt.clone(),
                    kdf: protection.kdf.clone(),
                    wrapped_share: protection.wrapped_share.clone(),
                }
            })
            .collect(),
        wrapped_imk: created.wrapped_imk.clone(),
        format_version: 2,
    };

    let file = LegacyVaultFile {
        magic: MAGIC,
        format_version: 2,
        vault_id,
        master,
        wrapped_vek,
        profiles: vec![legacy],
        entries: Vec::new(),
    };
    fs::write(&path, bincode::serialize(&file).unwrap()).unwrap();

    let mut vault = Vault::load(&path).unwrap();
    let profiles = vault.list_profiles();
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0].id, profile_id);
    assert_eq!(profiles[0].identifier, profile_id);

    // The migrated profile still unlocks the vault.
    vault
        .unlock_profile(&profile_id, &["pw".to_string()])
        .unwrap();
    assert!(vault.is_unlocked());

    // Saving rewrites the container in the current format; migration is stable.
    vault.save().unwrap();
    drop(vault);
    let mut reloaded = Vault::load(&path).unwrap();
    assert_eq!(reloaded.list_profiles()[0].identifier, profile_id);
    reloaded
        .unlock_profile(&profile_id, &["pw".to_string()])
        .unwrap();
}

#[test]
fn typed_factors_create_and_unlock() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();
    let id = vault
        .create_profile_with_factors(
            "phone".into(),
            "phone".into(),
            String::new(),
            &[
                FactorKind::Password,
                FactorKind::Bluetooth,
                FactorKind::Fido,
                FactorKind::Fingerprint,
            ],
            &["pw".to_string()],
        )
        .unwrap();

    let profiles = vault.list_profiles();
    let profile = profiles.iter().find(|profile| profile.id == id).unwrap();
    assert_eq!(profile.factors.len(), 4);
    assert_eq!(profile.factors[0].kind, FactorKind::Password);
    assert!(profile.factors[0].functional);
    for factor in &profile.factors[1..] {
        assert_ne!(factor.kind, FactorKind::Password);
        assert!(!factor.functional);
    }

    vault.lock();
    vault.unlock_profile(&id, &["pw".to_string()]).unwrap();
    assert!(vault.is_unlocked());
}

#[test]
fn profile_requires_at_least_one_password_factor() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();

    assert!(matches!(
        vault.create_profile_with_factors(
            "dummy-only".into(),
            "dummy".into(),
            String::new(),
            &[FactorKind::Bluetooth, FactorKind::Fingerprint],
            &[],
        ),
        Err(VaultError::NoFunctionalFactor)
    ));
    assert!(matches!(
        vault.create_profile_with_factors(
            "missing-password".into(),
            "missing".into(),
            String::new(),
            &[FactorKind::Password, FactorKind::Bluetooth],
            &[],
        ),
        Err(VaultError::FactorCount)
    ));
    assert!(matches!(
        vault.create_profile_with_factors("empty".into(), "empty".into(), String::new(), &[], &[]),
        Err(VaultError::FactorCount)
    ));
    assert!(vault.list_profiles().is_empty());
}

#[test]
fn dummy_factors_do_not_weaken_password_protection() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();
    let id = vault
        .create_profile_with_factors(
            "laptop".into(),
            "laptop".into(),
            String::new(),
            &[FactorKind::Password, FactorKind::Bluetooth],
            &["pw".to_string()],
        )
        .unwrap();

    vault.lock();
    assert!(vault.unlock_profile(&id, &["wrong".to_string()]).is_err());
    assert!(!vault.is_unlocked());
    // Dummy factors do not consume credentials.
    assert!(vault
        .unlock_profile(&id, &["pw".to_string(), "extra".to_string()])
        .is_err());
    assert!(!vault.is_unlocked());

    vault.unlock_profile(&id, &["pw".to_string()]).unwrap();
    assert!(vault.is_unlocked());
}

#[test]
fn changing_password_preserves_dummy_factors() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();
    let id = vault
        .create_profile_with_factors(
            "change".into(),
            "change".into(),
            String::new(),
            &[FactorKind::Password, FactorKind::Bluetooth],
            &["old".to_string()],
        )
        .unwrap();

    vault.change_profile_password(&id, "old", "new").unwrap();
    let profiles = vault.list_profiles();
    let profile = profiles.iter().find(|profile| profile.id == id).unwrap();
    assert_eq!(
        profile
            .factors
            .iter()
            .map(|factor| factor.kind)
            .collect::<Vec<_>>(),
        vec![FactorKind::Password, FactorKind::Bluetooth]
    );

    vault.lock();
    assert!(vault.unlock_profile(&id, &["old".to_string()]).is_err());
    vault.unlock_profile(&id, &["new".to_string()]).unwrap();
}

#[test]
fn mixed_factors_survive_reload() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let id = {
        let mut vault = Vault::create(&path, "master").unwrap();
        vault
            .create_profile_with_factors(
                "reload".into(),
                "reload".into(),
                String::new(),
                &[FactorKind::Password, FactorKind::Fingerprint],
                &["pw".to_string()],
            )
            .unwrap()
    };

    let mut vault = Vault::load(&path).unwrap();
    let profiles = vault.list_profiles();
    let profile = profiles.iter().find(|profile| profile.id == id).unwrap();
    assert_eq!(
        profile
            .factors
            .iter()
            .map(|factor| factor.kind)
            .collect::<Vec<_>>(),
        vec![FactorKind::Password, FactorKind::Fingerprint]
    );
    assert!(profile.factors[0].functional);
    assert!(!profile.factors[1].functional);

    vault.unlock_profile(&id, &["pw".to_string()]).unwrap();
}

#[test]
fn legacy_v3_profiles_are_migrated_to_factor_entities() {
    use secretd::auth::master;
    use secretd::auth::profile::Profile;
    use secretd::crypto::{self, kdf, key_wrapping, key_wrapping::WrappedKey, Key};
    use secretd::vault::format::{EncryptedEntry, MAGIC};
    use serde::Serialize;

    #[derive(Serialize)]
    struct V3FactorProtection {
        provider: FactorKind,
        salt: Vec<u8>,
        kdf: kdf::KdfParams,
        wrapped_share: WrappedKey,
    }

    #[derive(Serialize)]
    struct V3Profile {
        id: String,
        identifier: String,
        name: String,
        description: String,
        enabled: bool,
        factors: Vec<V3FactorProtection>,
        wrapped_imk: WrappedKey,
        format_version: u16,
    }

    #[derive(Serialize)]
    struct V3VaultFile {
        magic: [u8; 8],
        format_version: u16,
        vault_id: [u8; 16],
        master: master::MasterWrapper,
        wrapped_vek: WrappedKey,
        profiles: Vec<V3Profile>,
        entries: Vec<EncryptedEntry>,
    }

    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let vault_id = crypto::random_bytes::<16>();
    let imk = Key::generate();
    let vek = Key::generate();
    let master = master::create("master", &vault_id, &imk).unwrap();
    let vek_kek = kdf::hkdf_sha256(imk.as_bytes(), &[], b"secretd/vek-kek").unwrap();
    let wrapped_vek = key_wrapping::wrap(&vek_kek, &vek, &crypto::aad_vek(&vault_id)).unwrap();

    let created = Profile::create_password_factors(
        "v3-profile-id".into(),
        "laptop".into(),
        "laptop".into(),
        String::new(),
        &vault_id,
        &imk,
        &["pw".to_string()],
    )
    .unwrap();
    let profile = V3Profile {
        id: created.id.clone(),
        identifier: created.identifier.clone(),
        name: created.name.clone(),
        description: created.description.clone(),
        enabled: created.enabled,
        factors: created
            .factors
            .iter()
            .map(|factor| {
                let protection = factor.protection.as_ref().unwrap();
                V3FactorProtection {
                    provider: factor.kind,
                    salt: protection.salt.clone(),
                    kdf: protection.kdf.clone(),
                    wrapped_share: protection.wrapped_share.clone(),
                }
            })
            .collect(),
        wrapped_imk: created.wrapped_imk.clone(),
        format_version: 3,
    };
    let file = V3VaultFile {
        magic: MAGIC,
        format_version: 3,
        vault_id,
        master,
        wrapped_vek,
        profiles: vec![profile],
        entries: Vec::new(),
    };
    fs::write(&path, bincode::serialize(&file).unwrap()).unwrap();

    let mut vault = Vault::load(&path).unwrap();
    let profiles = vault.list_profiles();
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0].identifier, "laptop");
    assert_eq!(profiles[0].factors.len(), 1);
    assert_eq!(profiles[0].factors[0].kind, FactorKind::Password);
    assert!(profiles[0].factors[0].functional);
    vault
        .unlock_profile("v3-profile-id", &["pw".to_string()])
        .unwrap();

    vault.save().unwrap();
    drop(vault);
    let mut reloaded = Vault::load(&path).unwrap();
    reloaded
        .unlock_profile("v3-profile-id", &["pw".to_string()])
        .unwrap();
}

use std::fs;
use std::time::Duration;

use secretd::auth::factor::{FactorCredential, FactorInput, FactorKind, PasswordMode};
use secretd::auth::AuthError;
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

fn add_password_factor(
    vault: &mut Vault,
    identifier: &str,
    password: &str,
    mode: PasswordMode,
) -> String {
    vault
        .add_factor(
            FactorInput {
                identifier: identifier.into(),
                name: identifier.into(),
                description: String::new(),
                kind: FactorKind::Password,
                password_mode: Some(mode),
            },
            Some(password.as_bytes()),
        )
        .unwrap()
}

fn add_file_factor(vault: &mut Vault, identifier: &str, content: &[u8]) -> String {
    vault
        .add_factor(
            FactorInput {
                identifier: identifier.into(),
                name: identifier.into(),
                description: String::new(),
                kind: FactorKind::File,
                password_mode: None,
            },
            Some(content),
        )
        .unwrap()
}

fn add_external_factor(vault: &mut Vault, identifier: &str, kind: FactorKind) -> String {
    vault
        .add_factor(
            FactorInput {
                identifier: identifier.into(),
                name: identifier.into(),
                description: String::new(),
                kind,
                password_mode: None,
            },
            None,
        )
        .unwrap()
}

fn cred(factor_id: &str, secret: &[u8]) -> FactorCredential {
    FactorCredential {
        factor_id: factor_id.into(),
        secret: secret.to_vec(),
    }
}

fn create_profile(
    vault: &mut Vault,
    identifier: &str,
    factor_ids: &[String],
    credentials: &[FactorCredential],
) -> String {
    vault
        .create_profile(
            identifier.into(),
            identifier.into(),
            String::new(),
            factor_ids,
            credentials,
        )
        .unwrap()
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
    add_password_factor(
        &mut vault,
        "factor-secret",
        "UNIQUE_FACTOR_SECRET",
        PasswordMode::Session,
    );

    let bytes = fs::read(&path).unwrap();
    for needle in [b"UNIQUE_SECRET_VALUE".as_slice(), b"UNIQUE_FACTOR_SECRET"] {
        assert!(!bytes.windows(needle.len()).any(|window| window == needle));
    }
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

    vault.lock();
    let mut reloaded = Vault::load(&path).unwrap();
    reloaded.unlock_master("master").unwrap();
    assert_eq!(reloaded.list_entries().unwrap().len(), 1);
}

#[test]
fn factors_are_unique_validated_and_persisted() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    {
        let mut vault = Vault::create(&path, "master").unwrap();
        let id = add_password_factor(&mut vault, "laptop", "pw", PasswordMode::Session);
        assert!(matches!(
            vault.add_factor(
                FactorInput {
                    identifier: "laptop".into(),
                    name: "duplicate".into(),
                    description: String::new(),
                    kind: FactorKind::Password,
                    password_mode: Some(PasswordMode::Session),
                },
                Some(b"pw"),
            ),
            Err(VaultError::FactorIdentifierExists)
        ));
        assert!(matches!(
            vault.add_factor(
                FactorInput {
                    identifier: "   ".into(),
                    name: "blank".into(),
                    description: String::new(),
                    kind: FactorKind::Password,
                    password_mode: Some(PasswordMode::Session),
                },
                Some(b"pw"),
            ),
            Err(VaultError::InvalidFactorIdentifier)
        ));
        assert!(matches!(
            vault.add_factor(
                FactorInput {
                    identifier: "bad\nname".into(),
                    name: "control".into(),
                    description: String::new(),
                    kind: FactorKind::Password,
                    password_mode: Some(PasswordMode::Session),
                },
                Some(b"pw"),
            ),
            Err(VaultError::InvalidFactorIdentifier)
        ));
        add_password_factor(&mut vault, "  trimmed  ", "pw", PasswordMode::Session);
        assert!(vault
            .list_factors()
            .iter()
            .any(|factor| factor.identifier == "trimmed"));
        assert!(vault.list_factors().iter().any(|factor| factor.id == id));
    }

    let vault = Vault::load(&path).unwrap();
    let factors = vault.list_factors();
    assert_eq!(factors.len(), 2);
    assert!(factors.iter().any(|factor| factor.identifier == "laptop"));
    assert!(factors.iter().any(|factor| factor.identifier == "trimmed"));
}

#[test]
fn functional_factors_require_non_empty_secret() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();

    for (kind, password_mode) in [
        (FactorKind::Password, Some(PasswordMode::Session)),
        (FactorKind::File, None),
    ] {
        let input = FactorInput {
            identifier: format!("{kind}-factor"),
            name: format!("{kind}-factor"),
            description: String::new(),
            kind,
            password_mode,
        };
        assert!(matches!(
            vault.add_factor(input.clone(), None),
            Err(VaultError::AuthError(AuthError::MissingFactorSecret))
        ));
        assert!(matches!(
            vault.add_factor(input, Some(b"")),
            Err(VaultError::AuthError(AuthError::MissingFactorSecret))
        ));
    }
    assert!(vault.list_factors().is_empty());

    let external = add_external_factor(&mut vault, "phone", FactorKind::Bluetooth);
    let summary = vault
        .list_factors()
        .into_iter()
        .find(|factor| factor.id == external)
        .unwrap();
    assert!(!summary.functional);
    assert!(matches!(
        vault.add_factor(
            FactorInput {
                identifier: "phone-with-secret".into(),
                name: "phone-with-secret".into(),
                description: String::new(),
                kind: FactorKind::Bluetooth,
                password_mode: None,
            },
            Some(b"secret"),
        ),
        Err(VaultError::AuthError(AuthError::InvalidFactor(_)))
    ));
}

#[test]
fn password_factor_verifier_rejects_wrong_password() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();
    let entry = vault.add_entry(input("mail", "pw")).unwrap();
    let factor = add_password_factor(&mut vault, "laptop-pw", "right", PasswordMode::Session);
    let profile = create_profile(
        &mut vault,
        "laptop",
        std::slice::from_ref(&factor),
        &[cred(&factor, b"right")],
    );

    vault.lock();
    assert!(vault
        .unlock_profile(&profile, &[cred(&factor, b"wrong")])
        .is_err());
    assert!(!vault.is_unlocked());

    vault
        .unlock_profile(&profile, &[cred(&factor, b"right")])
        .unwrap();
    assert_eq!(vault.get_entry(&entry).unwrap().password, "pw");
}

#[test]
fn profile_requires_every_functional_factor() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();
    let entry = vault.add_entry(input("mail", "pw")).unwrap();
    let first = add_password_factor(&mut vault, "first", "one", PasswordMode::Session);
    let second = add_password_factor(&mut vault, "second", "two", PasswordMode::Session);
    let profile = create_profile(
        &mut vault,
        "multi",
        &[first.clone(), second.clone()],
        &[cred(&first, b"one"), cred(&second, b"two")],
    );

    vault.lock();
    assert!(vault
        .unlock_profile(&profile, &[cred(&first, b"one")])
        .is_err());
    assert!(vault
        .unlock_profile(&profile, &[cred(&first, b"one"), cred(&second, b"wrong")])
        .is_err());
    assert!(!vault.is_unlocked());

    vault
        .unlock_profile(&profile, &[cred(&first, b"one"), cred(&second, b"two")])
        .unwrap();
    assert_eq!(vault.get_entry(&entry).unwrap().password, "pw");
}

#[test]
fn file_factor_uses_content_and_never_stores_it() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let content = b"UNIQUE_FILE_FACTOR_CONTENT";
    let mut vault = Vault::create(&path, "master").unwrap();
    let factor = add_file_factor(&mut vault, "recovery-file", content);
    let profile = create_profile(
        &mut vault,
        "file-profile",
        std::slice::from_ref(&factor),
        &[cred(&factor, content)],
    );

    let bytes = fs::read(&path).unwrap();
    assert!(!bytes.windows(content.len()).any(|window| window == content));

    vault.lock();
    assert!(vault
        .unlock_profile(&profile, &[cred(&factor, b"wrong content")])
        .is_err());
    vault
        .unlock_profile(&profile, &[cred(&factor, content)])
        .unwrap();
}

#[test]
fn non_functional_factors_are_persisted_but_skipped() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();
    let password = add_password_factor(&mut vault, "phone-pw", "pw", PasswordMode::Session);
    let bluetooth = add_external_factor(&mut vault, "phone-bt", FactorKind::Bluetooth);
    let fingerprint = add_external_factor(&mut vault, "phone-fp", FactorKind::Fingerprint);
    let profile = create_profile(
        &mut vault,
        "phone",
        &[password.clone(), bluetooth.clone(), fingerprint.clone()],
        &[cred(&password, b"pw")],
    );

    let summary = vault
        .list_profiles()
        .into_iter()
        .find(|candidate| candidate.id == profile)
        .unwrap();
    assert_eq!(summary.factors.len(), 3);
    assert!(summary.factors[0].functional);
    assert!(!summary.factors[1].functional);
    assert!(!summary.factors[2].functional);

    vault.lock();
    vault
        .unlock_profile(&profile, &[cred(&password, b"pw")])
        .unwrap();
    vault.lock();
    assert!(vault
        .unlock_profile(
            &profile,
            &[cred(&password, b"pw"), cred(&bluetooth, b"extra")]
        )
        .is_err());

    vault.unlock_master("master").unwrap();
    assert!(matches!(
        vault.create_profile(
            "dummy-only".into(),
            "dummy".into(),
            String::new(),
            &[bluetooth, fingerprint],
            &[],
        ),
        Err(VaultError::NoFunctionalFactor)
    ));
}

#[test]
fn deleting_referenced_factor_is_rejected_and_rewrap_preserves_profiles() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();
    let entry = vault.add_entry(input("mail", "pw")).unwrap();
    let first = add_password_factor(&mut vault, "first", "old", PasswordMode::Session);
    let second = add_password_factor(&mut vault, "second", "two", PasswordMode::Session);
    let profile1 = create_profile(
        &mut vault,
        "one",
        std::slice::from_ref(&first),
        &[cred(&first, b"old")],
    );
    let profile2 = create_profile(
        &mut vault,
        "two",
        &[first.clone(), second.clone()],
        &[cred(&first, b"old"), cred(&second, b"two")],
    );

    assert!(matches!(
        vault.delete_factor(&first),
        Err(VaultError::FactorInUse)
    ));
    assert!(matches!(
        vault.change_factor_secret(&first, b"wrong", b"new"),
        Err(VaultError::Auth)
    ));
    vault.change_factor_secret(&first, b"old", b"new").unwrap();

    vault.lock();
    assert!(vault
        .unlock_profile(&profile1, &[cred(&first, b"old")])
        .is_err());
    vault
        .unlock_profile(&profile1, &[cred(&first, b"new")])
        .unwrap();
    assert_eq!(vault.get_entry(&entry).unwrap().password, "pw");

    vault.lock();
    assert!(vault
        .unlock_profile(&profile2, &[cred(&first, b"old"), cred(&second, b"two")])
        .is_err());
    vault
        .unlock_profile(&profile2, &[cred(&first, b"new"), cred(&second, b"two")])
        .unwrap();

    vault.lock();
    vault.unlock_master("master").unwrap();
    vault.delete_profile(&profile1).unwrap();
    vault.delete_profile(&profile2).unwrap();
    vault.delete_factor(&first).unwrap();
    assert!(!vault.list_factors().iter().any(|factor| factor.id == first));
}

#[test]
fn retained_factor_cache_is_session_scoped() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();
    let factor = add_password_factor(&mut vault, "retained", "pw", PasswordMode::Retained);
    assert!(vault.list_factors()[0].cached);

    let profile1 = create_profile(&mut vault, "one", std::slice::from_ref(&factor), &[]);
    assert!(vault.list_factors()[0].cached);

    vault.lock();
    assert!(!vault.list_factors()[0].cached);
    vault.unlock_master("master").unwrap();
    assert!(matches!(
        vault.create_profile(
            "two".into(),
            "two".into(),
            String::new(),
            std::slice::from_ref(&factor),
            &[],
        ),
        Err(VaultError::CredentialRequired(_))
    ));

    create_profile(
        &mut vault,
        "two",
        std::slice::from_ref(&factor),
        &[cred(&factor, b"pw")],
    );
    assert!(vault.list_factors()[0].cached);
    create_profile(&mut vault, "three", std::slice::from_ref(&factor), &[]);

    vault.lock();
    vault
        .unlock_profile(&profile1, &[cred(&factor, b"pw")])
        .unwrap();
    assert!(vault.list_factors()[0].cached);
}

#[test]
fn session_factor_is_never_cached() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();
    let factor = add_password_factor(&mut vault, "session", "pw", PasswordMode::Session);
    assert!(!vault.list_factors()[0].cached);
    create_profile(
        &mut vault,
        "one",
        std::slice::from_ref(&factor),
        &[cred(&factor, b"pw")],
    );
    assert!(!vault.list_factors()[0].cached);
    assert!(matches!(
        vault.create_profile("two".into(), "two".into(), String::new(), &[factor], &[],),
        Err(VaultError::CredentialRequired(_))
    ));
}

#[test]
fn factor_metadata_edit_does_not_break_profiles() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();
    let factor = add_password_factor(&mut vault, "laptop-pw", "pw", PasswordMode::Retained);
    let profile = create_profile(&mut vault, "laptop", std::slice::from_ref(&factor), &[]);

    vault
        .edit_factor(
            &factor,
            Some("laptop-password".into()),
            Some("Laptop password".into()),
            Some("edited".into()),
            Some(PasswordMode::Session),
        )
        .unwrap();
    let summary = vault
        .list_factors()
        .into_iter()
        .find(|candidate| candidate.id == factor)
        .unwrap();
    assert_eq!(summary.identifier, "laptop-password");
    assert_eq!(summary.name, "Laptop password");
    assert!(!summary.cached);

    vault.lock();
    vault
        .unlock_profile(&profile, &[cred(&factor, b"pw")])
        .unwrap();
}

#[test]
fn profile_identifiers_must_be_unique_and_non_empty() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();
    let factor = add_password_factor(&mut vault, "laptop-pw", "pw", PasswordMode::Session);
    let credentials = [cred(&factor, b"pw")];

    create_profile(
        &mut vault,
        "laptop",
        std::slice::from_ref(&factor),
        &credentials,
    );
    assert!(matches!(
        vault.create_profile(
            "laptop".into(),
            "duplicate".into(),
            String::new(),
            std::slice::from_ref(&factor),
            &credentials,
        ),
        Err(VaultError::ProfileIdentifierExists)
    ));
    assert!(matches!(
        vault.create_profile(
            "   ".into(),
            "blank".into(),
            String::new(),
            std::slice::from_ref(&factor),
            &credentials,
        ),
        Err(VaultError::InvalidProfileIdentifier)
    ));
    assert!(matches!(
        vault.create_profile(
            "bad\nname".into(),
            "control".into(),
            String::new(),
            std::slice::from_ref(&factor),
            &credentials,
        ),
        Err(VaultError::InvalidProfileIdentifier)
    ));
    create_profile(&mut vault, "  trimmed  ", &[factor], &credentials);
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
    let factor = add_password_factor(&mut vault, "laptop-pw", "pw", PasswordMode::Session);
    let profile = create_profile(
        &mut vault,
        "laptop",
        std::slice::from_ref(&factor),
        &[cred(&factor, b"pw")],
    );

    vault
        .set_profile_enabled_by_identifier("laptop", false)
        .unwrap();
    vault.lock();
    assert!(vault
        .unlock_profile(&profile, &[cred(&factor, b"pw")])
        .is_err());

    vault.unlock_master("master").unwrap();
    vault
        .set_profile_enabled_by_identifier("laptop", true)
        .unwrap();
    vault.lock();
    vault
        .unlock_profile(&profile, &[cred(&factor, b"pw")])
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
fn profile_rejects_unknown_duplicate_or_missing_factors() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();
    let factor = add_password_factor(&mut vault, "laptop-pw", "pw", PasswordMode::Session);
    let credentials = [cred(&factor, b"pw")];

    assert!(matches!(
        vault.create_profile(
            "unknown".into(),
            "unknown".into(),
            String::new(),
            &["missing".into()],
            &credentials,
        ),
        Err(VaultError::FactorNotFound)
    ));
    assert!(matches!(
        vault.create_profile(
            "duplicate".into(),
            "duplicate".into(),
            String::new(),
            &[factor.clone(), factor.clone()],
            &credentials,
        ),
        Err(VaultError::FactorCount)
    ));
    assert!(matches!(
        vault.create_profile("empty".into(), "empty".into(), String::new(), &[], &[]),
        Err(VaultError::FactorCount)
    ));
    assert!(vault.list_profiles().is_empty());
}

#[test]
fn factor_list_reports_usage_and_functional_status() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();
    let password = add_password_factor(&mut vault, "pw", "pw", PasswordMode::Session);
    let bluetooth = add_external_factor(&mut vault, "bt", FactorKind::Bluetooth);
    create_profile(
        &mut vault,
        "profile",
        &[password.clone(), bluetooth.clone()],
        &[cred(&password, b"pw")],
    );

    let factors = vault.list_factors();
    let password = factors.iter().find(|factor| factor.id == password).unwrap();
    assert!(password.functional);
    assert_eq!(password.profile_count, 1);
    let bluetooth = factors
        .iter()
        .find(|factor| factor.id == bluetooth)
        .unwrap();
    assert!(!bluetooth.functional);
    assert_eq!(bluetooth.profile_count, 1);

    vault.delete_profile_by_identifier("profile").unwrap();
    vault.delete_factor(&bluetooth.id).unwrap();
    assert_eq!(vault.factor_count(), 1);
}

#[test]
fn search_and_filter_entries_still_work() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();
    vault.add_entry(input("work-mail", "pw")).unwrap();
    vault.add_entry(input("personal-mail", "pw")).unwrap();

    let found = vault
        .find_entries(&EntryFilter {
            identifier: Some("work-mail".into()),
            ..EntryFilter::default()
        })
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].identifier, "work-mail");
    assert_eq!(vault.search_entries("personal").unwrap().len(), 1);
}

#[test]
fn unlock_window_controls_master_availability() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();
    let factor = add_password_factor(&mut vault, "laptop-pw", "pw", PasswordMode::Session);

    assert!(vault.master_unlock_allowed(Some(Duration::ZERO)));
    let profile = vault
        .create_profile_with_window(
            "laptop".into(),
            "laptop".into(),
            String::new(),
            std::slice::from_ref(&factor),
            &[cred(&factor, b"pw")],
            60,
        )
        .unwrap();

    assert_eq!(vault.effective_unlock_window_secs(), 60);
    assert!(!vault.master_unlock_allowed(Some(Duration::from_secs(59))));
    assert!(vault.master_unlock_allowed(Some(Duration::from_secs(60))));
    assert!(vault.master_unlock_allowed(None));

    vault.set_profile_enabled(&profile, false).unwrap();
    assert_eq!(vault.effective_unlock_window_secs(), 0);
    assert!(vault.master_unlock_allowed(Some(Duration::ZERO)));
}

#[test]
fn profile_edit_updates_window_and_persists() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    let mut vault = Vault::create(&path, "master").unwrap();
    let factor = add_password_factor(&mut vault, "laptop-pw", "pw", PasswordMode::Session);
    let profile = vault
        .create_profile_with_window(
            "laptop".into(),
            "laptop".into(),
            String::new(),
            std::slice::from_ref(&factor),
            &[cred(&factor, b"pw")],
            30,
        )
        .unwrap();

    vault
        .update_profile(
            &profile,
            Some("laptop-renamed".into()),
            Some("Laptop".into()),
            Some("daily".into()),
            Some(120),
        )
        .unwrap();
    let saved = vault.list_profiles();
    let saved = saved.iter().find(|p| p.id == profile).unwrap();
    assert_eq!(saved.identifier, "laptop-renamed");
    assert_eq!(saved.name, "Laptop");
    assert_eq!(saved.description, "daily");
    assert_eq!(saved.unlock_window_secs, 120);

    drop(vault);
    let reloaded = Vault::load(&path).unwrap();
    let reloaded = reloaded
        .list_profiles()
        .into_iter()
        .find(|p| p.id == profile)
        .unwrap();
    assert_eq!(reloaded.unlock_window_secs, 120);
    assert_eq!(reloaded.identifier, "laptop-renamed");
}

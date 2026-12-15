use std::path::Path;
use std::time::Duration;

use secretd::auth::factor::{FactorCredential, FactorInput, FactorKind, PasswordMode};
use secretd::ipc::client;
use secretd::ipc::protocol::{Command, ProtocolError, Request, ResponseData, UnlockMethod};
use secretd::vault::entry::EntryInput;
use secretd::vault::store::Vault;
use secretd::PROTOCOL_VERSION;
use tempfile::tempdir;

async fn wait_for_socket(path: &Path) {
    for _ in 0..200 {
        if tokio::net::UnixStream::connect(path).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("server did not start listening");
}

async fn send(path: &Path, command: Command) -> Result<ResponseData, ProtocolError> {
    let request = Request {
        version: PROTOCOL_VERSION,
        request_id: "test".into(),
        command,
    };
    client::send_request(path, &request).await.unwrap().result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_end_to_end() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("vault.bin");
    let socket_path = dir.path().join("secretd.sock");
    Vault::create(&vault_path, "master").unwrap();

    let handle = tokio::spawn(secretd::daemon::run_server(
        vault_path.clone(),
        socket_path.clone(),
        0,
    ));
    wait_for_socket(&socket_path).await;

    let input = EntryInput {
        identifier: "mail".into(),
        title: "mail".into(),
        username: "user".into(),
        password: "p".into(),
        url: String::new(),
        notes: String::new(),
        attributes: Default::default(),
    };

    // Locked vault rejects secret operations.
    assert!(send(&socket_path, Command::EntryAdd(input.clone()))
        .await
        .is_err());

    // Unlock with MASTERKEYS.
    assert!(matches!(
        send(
            &socket_path,
            Command::Unlock(UnlockMethod::Master {
                password: "master".into()
            })
        )
        .await
        .unwrap(),
        ResponseData::Ok
    ));

    let id = match send(&socket_path, Command::EntryAdd(input)).await.unwrap() {
        ResponseData::EntryId(id) => id,
        _ => panic!("expected entry id"),
    };

    match send(&socket_path, Command::EntryGet { id: id.clone() })
        .await
        .unwrap()
    {
        ResponseData::Entry(view) => assert_eq!(view.password, "p"),
        _ => panic!("expected entry"),
    }

    // The user-supplied identifier locates the same entry.
    match send(
        &socket_path,
        Command::EntryGetByIdentifier {
            identifier: "mail".into(),
        },
    )
    .await
    .unwrap()
    {
        ResponseData::Entry(view) => {
            assert_eq!(view.id, id);
            assert_eq!(view.identifier, "mail");
        }
        _ => panic!("expected entry"),
    }

    match send(
        &socket_path,
        Command::EntryFind(secretd::vault::entry::EntryFilter {
            identifier: Some("mail".into()),
            ..Default::default()
        }),
    )
    .await
    .unwrap()
    {
        ResponseData::Entries(list) => assert_eq!(list.len(), 1),
        _ => panic!("expected entries"),
    }

    // Factors are first-class entities referenced by profiles.
    let password_factor = match send(
        &socket_path,
        Command::FactorAdd {
            input: FactorInput {
                identifier: "laptop-pw".into(),
                name: "Laptop password".into(),
                description: String::new(),
                kind: FactorKind::Password,
                password_mode: Some(PasswordMode::Session),
            },
            secret: Some(b"profile-pw".to_vec()),
        },
    )
    .await
    .unwrap()
    {
        ResponseData::FactorId(id) => id,
        _ => panic!("expected factor id"),
    };

    let bluetooth_factor = match send(
        &socket_path,
        Command::FactorAdd {
            input: FactorInput {
                identifier: "laptop-bt".into(),
                name: "Laptop Bluetooth".into(),
                description: String::new(),
                kind: FactorKind::Bluetooth,
                password_mode: None,
            },
            secret: None,
        },
    )
    .await
    .unwrap()
    {
        ResponseData::FactorId(id) => id,
        _ => panic!("expected factor id"),
    };

    let fingerprint_factor = match send(
        &socket_path,
        Command::FactorAdd {
            input: FactorInput {
                identifier: "laptop-fp".into(),
                name: "Laptop fingerprint".into(),
                description: String::new(),
                kind: FactorKind::Fingerprint,
                password_mode: None,
            },
            secret: None,
        },
    )
    .await
    .unwrap()
    {
        ResponseData::FactorId(id) => id,
        _ => panic!("expected factor id"),
    };

    match send(
        &socket_path,
        Command::FactorAdd {
            input: FactorInput {
                identifier: "laptop-pw".into(),
                name: "duplicate".into(),
                description: String::new(),
                kind: FactorKind::Password,
                password_mode: Some(PasswordMode::Session),
            },
            secret: Some(b"pw".to_vec()),
        },
    )
    .await
    {
        Err(error) => assert_eq!(error, ProtocolError::FactorIdentifierExists),
        Ok(_) => panic!("expected duplicate factor rejection"),
    }

    match send(&socket_path, Command::FactorList).await.unwrap() {
        ResponseData::Factors(list) => {
            assert_eq!(list.len(), 3);
            assert!(list.iter().any(|factor| factor.id == password_factor));
        }
        _ => panic!("expected factors"),
    }

    let profile_id = match send(
        &socket_path,
        Command::ProfileAdd {
            identifier: "laptop".into(),
            name: "laptop".into(),
            description: String::new(),
            unlock_window_secs: 0,
            factor_ids: vec![password_factor.clone(), bluetooth_factor.clone()],
            credentials: vec![FactorCredential {
                factor_id: password_factor.clone(),
                secret: b"profile-pw".to_vec(),
            }],
        },
    )
    .await
    .unwrap()
    {
        ResponseData::ProfileId(id) => id,
        _ => panic!("expected profile id"),
    };

    // A profile without a functional factor is rejected by the daemon.
    match send(
        &socket_path,
        Command::ProfileAdd {
            identifier: "dummy-only".into(),
            name: "dummy".into(),
            description: String::new(),
            unlock_window_secs: 0,
            factor_ids: vec![bluetooth_factor.clone(), fingerprint_factor.clone()],
            credentials: Vec::new(),
        },
    )
    .await
    {
        Err(error) => assert_eq!(error, ProtocolError::NoFunctionalFactor),
        Ok(_) => panic!("expected the daemon to reject a dummy-only profile"),
    }

    match send(&socket_path, Command::ProfileList).await.unwrap() {
        ResponseData::Profiles(list) => {
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].id, profile_id);
            assert_eq!(list[0].identifier, "laptop");
            assert_eq!(list[0].factors.len(), 2);
            assert_eq!(list[0].factors[0].kind, FactorKind::Password);
            assert!(list[0].factors[0].functional);
            assert_eq!(list[0].factors[1].kind, FactorKind::Bluetooth);
            assert!(!list[0].factors[1].functional);
        }
        _ => panic!("expected profiles"),
    }

    send(
        &socket_path,
        Command::ProfileEdit {
            id: profile_id.clone(),
            identifier: None,
            name: None,
            description: None,
            unlock_window_secs: Some(3600),
        },
    )
    .await
    .unwrap();
    match send(&socket_path, Command::ProfileList).await.unwrap() {
        ResponseData::Profiles(list) => assert_eq!(list[0].unlock_window_secs, 3600),
        _ => panic!("expected profiles"),
    }
    send(
        &socket_path,
        Command::ProfileEdit {
            id: profile_id.clone(),
            identifier: None,
            name: None,
            description: None,
            unlock_window_secs: Some(0),
        },
    )
    .await
    .unwrap();

    // Changing the factor secret rewraps the profile share.
    send(
        &socket_path,
        Command::FactorEdit {
            id: password_factor.clone(),
            identifier: None,
            name: None,
            description: None,
            password_mode: None,
            old_secret: Some(b"profile-pw".to_vec()),
            new_secret: Some(b"profile-pw2".to_vec()),
        },
    )
    .await
    .unwrap();

    send(
        &socket_path,
        Command::ProfileDisableByIdentifier {
            identifier: "laptop".into(),
        },
    )
    .await
    .unwrap();
    send(
        &socket_path,
        Command::ProfileEnableByIdentifier {
            identifier: "laptop".into(),
        },
    )
    .await
    .unwrap();

    // A referenced factor cannot be deleted.
    match send(
        &socket_path,
        Command::FactorDelete {
            id: bluetooth_factor.clone(),
        },
    )
    .await
    {
        Err(error) => assert_eq!(error, ProtocolError::FactorInUse),
        Ok(_) => panic!("expected factor-in-use rejection"),
    }

    // Lock, then unlock through the profile and its updated password.
    send(&socket_path, Command::Lock).await.unwrap();
    send(
        &socket_path,
        Command::Unlock(UnlockMethod::Profile {
            id: profile_id,
            credentials: vec![FactorCredential {
                factor_id: password_factor.clone(),
                secret: b"profile-pw2".to_vec(),
            }],
        }),
    )
    .await
    .unwrap();

    match send(&socket_path, Command::Status).await.unwrap() {
        ResponseData::Status(status) => {
            assert_eq!(status.factors, 3);
            assert_eq!(status.profiles, 1);
        }
        _ => panic!("expected status"),
    }

    // Remove the profile by identifier; its factors can then be deleted.
    send(
        &socket_path,
        Command::ProfileDeleteByIdentifier {
            identifier: "laptop".into(),
        },
    )
    .await
    .unwrap();
    match send(&socket_path, Command::ProfileList).await.unwrap() {
        ResponseData::Profiles(list) => assert!(list.is_empty()),
        _ => panic!("expected profiles"),
    }
    send(
        &socket_path,
        Command::FactorDelete {
            id: bluetooth_factor,
        },
    )
    .await
    .unwrap();

    // Lock, then retrieval must fail.
    send(&socket_path, Command::Lock).await.unwrap();
    assert!(send(&socket_path, Command::EntryGet { id }).await.is_err());

    // Stop the daemon and verify socket cleanup.
    send(&socket_path, Command::Stop).await.unwrap();
    let joined = tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap();
    assert!(joined.is_ok());
    assert!(!socket_path.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_clients_do_not_corrupt_store() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("vault.bin");
    let socket_path = dir.path().join("secretd.sock");
    Vault::create(&vault_path, "master").unwrap();

    let handle = tokio::spawn(secretd::daemon::run_server(
        vault_path,
        socket_path.clone(),
        0,
    ));
    wait_for_socket(&socket_path).await;
    send(
        &socket_path,
        Command::Unlock(UnlockMethod::Master {
            password: "master".into(),
        }),
    )
    .await
    .unwrap();

    let mut tasks = Vec::new();
    for index in 0..8 {
        let socket = socket_path.clone();
        tasks.push(tokio::spawn(async move {
            let input = EntryInput {
                identifier: format!("t{index}"),
                title: format!("t{index}"),
                username: "u".into(),
                password: format!("p{index}"),
                url: String::new(),
                notes: String::new(),
                attributes: Default::default(),
            };
            send(&socket, Command::EntryAdd(input)).await
        }));
    }
    for task in tasks {
        assert!(matches!(
            task.await.unwrap().unwrap(),
            ResponseData::EntryId(_)
        ));
    }

    match send(&socket_path, Command::EntryList).await.unwrap() {
        ResponseData::Entries(list) => assert_eq!(list.len(), 8),
        _ => panic!("expected entries"),
    }

    send(&socket_path, Command::Stop).await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap();
}

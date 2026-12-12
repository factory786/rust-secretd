use secretd::ipc::protocol::{Command, ProtocolError, Request, Response};
use secretd::ipc::{read_frame, write_frame, MAX_FRAME};
use tokio::io::AsyncWriteExt;

#[tokio::test]
async fn framing_round_trip() {
    let (mut writer, mut reader) = tokio::io::duplex(4096);
    let payload = vec![7u8; 1000];
    write_frame(&mut writer, &payload).await.unwrap();
    assert_eq!(read_frame(&mut reader).await.unwrap(), payload);
}

#[tokio::test]
async fn oversized_frame_rejected() {
    let (mut writer, mut reader) = tokio::io::duplex(64);
    let len = (MAX_FRAME as u32 + 1).to_be_bytes();
    writer.write_all(&len).await.unwrap();
    writer.flush().await.unwrap();
    let error = read_frame(&mut reader).await.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn truncated_frame_rejected() {
    let (mut writer, mut reader) = tokio::io::duplex(64);
    writer.write_all(&10u32.to_be_bytes()).await.unwrap();
    writer.write_all(&[1, 2, 3]).await.unwrap();
    drop(writer);
    assert!(read_frame(&mut reader).await.is_err());
}

#[test]
fn protocol_round_trip() {
    let request = Request {
        version: 1,
        request_id: "abc".into(),
        command: Command::EntryGet { id: "x".into() },
    };
    let bytes = bincode::serialize(&request).unwrap();
    let decoded: Request = bincode::deserialize(&bytes).unwrap();
    assert_eq!(decoded.version, 1);
    assert_eq!(decoded.request_id, "abc");
    match decoded.command {
        Command::EntryGet { id } => assert_eq!(id, "x"),
        _ => panic!("wrong command"),
    }

    let response = Response {
        version: 1,
        request_id: "abc".into(),
        result: Err(ProtocolError::Locked),
    };
    let bytes = bincode::serialize(&response).unwrap();
    let decoded: Response = bincode::deserialize(&bytes).unwrap();
    assert!(matches!(decoded.result, Err(ProtocolError::Locked)));
}

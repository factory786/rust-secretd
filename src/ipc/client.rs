use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

use tokio::net::UnixStream;
use zeroize::Zeroize;

use super::protocol::{Request, Response};
use super::{read_frame, write_frame, ClientError, MAX_FRAME};

pub async fn send_request(socket: &Path, request: &Request) -> Result<Response, ClientError> {
    let mut stream = UnixStream::connect(socket).await?;

    let mut request_bytes =
        bincode::serialize(request).map_err(|e| ClientError::Codec(e.to_string()))?;
    let write_result = write_frame(&mut stream, &request_bytes).await;
    request_bytes.zeroize();
    write_result?;

    let mut response_bytes = read_frame(&mut stream).await?;
    let response: Response =
        bincode::deserialize(&response_bytes).map_err(|e| ClientError::Codec(e.to_string()))?;
    response_bytes.zeroize();
    Ok(response)
}

/// Blocking variant for the graphical client, which runs outside Tokio.
pub fn send_request_blocking(socket: &Path, request: &Request) -> Result<Response, ClientError> {
    let mut stream = std::os::unix::net::UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(Duration::from_secs(60)))?;
    stream.set_write_timeout(Some(Duration::from_secs(60)))?;

    let mut request_bytes =
        bincode::serialize(request).map_err(|e| ClientError::Codec(e.to_string()))?;
    let write_result = write_frame_blocking(&mut stream, &request_bytes);
    request_bytes.zeroize();
    write_result?;

    let mut response_bytes = read_frame_blocking(&mut stream)?;
    let response: Response =
        bincode::deserialize(&response_bytes).map_err(|e| ClientError::Codec(e.to_string()))?;
    response_bytes.zeroize();
    Ok(response)
}

fn write_frame_blocking(
    stream: &mut std::os::unix::net::UnixStream,
    payload: &[u8],
) -> Result<(), ClientError> {
    if payload.len() > MAX_FRAME {
        return Err(ClientError::Codec("frame exceeds maximum size".into()));
    }
    let len =
        u32::try_from(payload.len()).map_err(|_| ClientError::Codec("frame too large".into()))?;
    stream.write_all(&len.to_be_bytes())?;
    stream.write_all(payload)?;
    stream.flush()?;
    Ok(())
}

fn read_frame_blocking(
    stream: &mut std::os::unix::net::UnixStream,
) -> Result<Vec<u8>, ClientError> {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header)?;
    let len = u32::from_be_bytes(header) as usize;
    if len > MAX_FRAME {
        return Err(ClientError::Codec("frame exceeds maximum size".into()));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload)?;
    Ok(payload)
}

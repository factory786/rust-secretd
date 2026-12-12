use std::path::Path;

use tokio::net::UnixStream;
use zeroize::Zeroize;

use super::protocol::{Request, Response};
use super::{read_frame, write_frame, ClientError};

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

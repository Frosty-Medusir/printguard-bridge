use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::error::PrintGuardError;

pub async fn send_raw_tcp(
    printer_name: &str,
    host: &str,
    port: u16,
    timeout_secs: u64,
    payload: &[u8],
) -> Result<(), PrintGuardError> {
    let timeout = Duration::from_secs(timeout_secs.max(1));
    let addr = format!("{host}:{port}");

    let mut stream = tokio::time::timeout(timeout, TcpStream::connect(&addr))
        .await
        .map_err(|_| PrintGuardError::UpstreamDelivery {
            printer: printer_name.to_string(),
            reason: format!("TCP connect timed out to {addr}"),
        })?
        .map_err(|e| PrintGuardError::UpstreamDelivery {
            printer: printer_name.to_string(),
            reason: format!("TCP connect failed to {addr}: {e}"),
        })?;

    tokio::time::timeout(timeout, async {
        stream.write_all(payload).await?;
        stream.flush().await?;
        stream.shutdown().await
    })
    .await
    .map_err(|_| PrintGuardError::UpstreamDelivery {
        printer: printer_name.to_string(),
        reason: format!("TCP write timed out to {addr}"),
    })?
    .map_err(|e| PrintGuardError::UpstreamDelivery {
        printer: printer_name.to_string(),
        reason: format!("TCP write failed to {addr}: {e}"),
    })?;

    Ok(())
}

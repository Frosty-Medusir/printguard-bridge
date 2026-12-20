use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tracing::{debug, error, info, warn};

use crate::error::PrintGuardError;
use crate::pipeline::{IncomingJob, PrintPipeline};
use crate::state::AppState;

/// Binds a RAW TCP (JetDirect / AppSocket 9100+) listener for a specific virtual queue
/// and spawns its accept loop onto the Tokio runtime. Returns the bound `SocketAddr`
/// (useful when binding `:0` in tests).
pub async fn spawn_raw_tcp_listener(
    state: AppState,
    queue_name: String,
    bind_addr: SocketAddr,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), PrintGuardError> {
    let listener = TcpListener::bind(bind_addr).await.map_err(|e| {
        PrintGuardError::Config(format!(
            "failed to bind RAW TCP listener for queue '{queue_name}' on {bind_addr}: {e}"
        ))
    })?;
    let local_addr = listener.local_addr()?;
    info!(queue = %queue_name, addr = %local_addr, "RAW TCP 9100 listener started");

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        info!(queue = %queue_name, "RAW TCP listener shutting down");
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, peer_addr)) => {
                            let st = state.clone();
                            let q = queue_name.clone();
                            tokio::spawn(async move {
                                handle_raw_connection(st, q, stream, peer_addr).await;
                            });
                        }
                        Err(err) => {
                            warn!(queue = %queue_name, error = %err, "RAW TCP accept error");
                        }
                    }
                }
            }
        }
    });

    Ok((local_addr, handle))
}

async fn handle_raw_connection(
    state: AppState,
    queue_name: String,
    mut stream: TcpStream,
    peer_addr: SocketAddr,
) {
    let max_bytes = state.config.limits.max_job_bytes;
    let idle_timeout = Duration::from_secs(state.config.limits.raw_idle_timeout_secs.max(1));
    let total_timeout = Duration::from_secs(state.config.limits.raw_total_timeout_secs.max(5));
    let deadline = Instant::now() + total_timeout;

    let mut payload = Vec::with_capacity(8192);
    let mut buf = [0u8; 8192];

    loop {
        let remaining_total = deadline.saturating_duration_since(Instant::now());
        if remaining_total.is_zero() {
            warn!(queue = %queue_name, peer = %peer_addr, "RAW TCP total read timeout reached");
            break;
        }
        let step_timeout = if payload.is_empty() {
            remaining_total.min(Duration::from_secs(10))
        } else {
            remaining_total.min(idle_timeout)
        };

        match tokio::time::timeout(step_timeout, stream.read(&mut buf)).await {
            Ok(Ok(0)) => break, // Clean TCP EOF
            Ok(Ok(n)) => {
                if payload.len().saturating_add(n) > max_bytes {
                    warn!(
                        queue = %queue_name,
                        peer = %peer_addr,
                        max_bytes = max_bytes,
                        "RAW TCP job exceeded max_job_bytes; dropping connection"
                    );
                    return;
                }
                payload.extend_from_slice(&buf[..n]);
            }
            Ok(Err(err)) => {
                warn!(queue = %queue_name, peer = %peer_addr, error = %err, "RAW TCP read error");
                break;
            }
            Err(_) => {
                // Idle timeout after receiving data: treat as end of job stream
                debug!(
                    queue = %queue_name,
                    peer = %peer_addr,
                    bytes = payload.len(),
                    "RAW TCP idle timeout; finalizing job"
                );
                break;
            }
        }
    }

    if payload.is_empty() {
        debug!(queue = %queue_name, peer = %peer_addr, "ignoring empty RAW TCP connection");
        return;
    }

    let incoming = IncomingJob {
        source_protocol: "raw_tcp",
        source_queue: queue_name.clone(),
        node_ip: peer_addr.ip(),
        user_name: None,
        doc_title: None,
        copies: 1,
        raw_bytes: payload,
        preallocated_ipp_job_id: None,
    };

    if let Err(err) = PrintPipeline::process_job(&state, incoming).await {
        error!(queue = %queue_name, peer = %peer_addr, error = %err, "RAW TCP pipeline error");
    }
}

use crate::crypto::constant_time_eq;
use crate::protocol::{now_ms, ClientWsFrame, ServerWsFrame, EWSP_PROTOCOL_VERSION};
use crate::router::RouterCore;
use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::io::BufReader;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{
    tungstenite::{protocol::WebSocketConfig, Message},
    WebSocketStream,
};
use tracing::{debug, error, info, warn};

/// Maximum allowed byte length of the initial unauthenticated `AUTH` JSON frame (16 KiB)
const MAX_AUTH_FRAME_BYTES: usize = 16 * 1024;
/// Delay applied before closing rejected authentication attempts to throttle brute-force probing
const AUTH_FAILURE_DELAY_MS: u64 = 300;

pub async fn run_ws_server(
    router: Arc<RouterCore>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let cfg = router.config();
    let tls_acceptor = build_optional_tls_acceptor(
        cfg.ws.tls_cert_path.as_deref(),
        cfg.ws.tls_key_path.as_deref(),
    )?;

    let listener = TcpListener::bind(&cfg.ws.listen_addr)
        .await
        .with_context(|| format!("failed to bind WebSocket listener on {}", cfg.ws.listen_addr))?;

    let scheme = if tls_acceptor.is_some() { "wss" } else { "ws" };
    info!(
        addr = %cfg.ws.listen_addr,
        scheme,
        "External WebSocket server listening"
    );

    loop {
        tokio::select! {
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((tcp_stream, peer_addr)) => {
                        let local_ip = tcp_stream
                            .local_addr()
                            .map(|a| a.ip())
                            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));

                        // Layer-1 TCP firewall guard: drop unauthorized IP/port before TLS or WS upgrade
                        if !router.is_peer_endpoint_permitted(peer_addr, local_ip) {
                            warn!(
                                peer = %peer_addr,
                                "Rejected TCP connection before handshake: endpoint IP/port not whitelisted in static routes"
                            );
                            drop(tcp_stream);
                            continue;
                        }

                        let _ = tcp_stream.set_nodelay(true);
                        let router_clone = Arc::clone(&router);
                        let tls_clone = tls_acceptor.clone();
                        let max_ws_bytes = router.config().ws.max_ws_frame_bytes;

                        tokio::spawn(async move {
                            let mut ws_cfg = WebSocketConfig::default();
                            ws_cfg.max_message_size = Some(max_ws_bytes);
                            ws_cfg.max_frame_size = Some(max_ws_bytes);

                            let res = if let Some(acceptor) = tls_clone {
                                match acceptor.accept(tcp_stream).await {
                                    Ok(tls_stream) => match tokio_tungstenite::accept_async_with_config(
                                        tls_stream,
                                        Some(ws_cfg),
                                    )
                                    .await
                                    {
                                        Ok(ws) => handle_ws_connection(ws, peer_addr, local_ip, router_clone).await,
                                        Err(e) => Err(e.into()),
                                    },
                                    Err(e) => Err(e.into()),
                                }
                            } else {
                                match tokio_tungstenite::accept_async_with_config(
                                    tcp_stream,
                                    Some(ws_cfg),
                                )
                                .await
                                {
                                    Ok(ws) => handle_ws_connection(ws, peer_addr, local_ip, router_clone).await,
                                    Err(e) => Err(e.into()),
                                }
                            };

                            if let Err(e) = res {
                                debug!(peer = %peer_addr, error = %e, "WebSocket connection closed with error");
                            }
                        });
                    }
                    Err(e) => {
                        error!(error = %e, "TCP accept error on WebSocket listener");
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    info!("External WebSocket server shutting down");
                    break;
                }
            }
        }
    }

    Ok(())
}

async fn handle_ws_connection<S>(
    ws_stream: WebSocketStream<S>,
    peer_addr: SocketAddr,
    server_local_ip: IpAddr,
    router: Arc<RouterCore>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut ws_sink, mut ws_source) = ws_stream.split();
    let handshake_timeout = Duration::from_secs(router.config().ws.handshake_timeout_secs);

    // Step 1: Wait for AUTH frame within handshake timeout
    let first_msg = match tokio::time::timeout(handshake_timeout, ws_source.next()).await {
        Ok(Some(Ok(msg))) => msg,
        Ok(Some(Err(e))) => return Err(e.into()),
        Ok(None) => return Ok(()),
        Err(_) => {
            let err_json = serde_json::to_string(&ServerWsFrame::AuthErr {
                reason: "AUTH handshake timed out".to_string(),
            })?;
            let _ = ws_sink.send(Message::Text(err_json)).await;
            let _ = ws_sink.close().await;
            return Ok(());
        }
    };

    let auth_text = match first_msg {
        Message::Text(t) => {
            if t.len() > MAX_AUTH_FRAME_BYTES {
                warn!(peer = %peer_addr, len = t.len(), "Rejected oversized unauthenticated AUTH frame");
                let _ = ws_sink.close().await;
                return Ok(());
            }
            t
        }
        _ => {
            let err_json = serde_json::to_string(&ServerWsFrame::AuthErr {
                reason: "First WebSocket frame must be JSON AUTH".to_string(),
            })?;
            let _ = ws_sink.send(Message::Text(err_json)).await;
            let _ = ws_sink.close().await;
            return Ok(());
        }
    };

    let parsed_auth: ClientWsFrame = match serde_json::from_str(&auth_text) {
        Ok(frame) => frame,
        Err(e) => {
            let err_json = serde_json::to_string(&ServerWsFrame::AuthErr {
                reason: format!("Malformed AUTH JSON: {}", e),
            })?;
            let _ = ws_sink.send(Message::Text(err_json)).await;
            let _ = ws_sink.close().await;
            return Ok(());
        }
    };

    let (version, claimed_codename, token) = match parsed_auth {
        ClientWsFrame::Auth {
            version,
            codename,
            token,
        } => (version, codename, token),
        _ => {
            let err_json = serde_json::to_string(&ServerWsFrame::AuthErr {
                reason: "Expected AUTH frame before session commands".to_string(),
            })?;
            let _ = ws_sink.send(Message::Text(err_json)).await;
            let _ = ws_sink.close().await;
            return Ok(());
        }
    };

    if version != EWSP_PROTOCOL_VERSION {
        let err_json = serde_json::to_string(&ServerWsFrame::AuthErr {
            reason: format!(
                "Unsupported EWSP version {} (expected {})",
                version, EWSP_PROTOCOL_VERSION
            ),
        })?;
        let _ = ws_sink.send(Message::Text(err_json)).await;
        let _ = ws_sink.close().await;
        return Ok(());
    }

    let expected_token = router.config().ws.auth_token.as_bytes();
    if !constant_time_eq(token.as_bytes(), expected_token) {
        warn!(peer = %peer_addr, "Rejected WebSocket AUTH: invalid token");
        tokio::time::sleep(Duration::from_millis(AUTH_FAILURE_DELAY_MS)).await;
        let err_json = serde_json::to_string(&ServerWsFrame::AuthErr {
            reason: "Invalid authentication token".to_string(),
        })?;
        let _ = ws_sink.send(Message::Text(err_json)).await;
        let _ = ws_sink.close().await;
        return Ok(());
    }

    let bound_codename =
        match router.authenticate_route(peer_addr, server_local_ip, claimed_codename.as_deref()) {
            Ok(code) => code,
            Err(reason) => {
                warn!(
                    peer = %peer_addr,
                    error = %reason,
                    "Rejected WebSocket AUTH: static host/port/codename mismatch"
                );
                tokio::time::sleep(Duration::from_millis(AUTH_FAILURE_DELAY_MS)).await;
                let err_json = serde_json::to_string(&ServerWsFrame::AuthErr {
                    reason: reason.to_string(),
                })?;
                let _ = ws_sink.send(Message::Text(err_json)).await;
                let _ = ws_sink.close().await;
                return Ok(());
            }
        };

    // Step 2: Register stateful duplex session and flush offline queue
    let (tx, mut rx) = mpsc::unbounded_channel::<ServerWsFrame>();
    let (session_id, pending_offline_count) = router.register_session(&bound_codename, tx.clone()).await;

    let auth_ok = ServerWsFrame::AuthOk {
        codename: bound_codename.clone(),
        node_id: router.config().node.node_id.clone(),
        poll_interval_secs: router.config().mail.poll_interval_secs,
        pending_offline_count,
        destinations: router.list_destinations_for(&bound_codename),
    };
    ws_sink
        .send(Message::Text(serde_json::to_string(&auth_ok)?))
        .await?;

    // Step 3: Spawn writer task for server -> client pushes
    let writer_handle = tokio::spawn(async move {
        while let Some(server_frame) = rx.recv().await {
            if let Ok(json_text) = serde_json::to_string(&server_frame) {
                if ws_sink.send(Message::Text(json_text)).await.is_err() {
                    break;
                }
            }
        }
        let _ = ws_sink.close().await;
    });

    // Step 4: Reader loop for client -> server stateful requests
    while let Some(msg_res) = ws_source.next().await {
        let msg = match msg_res {
            Ok(m) => m,
            Err(e) => {
                debug!(codename = %bound_codename, error = %e, "WebSocket read error");
                break;
            }
        };

        match msg {
            Message::Text(text) => match serde_json::from_str::<ClientWsFrame>(&text) {
                Ok(ClientWsFrame::Send {
                    client_req_id,
                    dst_codename,
                    content_type,
                    payload_b64,
                }) => {
                    router
                        .handle_client_send(
                            &bound_codename,
                            client_req_id,
                            &dst_codename,
                            content_type,
                            payload_b64,
                        )
                        .await;
                }
                Ok(ClientWsFrame::DeliverAck { msg_id }) => {
                    router
                        .handle_client_deliver_ack(&bound_codename, &msg_id)
                        .await;
                }
                Ok(ClientWsFrame::Routes) => {
                    let _ = tx.send(ServerWsFrame::RoutesResp {
                        destinations: router.list_destinations_for(&bound_codename),
                    });
                }
                Ok(ClientWsFrame::Ping { ts_ms }) => {
                    let _ = tx.send(ServerWsFrame::Pong {
                        ts_ms: ts_ms.unwrap_or_else(now_ms),
                    });
                }
                Ok(ClientWsFrame::Auth { .. }) => {
                    let _ = tx.send(ServerWsFrame::Error {
                        reason: "Session is already authenticated".to_string(),
                    });
                }
                Err(e) => {
                    let _ = tx.send(ServerWsFrame::Error {
                        reason: format!("Invalid EWSP frame JSON: {}", e),
                    });
                }
            },
            Message::Close(_) => break,
            Message::Ping(_) | Message::Pong(_) => {}
            Message::Binary(_) | Message::Frame(_) => {
                let _ = tx.send(ServerWsFrame::Error {
                    reason: "EWSP/1.0 requires UTF-8 JSON text frames (encode binary payloads in payload_b64)".to_string(),
                });
            }
        }
    }

    router.unregister_session(&bound_codename, session_id).await;
    drop(tx);
    let _ = writer_handle.await;
    Ok(())
}

fn build_optional_tls_acceptor(
    cert_path: Option<&str>,
    key_path: Option<&str>,
) -> Result<Option<TlsAcceptor>> {
    let (Some(cert_file), Some(key_file)) = (cert_path, key_path) else {
        return Ok(None);
    };

    let cert_bytes = std::fs::read(cert_file)
        .with_context(|| format!("failed to read TLS certificate '{}'", cert_file))?;
    let key_bytes = std::fs::read(key_file)
        .with_context(|| format!("failed to read TLS private key '{}'", key_file))?;

    let mut cert_reader = BufReader::new(cert_bytes.as_slice());
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("failed to parse PEM certificate chain")?;

    let mut key_reader = BufReader::new(key_bytes.as_slice());
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .context("failed to parse PEM private key")?
        .ok_or_else(|| anyhow::anyhow!("no private key found in '{}'", key_file))?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("failed to configure WSS TLS protocol versions")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("invalid TLS certificate/key pair")?;

    Ok(Some(TlsAcceptor::from(Arc::new(server_cfg))))
}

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

const MAX_AUTH_FRAME_BYTES: usize = 16 * 1024;
const AUTH_FAILURE_DELAY_MS: u64 = 300;

pub async fn run_ws_server(
    router: Arc<RouterCore>,
    mut shutdown_rx: watch::Receiver<bool>,
    bind_ready_tx: Option<tokio::sync::oneshot::Sender<std::result::Result<(), String>>>,
) -> Result<()> {
    let boot_cfg = router.config_arc();
    let tls_acceptor = match build_optional_tls_acceptor(
        boot_cfg.ws.tls_cert_path.as_deref(),
        boot_cfg.ws.tls_key_path.as_deref(),
    ) {
        Ok(acc) => acc,
        Err(e) => {
            if let Some(tx) = bind_ready_tx {
                let _ = tx.send(Err(format!("{:#}", e)));
            }
            return Err(e);
        }
    };

    let listener = match TcpListener::bind(&boot_cfg.ws.listen_addr)
        .await
        .with_context(|| {
            format!(
                "failed to bind WebSocket listener on {}",
                boot_cfg.ws.listen_addr
            )
        }) {
        Ok(l) => {
            if let Some(tx) = bind_ready_tx {
                let _ = tx.send(Ok(()));
            }
            l
        }
        Err(e) => {
            if let Some(tx) = bind_ready_tx {
                let _ = tx.send(Err(format!("{:#}", e)));
            }
            return Err(e);
        }
    };

    let scheme = if tls_acceptor.is_some() { "wss" } else { "ws" };
    info!(
        addr = %boot_cfg.ws.listen_addr,
        scheme,
        source_ips_restricted = boot_cfg.ws.source_ips.is_some(),
        source_ports_restricted = boot_cfg.ws.source_ports.is_some(),
        "External WebSocket proxy entry server listening"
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

                        if !router.allows_ws_client_source(peer_addr, local_ip) {
                            warn!(
                                peer = %peer_addr,
                                "Rejected TCP connection before handshake: client source blocked by ws.source_ips / ws.source_ports"
                            );
                            router.db().record_ws_auth_rejected(
                                &peer_addr.to_string(),
                                "客户端源地址不在 ws.source_ips / ws.source_ports 白名单中",
                                true,
                            );
                            drop(tcp_stream);
                            continue;
                        }

                        let _ = tcp_stream.set_nodelay(true);
                        let router_clone = Arc::clone(&router);
                        let tls_clone = tls_acceptor.clone();
                        let max_ws_bytes = router.config_arc().ws.max_ws_frame_bytes;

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
    let cfg_now = router.config_arc();
    let handshake_timeout = Duration::from_secs(cfg_now.ws.handshake_timeout_secs);

    let first_msg = match tokio::time::timeout(handshake_timeout, ws_source.next()).await {
        Ok(Some(Ok(msg))) => msg,
        Ok(Some(Err(e))) => return Err(e.into()),
        Ok(None) => return Ok(()),
        Err(_) => {
            router
                .db()
                .record_ws_auth_rejected(&peer_addr.to_string(), "AUTH 握手超时", false);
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
                router.db().record_ws_auth_rejected(
                    &peer_addr.to_string(),
                    "未鉴权首帧超过 16 KiB 上限",
                    false,
                );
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

    let (version, claimed_source_id, token) = match parsed_auth {
        ClientWsFrame::Auth {
            version,
            source_id,
            token,
        } => (version, source_id, token),
        _ => {
            let err_json = serde_json::to_string(&ServerWsFrame::AuthErr {
                reason: "Expected AUTH frame before proxy session commands".to_string(),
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

    let fresh_cfg = router.config_arc();
    let expected_token = fresh_cfg.ws.auth_token.as_bytes();
    if !constant_time_eq(token.as_bytes(), expected_token) {
        warn!(peer = %peer_addr, "Rejected WebSocket AUTH: invalid token");
        router
            .db()
            .record_ws_auth_rejected(&peer_addr.to_string(), "WS 鉴权 Token 无效", false);
        tokio::time::sleep(Duration::from_millis(AUTH_FAILURE_DELAY_MS)).await;
        let err_json = serde_json::to_string(&ServerWsFrame::AuthErr {
            reason: "Invalid authentication token".to_string(),
        })?;
        let _ = ws_sink.send(Message::Text(err_json)).await;
        let _ = ws_sink.close().await;
        return Ok(());
    }

    let (tx, mut rx) = mpsc::unbounded_channel::<ServerWsFrame>();
    let session = router
        .register_session(
            claimed_source_id.as_deref(),
            peer_addr,
            server_local_ip,
            tx.clone(),
        )
        .await;

    let auth_ok = ServerWsFrame::AuthOk {
        source_id: session.source_id.clone(),
        node_id: fresh_cfg.node.node_id.clone(),
        poll_interval_secs: fresh_cfg.mail.poll_interval_secs,
        routes: router.list_routes(),
    };
    ws_sink
        .send(Message::Text(serde_json::to_string(&auth_ok)?))
        .await?;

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

    while let Some(msg_res) = ws_source.next().await {
        let msg = match msg_res {
            Ok(m) => m,
            Err(e) => {
                debug!(source_id = %session.source_id, error = %e, "WebSocket read error");
                break;
            }
        };

        match msg {
            Message::Text(text) => match serde_json::from_str::<ClientWsFrame>(&text) {
                Ok(ClientWsFrame::ProxyOpen {
                    stream_id,
                    dst_codename,
                    dst_port,
                    payload_b64,
                    eof,
                }) => {
                    router
                        .handle_client_proxy_open(
                            &session,
                            stream_id,
                            dst_codename,
                            dst_port,
                            payload_b64,
                            eof,
                        )
                        .await;
                }
                Ok(ClientWsFrame::ProxyData {
                    stream_id,
                    payload_b64,
                    eof,
                }) => {
                    router
                        .handle_client_proxy_data(session.session_id, stream_id, payload_b64, eof)
                        .await;
                }
                Ok(ClientWsFrame::ProxyClose {
                    stream_id,
                    reason: _,
                }) => {
                    router
                        .handle_client_proxy_close(session.session_id, stream_id)
                        .await;
                }
                Ok(ClientWsFrame::Routes) => {
                    let _ = tx.send(ServerWsFrame::RoutesResp {
                        routes: router.list_routes(),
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
                    reason: "EWSP requires UTF-8 JSON text frames".to_string(),
                });
            }
        }
    }

    router.unregister_session(session.session_id).await;
    drop(tx);
    let _ = writer_handle.await;
    Ok(())
}

pub fn build_optional_tls_acceptor(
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
        .context("failed to configure TLS protocol versions")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("invalid TLS certificate/key pair")?;

    Ok(Some(TlsAcceptor::from(Arc::new(server_cfg))))
}

mod app;
mod authframe;
mod bridge;
mod client_auth;
mod codec;
mod commands;
mod creds;
mod dump;
mod endpoints;
mod gui;
mod shapes;
mod packet_decode;
mod relay;
mod rules;
mod server_auth;
mod server_session;

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use tokio::net::lookup_host;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Parser, Clone)]
#[command(about = "Proxy QUIC MITM dual-auth transparent pour Hytale")]
struct Args {
    #[arg(long, default_value = "0.0.0.0:5031")]
    listen: SocketAddr,

    #[arg(long, default_value = "")]
    upstream: String,

    #[arg(long)]
    sni: Option<String>,

    #[arg(long, env = "HYTALE_SESSION_TOKEN")]
    session_token: Option<String>,

    #[arg(long, env = "HYTALE_IDENTITY_TOKEN")]
    identity_token: Option<String>,

    #[arg(long, default_value = "/Users/anna/hytaleServ/auth.enc")]
    auth_enc: String,

    #[arg(long, default_value = "/Users/anna/hytaleServ/proxy-server-creds.json")]
    server_creds: String,

    #[arg(long)]
    server_login: bool,

    #[arg(long)]
    verbose: bool,

    #[arg(long)]
    gui: bool,
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("build tokio runtime")
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();

    let args = Args::parse();
    endpoints::install_provider();
    codec::VERBOSE.store(args.verbose, Ordering::Relaxed);

    if args.server_login {
        return runtime()?.block_on(server_login(&args));
    }

    let state = Arc::new(app::AppState::new());
    *state.upstream.lock().unwrap() = args.upstream.clone();
    *state.sni_override.lock().unwrap() = args.sni.clone();
    app::init(state.clone());

    if args.gui {
        let bg_args = args.clone();
        std::thread::spawn(move || {
            let rt = match runtime() {
                Ok(rt) => rt,
                Err(e) => {
                    error!(error = %format!("{e:#}"), "runtime build failed");
                    return;
                }
            };
            rt.block_on(async move {
                if let Err(e) = run(bg_args).await {
                    error!(error = %format!("{e:#}"), "proxy stopped");
                    if let Some(a) = app::state() {
                        a.set_status(format!("error: {e:#}"));
                    }
                }
            });
        });
        gui::run(state)
    } else {
        runtime()?.block_on(run(args))
    }
}

async fn resolve_upstream() -> Result<(SocketAddr, String)> {
    let target = app::state().map(|a| a.upstream()).unwrap_or_default();
    if target.trim().is_empty() {
        anyhow::bail!("no upstream set — set the target server in the GUI (or pass --upstream)");
    }
    let addr = lookup_host(&target)
        .await
        .with_context(|| format!("resolve upstream {target}"))?
        .next()
        .with_context(|| format!("no address for upstream {target}"))?;
    let sni = app::state()
        .and_then(|a| a.sni_override.lock().unwrap().clone())
        .unwrap_or_else(|| {
            target
                .rsplit_once(':')
                .map(|(host, _)| host.to_string())
                .unwrap_or_else(|| "localhost".to_string())
        });
    Ok((addr, sni))
}

async fn server_login(args: &Args) -> Result<()> {
    let token = server_session::run_device_login()
        .await
        .context("server device login")?;
    let mut creds = server_session::ServerCredsFile::from(&token);
    if let Ok(uuid) = server_session::resolve_profile_uuid(
        &token.access_token,
        Some(std::path::Path::new(&args.auth_enc)),
    )
    .await
    {
        creds.profile_uuid = Some(uuid);
    }
    creds
        .save(std::path::Path::new(&args.server_creds))
        .context("save server creds")?;
    info!(path = %args.server_creds, "hytale:server credentials saved — rerun without --server-login");
    Ok(())
}

async fn run(args: Args) -> Result<()> {
    dump::spawn();
    let visible = creds::env_token_report();
    if visible.is_empty() {
        info!("no HYTALE_*/TOKEN env vars visible in this process environment");
    } else {
        info!(vars = ?visible, "token-like env vars visible (names only)");
    }

    let mut session_token = args.session_token.clone();
    let mut identity_token = args.identity_token.clone();
    if session_token.is_none() {
        let (game_session, game_identity) = creds::tokens_from_game_process();
        if game_session.is_some() {
            info!("read live tokens from the running HytaleClient process");
        }
        session_token = session_token.or(game_session);
        identity_token = identity_token.or(game_identity);
    }
    let session_token = session_token.context(
        "no session token: launch the game (auto-read from HytaleClient), set HYTALE_SESSION_TOKEN, or pass --session-token",
    )?;
    let client_session = creds::load_client_session(session_token, identity_token)
        .await
        .context("load client session (env tokens)")?;
    info!("client session ready (hytale:client, from env tokens)");

    let server_creds_path = std::path::Path::new(&args.server_creds);
    let server_creds = if server_creds_path.exists() {
        server_session::ServerCredsFile::load(server_creds_path)
            .with_context(|| format!("load {}", args.server_creds))?
            .to_stored()
    } else {
        server_session::load_credentials(std::path::Path::new(&args.auth_enc))
            .with_context(|| format!("decrypt {}", args.auth_enc))?
    };
    let server_ss = server_session::open_server_session(&server_creds, Some(server_creds_path))
        .await
        .context("open hytale:server session (run once with --server-login if auth.enc is expired)")?;
    let server_session = creds::server_session_from(server_ss, args.server_creds.clone());
    info!("server session ready (hytale:server, from auth.enc)");

    {
        let refreshing = server_session.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(40 * 60)).await;
                match refreshing.refresh_server().await {
                    Ok(()) => info!("server session refreshed"),
                    Err(e) => warn!(error = %format!("{e:#}"), "server session refresh failed"),
                }
            }
        });
    }

    let server_cert = endpoints::generate_cert("localhost")?;
    let client_cert = endpoints::generate_cert("hytale-proxy")?;
    let server_fingerprint = server_cert.fingerprint_b64url.clone();
    let client_fingerprint = client_cert.fingerprint_b64url.clone();

    let server_endpoint = endpoints::server_endpoint(&server_cert, args.listen)?;
    let client_endpoint = endpoints::client_endpoint(&client_cert)?;

    let target = app::state().map(|a| a.upstream()).unwrap_or_default();
    info!(listen = %args.listen, upstream = %target, "hytale_proxy dual-auth bridge listening");
    if let Some(a) = app::state() {
        a.set_status(format!("listening {} → {}", args.listen, target));
    }

    while let Some(incoming) = server_endpoint.accept().await {
        let server_session = server_session.clone();
        let client_session = client_session.clone();
        let client_endpoint = client_endpoint.clone();
        let server_fingerprint = server_fingerprint.clone();
        let client_fingerprint = client_fingerprint.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(
                incoming,
                server_session,
                client_session,
                client_endpoint,
                server_fingerprint,
                client_fingerprint,
            )
            .await
            {
                warn!(error = %format!("{e:#}"), "session ended with error");
            }
        });
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle(
    incoming: quinn::Incoming,
    server_session: Arc<creds::Session>,
    client_session: Arc<creds::Session>,
    client_endpoint: quinn::Endpoint,
    server_fingerprint: String,
    client_fingerprint: String,
) -> Result<()> {
    let client_conn = incoming.await.context("client QUIC handshake")?;
    info!(remote = %client_conn.remote_address(), "client connected");

    let (upstream, sni) = match resolve_upstream().await {
        Ok(v) => v,
        Err(e) => {
            client_conn.close(3u32.into(), b"no upstream set");
            return Err(e);
        }
    };
    info!(upstream = %upstream, sni = %sni, "connecting to upstream");

    let (client_send, mut client_recv) = client_conn
        .accept_bi()
        .await
        .context("accept client bi-stream")?;

    let mut server_buf = bytes::BytesMut::new();
    let params = authframe::read_connect(&mut client_recv, &mut server_buf)
        .await
        .context("read client Connect")?;
    let client_identity = params
        .identity_token
        .clone()
        .context("client Connect has no identity_token")?;
    info!(
        crc = params.protocol_crc,
        build = params.protocol_build_number,
        version = %params.client_version,
        client_type = params.client_type,
        "client Connect parsed"
    );

    let server_half = async {
        server_auth::run_server_half(
            server_session.clone(),
            server_fingerprint,
            client_send,
            client_recv,
            server_buf,
            client_identity,
        )
        .await
        .context("SERVER-LEG (client-facing)")
    };

    let client_half = {
        let session = client_session.clone();
        let params = params.clone();
        async move {
            let upstream_conn = client_endpoint
                .connect(upstream, &sni)
                .context("client connect")?
                .await
                .context("upstream QUIC handshake")?;
            let (send, recv) = upstream_conn
                .open_bi()
                .await
                .context("open upstream bi-stream")?;
            let (send, recv, leftover) =
                client_auth::run_client_half(session, client_fingerprint, send, recv, params)
                    .await
                    .context("CLIENT-LEG (server-facing)")?;
            Ok::<_, anyhow::Error>((upstream_conn, send, recv, leftover))
        }
    };

    let ((to_client, from_client, from_client_leftover), (upstream_conn, to_server, from_server, from_server_leftover)) =
        tokio::try_join!(server_half, client_half).context("dual-auth handshake")?;
    info!("both auth halves complete — starting bridge");

    bridge::run(
        client_conn,
        to_client,
        from_client,
        from_client_leftover,
        upstream_conn,
        to_server,
        from_server,
        from_server_leftover,
    )
    .await;
    Ok(())
}

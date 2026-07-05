use std::sync::Arc;

use anyhow::{Context, Result};
use bytes::BytesMut;
use quinn::{RecvStream, SendStream};
use tracing::info;

use crate::authframe::{self, ID_AUTH_GRANT, ID_AUTH_TOKEN, ID_SERVER_AUTH_TOKEN};
use crate::creds::Session;

pub async fn run_server_half(
    session: Arc<Session>,
    server_fingerprint: String,
    mut send: SendStream,
    mut recv: RecvStream,
    mut buf: BytesMut,
    client_identity_token: String,
) -> Result<(SendStream, RecvStream, BytesMut)> {
    let grant = session
        .service()
        .request_grant(&client_identity_token, &session.server_audience)
        .await
        .context("server-half POST /server-join/auth-grant")?;
    let auth_grant = authframe::serialize_auth_grant(&grant, &session.identity());
    authframe::write_frame(&mut send, ID_AUTH_GRANT, &auth_grant).await?;
    info!("server-half: AuthGrant sent to client, waiting for AuthToken");

    let auth_token = authframe::read_until(&mut recv, &mut buf, ID_AUTH_TOKEN).await?;
    let (_access, server_grant) = authframe::parse_auth_token(&auth_token)?;
    let server_grant =
        server_grant.context("client AuthToken missing server_authorization_grant")?;

    let server_access_token = session
        .service()
        .exchange_grant_for_token(&server_grant, &server_fingerprint)
        .await
        .context("server-half POST /server-join/auth-token")?;
    let server_auth_token = authframe::serialize_server_auth_token(&server_access_token, None);
    authframe::write_frame(&mut send, ID_SERVER_AUTH_TOKEN, &server_auth_token).await?;
    info!("server-half: ServerAuthToken sent — client authenticated to proxy");

    Ok((send, recv, buf))
}

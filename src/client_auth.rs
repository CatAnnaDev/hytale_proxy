use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use bytes::BytesMut;
use hytale_client::packets::{AuthGrant, AuthToken};
use quinn::{RecvStream, SendStream};
use tracing::info;

use crate::authframe::{self, ConnectParams, ID_AUTH_GRANT, ID_AUTH_TOKEN, ID_CONNECT, ID_SERVER_AUTH_TOKEN};
use crate::creds::Session;

pub async fn run_client_half(
    session: Arc<Session>,
    client_fingerprint: String,
    mut send: SendStream,
    mut recv: RecvStream,
    params: ConnectParams,
) -> Result<(SendStream, RecvStream, BytesMut)> {
    let identity = session.identity();
    let connect_payload = authframe::serialize_connect(
        params.protocol_crc,
        params.protocol_build_number,
        &params.client_version,
        params.client_type,
        &identity,
        &params.language,
    );
    authframe::write_frame(&mut send, ID_CONNECT, &connect_payload).await?;
    info!("client-half: Connect sent to real server, waiting for AuthGrant");

    let mut buf = BytesMut::new();
    let auth_grant_payload = authframe::read_until(&mut recv, &mut buf, ID_AUTH_GRANT).await?;
    let grant = AuthGrant::parse(&auth_grant_payload).map_err(|e| anyhow!("parse AuthGrant: {e}"))?;
    let authorization_grant = grant
        .authorization_grant
        .context("upstream AuthGrant missing authorization_grant")?;
    let server_identity_token = grant
        .server_identity_token
        .context("upstream AuthGrant missing server_identity_token")?;

    let service = session.service();
    let (access_token, server_authorization_grant) = tokio::try_join!(
        service.exchange_grant_for_token(&authorization_grant, &client_fingerprint),
        service.request_grant(&server_identity_token, &session.client_audience),
    )
    .context("client-half mutual-auth exchange")?;

    let token = AuthToken {
        access_token: Some(access_token),
        server_authorization_grant: Some(server_authorization_grant),
    };
    let mut token_payload = BytesMut::new();
    token
        .serialize(&mut token_payload)
        .map_err(|e| anyhow!("serialize upstream AuthToken: {e}"))?;
    authframe::write_frame(&mut send, ID_AUTH_TOKEN, &token_payload).await?;
    info!("client-half: AuthToken sent to real server");

    let _server_auth_token = authframe::read_until(&mut recv, &mut buf, ID_SERVER_AUTH_TOKEN).await?;
    info!("client-half: ServerAuthToken received — proxy authenticated to real server");

    Ok((send, recv, buf))
}

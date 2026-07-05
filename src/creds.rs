use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use hytale_client::auth_exchange::{self, SessionServiceClient};

use crate::server_session::{self, ServerSession};

pub struct Session {
    identity_token: Mutex<String>,
    service: Mutex<Arc<SessionServiceClient>>,
    pub server_audience: String,
    pub client_audience: String,
    creds_path: Option<String>,
}

impl Session {
    pub fn identity(&self) -> String {
        self.identity_token.lock().unwrap().clone()
    }

    pub fn service(&self) -> Arc<SessionServiceClient> {
        self.service.lock().unwrap().clone()
    }

    pub fn refreshable(&self) -> bool {
        self.creds_path.is_some()
    }

    pub async fn refresh_server(&self) -> Result<()> {
        let path = self
            .creds_path
            .clone()
            .context("session has no server creds path")?;
        let p = std::path::Path::new(&path);
        let creds = server_session::ServerCredsFile::load(p)
            .context("load server creds for refresh")?
            .to_stored();
        let ss = server_session::open_server_session(&creds, Some(p))
            .await
            .context("re-open server session")?;
        *self.identity_token.lock().unwrap() = ss.identity_token;
        *self.service.lock().unwrap() = Arc::new(ss.session_service);
        Ok(())
    }
}

fn audiences() -> (String, String) {
    (
        uuid::Uuid::new_v4().to_string(),
        uuid::Uuid::new_v4().to_string(),
    )
}

pub async fn load_client_session(
    session_token: String,
    identity_token: Option<String>,
) -> Result<Arc<Session>> {
    let identity_token = match identity_token {
        Some(token) if !token.is_empty() => token,
        _ => {
            auth_exchange::profiles::refresh_session(&session_token)
                .await
                .context("derive identity_token via /game-session/refresh")?
                .identity_token
        }
    };
    let service = Arc::new(
        SessionServiceClient::new(session_token).context("build SessionServiceClient")?,
    );
    let (server_audience, client_audience) = audiences();
    Ok(Arc::new(Session {
        identity_token: Mutex::new(identity_token),
        service: Mutex::new(service),
        server_audience,
        client_audience,
        creds_path: None,
    }))
}

pub fn server_session_from(ss: ServerSession, creds_path: String) -> Arc<Session> {
    let (server_audience, client_audience) = audiences();
    Arc::new(Session {
        identity_token: Mutex::new(ss.identity_token),
        service: Mutex::new(Arc::new(ss.session_service)),
        server_audience,
        client_audience,
        creds_path: Some(creds_path),
    })
}

pub fn tokens_from_game_process() -> (Option<String>, Option<String>) {
    let pids = match std::process::Command::new("pgrep")
        .args(["-f", "MacOS/HytaleClient"])
        .output()
    {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).into_owned(),
        _ => return (None, None),
    };
    let mut session = None;
    let mut identity = None;
    for pid in pids.split_whitespace() {
        let out = match std::process::Command::new("ps")
            .args(["eww", "-p", pid])
            .output()
        {
            Ok(out) if out.status.success() => out.stdout,
            _ => continue,
        };
        let text = String::from_utf8_lossy(&out);
        for token in text.split_whitespace() {
            if let Some(v) = token.strip_prefix("HYTALE_SESSION_TOKEN=") {
                session = Some(v.to_string());
            }
            if let Some(v) = token.strip_prefix("HYTALE_IDENTITY_TOKEN=") {
                identity = Some(v.to_string());
            }
        }
        if session.is_some() {
            break;
        }
    }
    (session, identity)
}

pub fn env_token_report() -> Vec<String> {
    let mut names: Vec<String> = std::env::vars()
        .map(|(k, _)| k)
        .filter(|k| {
            let u = k.to_uppercase();
            u.contains("HYTALE") || u.contains("TOKEN")
        })
        .collect();
    names.sort();
    names
}

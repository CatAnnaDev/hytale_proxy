use std::path::Path;
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use hytale_client::auth_exchange::SessionServiceClient;
use hytale_client::bson::{self, Bson};
use hytale_client::oauth::{OAuthClient, TokenResponse};

const PBKDF2_SALT: &[u8] = b"HytaleAuthCredentialStore";
const PBKDF2_ITERS: u32 = 100_000;
const GCM_IV_LEN: usize = 12;

#[derive(Debug, Clone)]
pub struct StoredCredentials {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at: Option<i64>,
    pub profile_uuid: Option<Uuid>,
}

pub fn hardware_uuid() -> Result<Uuid> {
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("/usr/sbin/ioreg")
            .args(["-rd1", "-c", "IOPlatformExpertDevice"])
            .output()
            .context("run ioreg")?;
        let s = String::from_utf8_lossy(&out.stdout);
        for line in s.lines() {
            if line.contains("IOPlatformUUID") {
                if let Some(start) = line
                    .find('"')
                    .and_then(|i| line[i + 1..].find('"').map(|j| i + 1 + j + 1))
                {
                    if let Some(open) = line[start..].find('"') {
                        let from = start + open + 1;
                        if let Some(close) = line[from..].find('"') {
                            return Uuid::parse_str(&line[from..from + close])
                                .context("parse IOPlatformUUID");
                        }
                    }
                }
            }
        }
        bail!("IOPlatformUUID not found in ioreg output");
    }
    #[cfg(target_os = "linux")]
    {
        for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
            if let Ok(s) = std::fs::read_to_string(path) {
                let s = s.trim();
                if s.len() == 32 {
                    let hyph = format!(
                        "{}-{}-{}-{}-{}",
                        &s[0..8],
                        &s[8..12],
                        &s[12..16],
                        &s[16..20],
                        &s[20..32]
                    );
                    return Uuid::parse_str(&hyph).context("parse machine-id");
                }
            }
        }
        bail!("no /etc/machine-id found");
    }
    #[cfg(target_os = "windows")]
    {
        bail!("Windows hardware UUID not implemented yet");
    }
}

pub fn derive_key(hw_uuid: Uuid) -> Result<[u8; 32]> {
    let password = hw_uuid.to_string();
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2::<hmac::Hmac<Sha256>>(password.as_bytes(), PBKDF2_SALT, PBKDF2_ITERS, &mut key)
        .map_err(|e| anyhow!("pbkdf2: {e}"))?;
    Ok(key)
}

pub fn load_credentials(auth_enc_path: &Path) -> Result<StoredCredentials> {
    let encrypted = std::fs::read(auth_enc_path)
        .with_context(|| format!("read {}", auth_enc_path.display()))?;
    if encrypted.len() < GCM_IV_LEN + 16 {
        bail!("auth.enc too short ({} bytes)", encrypted.len());
    }

    let hw_uuid = hardware_uuid().context("hardware UUID")?;
    let key_bytes = derive_key(hw_uuid)?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key_bytes));
    let (iv, ct) = encrypted.split_at(GCM_IV_LEN);
    let plaintext = cipher.decrypt(Nonce::from_slice(iv), ct).map_err(|_| {
        anyhow!("AES-GCM decrypt failed (wrong hardware? auth.enc from another machine?)")
    })?;

    parse_bson_credentials(&plaintext)
}

fn parse_bson_credentials(plaintext: &[u8]) -> Result<StoredCredentials> {
    let doc = bson::decode_document(plaintext).map_err(|e| anyhow!("BSON decode: {:?}", e))?;
    let mut creds = StoredCredentials {
        access_token: String::new(),
        refresh_token: None,
        expires_at: None,
        profile_uuid: None,
    };
    for (key, value) in doc {
        match (key.as_str(), value) {
            ("AccessToken", Bson::String(s)) => creds.access_token = s,
            ("RefreshToken", Bson::String(s)) => creds.refresh_token = Some(s),
            ("ExpiresAt", Bson::DateTime(ms)) => creds.expires_at = Some(ms / 1000),
            ("ProfileUuid", Bson::String(s)) => creds.profile_uuid = Uuid::parse_str(&s).ok(),
            _ => {}
        }
    }
    if creds.access_token.is_empty() {
        bail!("auth.enc decrypted but AccessToken field missing");
    }
    Ok(creds)
}

#[derive(Debug, Clone, Deserialize)]
struct GameSessionResponse {
    #[serde(rename = "identityToken")]
    identity_token: String,
    #[serde(rename = "sessionToken")]
    session_token: Option<String>,
}

pub struct ServerSession {
    pub identity_token: String,
    pub session_token: String,
    pub server_audience: Uuid,
    pub session_service: SessionServiceClient,
}

#[derive(Debug, Deserialize)]
struct RefreshResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
}

async fn refresh_access_token(refresh_token: &str) -> Result<RefreshResponse> {
    let http = reqwest::Client::builder()
        .user_agent("HytaleServer-rs/0.1")
        .timeout(Duration::from_secs(30))
        .build()
        .context("reqwest build")?;
    let body = format!(
        "grant_type=refresh_token&client_id=hytale-server&refresh_token={}",
        urlencoding(refresh_token)
    );
    let resp = http
        .post("https://oauth.accounts.hytale.com/oauth2/token")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .context("POST /oauth2/token")?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        bail!("/oauth2/token HTTP {status} — {text}");
    }
    serde_json::from_str(&text).context("parse refresh response")
}

fn urlencoding(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

pub async fn open_server_session(
    creds: &StoredCredentials,
    save_path: Option<&Path>,
) -> Result<ServerSession> {
    let profile = creds.profile_uuid.ok_or_else(|| {
        anyhow!("auth.enc has no ProfileUuid — run the Java server once with --login to fill it in")
    })?;

    let mut access_token = creds.access_token.clone();
    let mut new_refresh_token: Option<String> = None;
    let mut did_refresh = false;
    for attempt in 0..2 {
        let http = reqwest::Client::builder()
            .user_agent("HytaleServer-rs/0.1")
            .timeout(Duration::from_secs(30))
            .build()
            .context("reqwest build")?;
        let body = serde_json::json!({ "uuid": profile.to_string() });
        let resp = http
            .post("https://sessions.hytale.com/game-session/new")
            .bearer_auth(&access_token)
            .json(&body)
            .send()
            .await
            .context("POST /game-session/new")?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if status.is_success() {
            if did_refresh {
                if let Some(path) = save_path {
                    let updated = ServerCredsFile {
                        access_token: access_token.clone(),
                        refresh_token: new_refresh_token
                            .clone()
                            .or_else(|| creds.refresh_token.clone()),
                        profile_uuid: creds.profile_uuid,
                    };
                    match updated.save(path) {
                        Ok(()) => {
                            tracing::info!(path = %path.display(), "persisted refreshed access/refresh token")
                        }
                        Err(e) => tracing::warn!(error = %e, "failed to persist refreshed creds"),
                    }
                }
            }
            let game: GameSessionResponse =
                serde_json::from_str(&text).context("parse /game-session/new response")?;
            let session_token = game
                .session_token
                .ok_or_else(|| anyhow!("/game-session/new returned no sessionToken"))?;
            let session_service = SessionServiceClient::new(session_token.clone())
                .context("init SessionServiceClient")?;
            return Ok(ServerSession {
                identity_token: game.identity_token,
                session_token,
                server_audience: Uuid::new_v4(),
                session_service,
            });
        }
        if attempt == 0 && (status == 401 || status == 403) {
            let refresh = creds.refresh_token.as_deref().ok_or_else(|| {
                anyhow!("Hypixel rejected accessToken and no refresh_token in auth.enc")
            })?;
            tracing::warn!("Hypixel rejected accessToken ({status}) — attempting refresh");
            let refreshed = refresh_access_token(refresh)
                .await
                .context("refresh accessToken")?;
            access_token = refreshed.access_token;
            new_refresh_token = refreshed.refresh_token.clone();
            did_refresh = true;
            continue;
        }
        bail!("/game-session/new HTTP {status} — {text}");
    }
    unreachable!()
}

pub fn cert_fingerprint_b64url(cert_der: &[u8]) -> String {
    let digest = Sha256::digest(cert_der);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ServerCredsFile {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub profile_uuid: Option<Uuid>,
}

impl From<&TokenResponse> for ServerCredsFile {
    fn from(t: &TokenResponse) -> Self {
        Self {
            access_token: t.access_token.clone(),
            refresh_token: t.refresh_token.clone(),
            profile_uuid: None,
        }
    }
}

impl ServerCredsFile {
    pub fn load(path: &Path) -> Result<Self> {
        let s =
            std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        serde_json::from_str(&s).context("parse server-creds.json")
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        let s = serde_json::to_string_pretty(self).context("serialize creds")?;
        std::fs::write(path, s).with_context(|| format!("write {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(path)?.permissions();
            perms.set_mode(0o600);
            std::fs::set_permissions(path, perms).ok();
        }
        Ok(())
    }

    pub fn to_stored(&self) -> StoredCredentials {
        StoredCredentials {
            access_token: self.access_token.clone(),
            refresh_token: self.refresh_token.clone(),
            expires_at: None,
            profile_uuid: self.profile_uuid,
        }
    }
}

pub async fn run_device_login() -> Result<TokenResponse> {
    let client = OAuthClient::new(
        "hytale-server".to_string(),
        "openid offline auth:server".to_string(),
    )?;
    let auth = client.request_device_authorization().await?;
    let verify_url = auth
        .verification_uri_complete
        .clone()
        .unwrap_or_else(|| auth.verification_uri.clone());
    println!();
    println!("╭─ Hytale server OAuth ──────────────────────────────────────");
    println!("│ Open: {verify_url}");
    if auth.verification_uri_complete.is_none() {
        println!("│ Code: {}", auth.user_code);
    }
    println!(
        "│ (waiting for approval — code expires in {}s)",
        auth.expires_in
    );
    println!("╰────────────────────────────────────────────────────────────");
    println!();
    let token = client
        .poll_for_token(&auth.device_code, auth.interval, auth.expires_in)
        .await?;
    Ok(token)
}

pub async fn resolve_profile_uuid(
    access_token: &str,
    auth_enc_fallback: Option<&Path>,
) -> Result<Uuid> {
    if let Some(path) = auth_enc_fallback {
        if let Ok(c) = load_credentials(path) {
            if let Some(uuid) = c.profile_uuid {
                return Ok(uuid);
            }
        }
    }
    let profiles = hytale_client::auth_exchange::profiles::get_profiles(access_token).await?;
    let first = profiles
        .first()
        .ok_or_else(|| anyhow!("no game profiles linked to this Hytale account"))?;
    Uuid::parse_str(&first.uuid).context("parse profile uuid")
}

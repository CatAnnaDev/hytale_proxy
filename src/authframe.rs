use anyhow::{anyhow, bail, Result};
use bytes::{Buf, BytesMut};
use quinn::{RecvStream, SendStream};

pub const ID_CONNECT: u32 = 0;
pub const ID_CLIENT_DISCONNECT: u32 = 1;
pub const ID_SERVER_DISCONNECT: u32 = 2;
pub const ID_PING: u32 = 3;
pub const ID_PONG: u32 = 4;
pub const ID_AUTH_GRANT: u32 = 11;
pub const ID_AUTH_TOKEN: u32 = 12;
pub const ID_SERVER_AUTH_TOKEN: u32 = 13;

const HEADER: usize = 8;

#[derive(Clone)]
pub struct ConnectParams {
    pub protocol_crc: u32,
    pub protocol_build_number: u32,
    pub client_version: String,
    pub client_type: u8,
    pub identity_token: Option<String>,
    pub language: String,
}

pub fn pop_frame(buf: &mut BytesMut) -> Option<(u32, BytesMut)> {
    if buf.len() < HEADER {
        return None;
    }
    let len = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize;
    let id = u32::from_le_bytes(buf[4..8].try_into().unwrap());
    if buf.len() < HEADER + len {
        return None;
    }
    let mut frame = buf.split_to(HEADER + len);
    frame.advance(HEADER);
    Some((id, frame))
}

pub async fn write_frame(send: &mut SendStream, id: u32, payload: &[u8]) -> Result<()> {
    let mut frame = Vec::with_capacity(HEADER + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&id.to_le_bytes());
    frame.extend_from_slice(payload);
    send.write_all(&frame).await?;
    Ok(())
}

pub async fn read_until(recv: &mut RecvStream, buf: &mut BytesMut, expected: u32) -> Result<BytesMut> {
    let mut chunk = [0u8; 16 * 1024];
    loop {
        while let Some((id, payload)) = pop_frame(buf) {
            if id == expected {
                return Ok(payload);
            }
            if id == ID_PING || id == ID_PONG {
                continue;
            }
            if id == ID_SERVER_DISCONNECT || id == ID_CLIENT_DISCONNECT {
                bail!("peer disconnected during handshake (id={id})");
            }
            bail!("unexpected packet id={id} during handshake (expected {expected})");
        }
        match recv.read(&mut chunk).await? {
            Some(n) => buf.extend_from_slice(&chunk[..n]),
            None => bail!("stream closed during handshake (expected id={expected})"),
        }
    }
}

pub async fn read_connect(recv: &mut RecvStream, buf: &mut BytesMut) -> Result<ConnectParams> {
    let payload = read_until(recv, buf, ID_CONNECT).await?;
    let dump: String = payload
        .iter()
        .take(128)
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    tracing::info!(len = payload.len(), "Connect payload hex (first 128B): {}", dump);
    parse_connect(&payload)
}

fn read_varint(p: &[u8], pos: usize) -> Result<(u32, usize)> {
    let mut result = 0u32;
    let mut consumed = 0usize;
    for shift in (0..32).step_by(7) {
        let b = *p.get(pos + consumed).ok_or_else(|| anyhow!("varint out of bounds"))?;
        consumed += 1;
        result |= ((b & 0x7f) as u32) << shift;
        if b & 0x80 == 0 {
            return Ok((result, consumed));
        }
    }
    bail!("varint longer than 5 bytes")
}

fn read_var_string(p: &[u8], var_block: usize, offset: i32) -> Result<String> {
    if offset < 0 {
        bail!("negative var-string offset");
    }
    let pos = var_block + offset as usize;
    let (len, consumed) = read_varint(p, pos)?;
    let start = pos + consumed;
    let end = start + len as usize;
    if end > p.len() {
        bail!("var-string out of bounds");
    }
    Ok(String::from_utf8_lossy(&p[start..end]).into_owned())
}

pub fn parse_connect(p: &[u8]) -> Result<ConnectParams> {
    if p.len() < 46 {
        bail!("Connect too short: {} bytes", p.len());
    }
    let null_bits = p[0];
    let protocol_crc = u32::from_le_bytes(p[1..5].try_into().unwrap());
    let protocol_build_number = u32::from_le_bytes(p[5..9].try_into().unwrap());
    let cv = &p[9..29];
    let cv_end = cv.iter().position(|&b| b == 0).unwrap_or(cv.len());
    let client_version = String::from_utf8_lossy(&cv[..cv_end]).into_owned();
    let client_type = p[29];
    let var_base = 46;
    let identity_token = if null_bits & 1 != 0 {
        let rel = i32::from_le_bytes(p[30..34].try_into().unwrap());
        Some(read_var_string(p, var_base, rel)?)
    } else {
        None
    };
    let rel_language = i32::from_le_bytes(p[34..38].try_into().unwrap());
    let language = read_var_string(p, var_base, rel_language)?;
    Ok(ConnectParams {
        protocol_crc,
        protocol_build_number,
        client_version,
        client_type,
        identity_token,
        language,
    })
}

pub fn serialize_connect(
    protocol_crc: u32,
    protocol_build_number: u32,
    client_version: &str,
    client_type: u8,
    identity_token: &str,
    language: &str,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(1);
    out.extend_from_slice(&protocol_crc.to_le_bytes());
    out.extend_from_slice(&protocol_build_number.to_le_bytes());
    let cv = client_version.as_bytes();
    let mut padded = [0u8; 20];
    let n = cv.len().min(20);
    padded[..n].copy_from_slice(&cv[..n]);
    out.extend_from_slice(&padded);
    out.push(client_type);
    let slots_start = out.len();
    for _ in 0..4 {
        out.extend_from_slice(&(-1i32).to_le_bytes());
    }
    let var_start = out.len();
    set_i32_slot(&mut out, slots_start, var_start);
    write_var_string(&mut out, identity_token);
    set_i32_slot(&mut out, slots_start + 4, var_start);
    write_var_string(&mut out, language);
    out
}

fn set_i32_slot(out: &mut [u8], idx: usize, var_start: usize) {
    let offset = (out.len() - var_start) as i32;
    out[idx..idx + 4].copy_from_slice(&offset.to_le_bytes());
}

fn write_varint(out: &mut Vec<u8>, mut value: u32) {
    loop {
        if value & !0x7f == 0 {
            out.push(value as u8);
            return;
        }
        out.push(((value & 0x7f) | 0x80) as u8);
        value >>= 7;
    }
}

fn write_var_string(out: &mut Vec<u8>, s: &str) {
    write_varint(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

pub fn serialize_auth_grant(authorization_grant: &str, server_identity_token: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(0b11);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    let var_block = out.len();
    write_slot(&mut out, 1, var_block);
    write_var_string(&mut out, authorization_grant);
    write_slot(&mut out, 5, var_block);
    write_var_string(&mut out, server_identity_token);
    out
}

pub fn serialize_server_auth_token(server_access_token: &str, password_challenge: Option<&[u8]>) -> Vec<u8> {
    let mut out = Vec::new();
    let null_bits = 1u8 | if password_challenge.is_some() { 2 } else { 0 };
    out.push(null_bits);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(-1i32).to_le_bytes());
    let var_block = out.len();
    write_slot(&mut out, 1, var_block);
    write_var_string(&mut out, server_access_token);
    if let Some(pw) = password_challenge {
        write_slot(&mut out, 5, var_block);
        write_varint(&mut out, pw.len() as u32);
        out.extend_from_slice(pw);
    }
    out
}

fn write_slot(out: &mut Vec<u8>, slot: usize, var_block: usize) {
    let offset = (out.len() - var_block) as u32;
    out[slot..slot + 4].copy_from_slice(&offset.to_le_bytes());
}

pub fn parse_auth_token(p: &[u8]) -> Result<(Option<String>, Option<String>)> {
    if p.len() < 9 {
        bail!("AuthToken too short: {} bytes", p.len());
    }
    let null_bits = p[0];
    let var_block = 9;
    let access_token = if null_bits & 1 != 0 {
        Some(read_var_string(p, var_block, i32::from_le_bytes(p[1..5].try_into().unwrap()))?)
    } else {
        None
    };
    let server_authorization_grant = if null_bits & 2 != 0 {
        Some(read_var_string(p, var_block, i32::from_le_bytes(p[5..9].try_into().unwrap()))?)
    } else {
        None
    };
    Ok((access_token, server_authorization_grant))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;
    use hytale_client::packets::{AuthGrant, AuthToken, ServerAuthToken};

    #[test]
    fn auth_grant_serialize_matches_client_parse() {
        let bytes = serialize_auth_grant("grant-abc", "server-identity-token");
        let parsed = AuthGrant::parse(&bytes).unwrap();
        assert_eq!(parsed.authorization_grant.as_deref(), Some("grant-abc"));
        assert_eq!(parsed.server_identity_token.as_deref(), Some("server-identity-token"));
    }

    #[test]
    fn server_auth_token_serialize_matches_client_parse() {
        let bytes = serialize_server_auth_token("server-access-token", None);
        let parsed = ServerAuthToken::parse(&bytes).unwrap();
        assert_eq!(parsed.server_access_token.as_deref(), Some("server-access-token"));
        assert!(parsed.password_challenge.is_none());
    }

    #[test]
    fn auth_token_parse_matches_client_serialize() {
        let token = AuthToken {
            access_token: Some("access-xyz".to_string()),
            server_authorization_grant: Some("srv-grant".to_string()),
        };
        let mut out = BytesMut::new();
        token.serialize(&mut out).unwrap();
        let (access, grant) = parse_auth_token(&out).unwrap();
        assert_eq!(access.as_deref(), Some("access-xyz"));
        assert_eq!(grant.as_deref(), Some("srv-grant"));
    }

    #[test]
    fn connect_roundtrip_real_layout() {
        let bytes = serialize_connect(1316766548, 100, "0.5.6", 0, "id-token-jwt", "en");
        let params = parse_connect(&bytes).unwrap();
        assert_eq!(params.protocol_crc, 1316766548);
        assert_eq!(params.protocol_build_number, 100);
        assert_eq!(params.client_version, "0.5.6");
        assert_eq!(params.client_type, 0);
        assert_eq!(params.identity_token.as_deref(), Some("id-token-jwt"));
        assert_eq!(params.language, "en");
    }

    #[test]
    fn connect_parse_matches_hyzalea_layout() {
        let hex = "01 54 43 7c 4e 64 00 00 00 30 2e 35 2e 36 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 f6 05 00 00 ff ff ff ff ff ff ff ff";
        let mut bytes: Vec<u8> = hex
            .split_whitespace()
            .map(|h| u8::from_str_radix(h, 16).unwrap())
            .collect();
        let identity = "x".repeat(1524);
        write_varint(&mut bytes, identity.len() as u32);
        bytes.extend_from_slice(identity.as_bytes());
        write_varint(&mut bytes, 2);
        bytes.extend_from_slice(b"en");
        let params = parse_connect(&bytes).unwrap();
        assert_eq!(params.protocol_crc, 1316766548);
        assert_eq!(params.protocol_build_number, 100);
        assert_eq!(params.client_version, "0.5.6");
        assert_eq!(params.identity_token.as_deref(), Some(identity.as_str()));
        assert_eq!(params.language, "en");
    }
}

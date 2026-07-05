use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::{Buf, BytesMut};
use hytale_client::registry::{self, PacketInfo};
use hytale_client::registry_table;
use tracing::info;

use crate::packet_decode::decode_to_json;
use crate::relay::Direction;

const HEADER: usize = 8;
const MAX_FRAME_PAYLOAD: u32 = 0x6400_0000;
const MAX_DECODED_CHARS: usize = 4000;

pub struct FrameMeta {
    pub id: u32,
    pub len: u32,
    pub name: &'static str,
    pub payload: Vec<u8>,
}

pub struct FrameScanner {
    buf: BytesMut,
    desynced: bool,
}

impl FrameScanner {
    pub fn new() -> Self {
        Self {
            buf: BytesMut::new(),
            desynced: false,
        }
    }

    pub fn extend(&mut self, data: &[u8]) {
        if !self.desynced {
            self.buf.extend_from_slice(data);
        }
    }

    pub fn next(&mut self, dir: Direction) -> Option<FrameMeta> {
        if self.desynced || self.buf.len() < HEADER {
            return None;
        }
        let mut peek = &self.buf[..HEADER];
        let len = peek.get_u32_le();
        let id = peek.get_u32_le();
        if len > MAX_FRAME_PAYLOAD {
            self.desynced = true;
            self.buf.clear();
            return None;
        }
        let total = HEADER + len as usize;
        if self.buf.len() < total {
            return None;
        }
        let name = name_for(id, dir);
        let payload = self.buf[HEADER..total].to_vec();
        self.buf.advance(total);
        Some(FrameMeta {
            id,
            len,
            name,
            payload,
        })
    }
}

pub fn compressed(id: u32, dir: Direction) -> bool {
    lookup(id, dir).map(|i| i.compressed).unwrap_or(false)
}

pub fn log_dropped(dir: Direction, id: u32, name: &'static str) {
    info!(dir = dir.tag(), id = id, "DROP {} (rule)", name);
}

fn lookup(id: u32, dir: Direction) -> Option<PacketInfo> {
    let primary = match dir {
        Direction::ClientToServer => registry::lookup_to_server(id),
        Direction::ServerToClient => registry::lookup_to_client(id),
    };
    primary.or_else(|| registry_table::lookup(id))
}

fn override_name(id: u32) -> Option<&'static str> {
    match id {
        238 => Some("CommandTreeSync"),
        239 => Some("ArgValuesRequest"),
        247 => Some("ArgValuesResponse"),
        _ => None,
    }
}

fn name_for(id: u32, dir: Direction) -> &'static str {
    lookup(id, dir)
        .map(|i| i.name)
        .or_else(|| override_name(id))
        .unwrap_or("?")
}

const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

fn maybe_decompress(raw: &[u8], hint_compressed: bool) -> Vec<u8> {
    let looks_zstd = raw.len() >= 4 && raw[..4] == ZSTD_MAGIC;
    if (hint_compressed || looks_zstd) && !raw.is_empty() {
        zstd::decode_all(raw).unwrap_or_else(|_| raw.to_vec())
    } else {
        raw.to_vec()
    }
}

fn clamp_decoded(mut text: String) -> String {
    if text.len() > MAX_DECODED_CHARS {
        text.truncate(MAX_DECODED_CHARS);
        text.push_str(" …(truncated)");
    }
    text
}

pub fn render(id: u32, dir: Direction, raw_payload: &[u8]) -> Option<String> {
    let info = lookup(id, dir);
    let hint = info.map(|i| i.compressed).unwrap_or(false);
    let decompressed = maybe_decompress(raw_payload, hint);
    if let Some(v) = crate::packet_decode::override_decode(id, &decompressed) {
        return Some(clamp_decoded(v.to_string()));
    }
    let info = info?;
    let value = catch_unwind(AssertUnwindSafe(|| decode_to_json(info, &decompressed)))
        .ok()
        .flatten()?;
    Some(clamp_decoded(value.to_string()))
}

const INLINE_DECODE_LIMIT: usize = 4096;
const STORE_PAYLOAD_LIMIT: usize = 16384;

pub static VERBOSE: AtomicBool = AtomicBool::new(false);

fn is_load_noise(id: u32) -> bool {
    matches!(id, 21 | 24 | 25 | 26 | 28)
}

fn record(
    dir: Direction,
    id: u32,
    len: u32,
    name: &'static str,
    decoded: Option<String>,
    payload: Vec<u8>,
    injected: bool,
) {
    let tag = if injected { "INJECT " } else { "" };
    match &decoded {
        Some(d) => info!(dir = dir.tag(), id = id, len = len, "{}{} {}", tag, name, d),
        None => info!(dir = dir.tag(), id = id, len = len, "{}{}", tag, name),
    }
    if let Some(app) = crate::app::state() {
        let payload = if payload.len() <= STORE_PAYLOAD_LIMIT {
            payload
        } else {
            Vec::new()
        };
        app.push(crate::app::PacketEvent {
            ts_ms: crate::app::now_ms(),
            c2s: matches!(dir, Direction::ClientToServer),
            id,
            name,
            len,
            decoded,
            injected,
            payload,
        });
    }
}

pub fn log_injected(dir: Direction, frame: &[u8]) {
    if frame.len() < HEADER {
        return;
    }
    let len = u32::from_le_bytes(frame[0..4].try_into().unwrap());
    let id = u32::from_le_bytes(frame[4..8].try_into().unwrap());
    let name = name_for(id, dir);
    let payload = frame[HEADER..].to_vec();
    let decoded = render(id, dir, &payload);
    record(dir, id, len, name, decoded, payload, true);
}

fn dispatch(dir: Direction, id: u32, len: u32, name: &'static str, decoded: Option<String>, payload: Vec<u8>) {
    if !VERBOSE.load(Ordering::Relaxed) && is_load_noise(id) {
        return;
    }
    record(dir, id, len, name, decoded, payload, false);
}

pub fn log_frame(frame: FrameMeta, dir: Direction) {
    let FrameMeta {
        id,
        len,
        name,
        payload,
    } = frame;
    if let Some(app) = crate::app::state() {
        if app.dump_enabled.load(Ordering::Relaxed) {
            app.dump(crate::dump::DumpMsg::Packet {
                c2s: matches!(dir, Direction::ClientToServer),
                id,
                name,
                payload: payload.clone(),
            });
        }
    }
    if payload.len() <= INLINE_DECODE_LIMIT {
        let decoded = render(id, dir, &payload);
        dispatch(dir, id, len, name, decoded, payload);
    } else {
        tokio::task::spawn_blocking(move || {
            let decoded = render(id, dir, &payload);
            dispatch(dir, id, len, name, decoded, payload);
        });
    }
}

#[cfg(test)]
mod hud_test {
    use super::*;
    use crate::relay::Direction;

    #[test]
    fn server_message_command_tree_decodes() {
        let hex = "01 00 60 00 00 00 00 00 00 ff ff ff ff 00 00 00 00 1b 00 00 00 ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff 1a 73 65 72 76 65 72 2e 63 6f 6d 6d 61 6e 64 73 2e 68 65 6c 70 2e 75 73 61 67 65 06 10 00 00 00 00 00 00 00 00 00 00 ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff 01 3a 10 00 00 00 00 00 00 00 00 00 00 ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff 03 20 20 28 20 00 00 00 00 00 00 ff ff ff ff 00 00 00 00 ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff 2b 73 65 72 76 65 72 2e 63 6f 6d 6d 61 6e 64 73 2e 68 65 6c 70 2e 75 73 65 48 65 6c 70 4f 6e 41 6e 79 53 75 62 43 6f 6d 6d 61 6e 64 10 00 00 00 00 00 00 00 00 00 00 ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff 01 29 10 00 00 00 00 00 00 00 00 00 00 ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff 01 0a 50 00 00 00 00 00 00 00 00 00 00 ff ff ff ff 02 00 00 00 ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff 01 2f 0a 10 00 00 00 00 00 00 00 00 00 00 ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff 02 6f 70 10 00 00 00 00 00 00 00 00 00 00 ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff 02 0a 20 10 00 00 00 00 00 00 00 00 00 00 ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff 00 50 00 00 00 00 00 00 00 00 00 00 ff ff ff ff 02 00 00 00 ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff 01 20 01 10 00 00 00 00 00 00 00 00 00 00 ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff 04 73 65 6c 66 10 00 00 00 00 00 00 00 00 00 00 ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff 02 0a 20 10 00 00 00 00 00 00 00 00 00 00 ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff 00 50 00 00 00 00 00 00 00 00 00 00 ff ff ff ff 02 00 00 00 ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff 01 20 03 10 00 00 00 00 00 00 00 00 00 00 ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff 03 61 64 64 10 00 00 00 00 00 00 00 00 00 00 ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff 01 20 50 02 00 00 00 00 00 00 00 00 00 ff ff ff ff 02 00 00 00 ff ff ff ff ff ff ff ff 5a 00 00 00 ff ff ff ff ff ff ff ff 01 3c 02 10 00 00 00 00 00 00 00 00 00 00 ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff 06 70 6c 61 79 65 72 10 00 00 00 00 00 00 00 00 00 00 ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff 01 3e 07 23 43 31 45 30 46 46";
        let raw: Vec<u8> = hex.split_whitespace().map(|h| u8::from_str_radix(h, 16).unwrap()).collect();
        let out = render(210, Direction::ServerToClient, &raw).expect("decoded");
        eprintln!("ServerMessage(210) -> {out}");
        assert!(out.contains("server.commands.help.usage"));
        assert!(out.contains("player"));
        assert!(out.contains("#C1E0FF"));
    }

    #[test]
    fn command_tree_sync_238_zstd_not_in_registry() {
        let plain: Vec<u8> = b"\x1aserver.commands.help.usage placeholder padding to be compressible aaaaaaaaaaaaaaaaaaaa"
            .to_vec();
        let compressed = zstd::encode_all(&plain[..], 0).unwrap();
        assert_eq!(&compressed[..4], &[0x28, 0xb5, 0x2f, 0xfd]);
        let out = render(238, Direction::ServerToClient, &compressed).expect("decoded despite no registry entry");
        eprintln!("CommandTreeSync(238) -> {out}");
        assert!(out.contains("CommandTreeSync"));
        assert!(out.contains("server.commands.help.usage"));
        assert_eq!(name_for(238, Direction::ServerToClient), "CommandTreeSync");
    }

    #[test]
    fn custom_hud_decodes() {
        let hex = "28 b5 2f fd 60 38 00 c5 06 00 b4 0a 01 00 1a 00 00 00 19 52 50 47 4c 65 76 65 6c 69 6e 67 5f 50 72 6f 67 72 65 73 73 03 03 05 16 00 00 00 ff ff ff ff 15 23 4c 61 62 65 6c 2e 54 65 78 74 53 70 61 6e 73 8b 01 7b 22 30 22 3a 20 7b 22 43 68 69 6c 64 72 65 6e 22 3a 20 5b 7b 22 52 61 77 54 65 78 74 22 3a 20 22 3a 20 32 30 30 20 58 50 3a 20 38 34 38 35 38 39 30 34 20 28 4d 41 58 29 22 2c 20 22 43 6f 6c 6f 72 23 66 22 7d 2c 20 20 7c 20 44 65 66 61 75 6c 74 20 46 6c 61 74 5d 7d 7d 13 12 23 42 61 72 2e 56 61 6c 75 65 0a 31 2e 30 19 18 45 66 66 65 63 74 11 00 55 cd 05 f8 81 cc 9e 66 07 b3 d1 9b 86 20 64 46 33 83 7b 55 a9 45 b8 8c 3b 9c a6 ec 89 56 0d 06 25 68 a9 f0 59 ee 22 00 16";
        let raw: Vec<u8> = hex.split_whitespace().map(|h| u8::from_str_radix(h, 16).unwrap()).collect();
        let out = render(217, Direction::ServerToClient, &raw).expect("decoded");
        eprintln!("CustomHud -> {out}");
        assert!(out.contains("RPGLeveling"));
        assert!(out.contains("TextSpans"));
    }
}

#[cfg(test)]
mod rule_test {
    use super::*;
    use crate::relay::Direction;

    fn sample() -> Vec<u8> {
        let hex = "28 b5 2f fd 60 38 00 c5 06 00 b4 0a 01 00 1a 00 00 00 19 52 50 47 4c 65 76 65 6c 69 6e 67 5f 50 72 6f 67 72 65 73 73 03 03 05 16 00 00 00 ff ff ff ff 15 23 4c 61 62 65 6c 2e 54 65 78 74 53 70 61 6e 73 8b 01 7b 22 30 22 3a 20 7b 22 43 68 69 6c 64 72 65 6e 22 3a 20 5b 7b 22 52 61 77 54 65 78 74 22 3a 20 22 3a 20 32 30 30 20 58 50 3a 20 38 34 38 35 38 39 30 34 20 28 4d 41 58 29 22 2c 20 22 43 6f 6c 6f 72 23 66 22 7d 2c 20 20 7c 20 44 65 66 61 75 6c 74 20 46 6c 61 74 5d 7d 7d 13 12 23 42 61 72 2e 56 61 6c 75 65 0a 31 2e 30 19 18 45 66 66 65 63 74 11 00 55 cd 05 f8 81 cc 9e 66 07 b3 d1 9b 86 20 64 46 33 83 7b 55 a9 45 b8 8c 3b 9c a6 ec 89 56 0d 06 25 68 a9 f0 59 ee 22 00 16";
        hex.split_whitespace().map(|h| u8::from_str_radix(h, 16).unwrap()).collect()
    }

    #[test]
    fn replace_roundtrip_and_structure() {
        let raw = sample();
        let d1 = zstd::decode_all(&raw[..]).unwrap();
        // count MAX occurrences in the whole decompressed payload
        let occ = d1.windows(3).filter(|w| *w == b"MAX").count();
        eprintln!("occurrences de 'MAX' dans le payload décompressé: {occ}");
        // replace
        let mut d2 = Vec::new();
        let mut i = 0;
        while i < d1.len() {
            if i + 3 <= d1.len() && &d1[i..i+3] == b"MAX" { d2.extend_from_slice(b"PWN"); i += 3; }
            else { d2.push(d1[i]); i += 1; }
        }
        assert_eq!(d1.len(), d2.len(), "longueur change → structure cassée");
        // recompress + client-side decompress
        let c2 = zstd::encode_all(&d2[..], 0).unwrap();
        let d3 = zstd::decode_all(&c2[..]).unwrap();
        assert_eq!(d2, d3, "round-trip zstd cassé");
        // structural decode
        let v = crate::packet_decode::override_decode(217, &d3).expect("decode");
        eprintln!("après replace: {}", v);
    }
}

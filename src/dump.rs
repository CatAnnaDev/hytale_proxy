use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Receiver};

use hytale_client::packets::AssetInitialize;
use hytale_client::registry::{self, PacketInfo};
use hytale_client::{blocktype_decode, chunk_decoder, registry_table, varint, world_exporter};

pub enum DumpMsg {
    Packet {
        c2s: bool,
        id: u32,
        name: &'static str,
        payload: Vec<u8>,
    },
    Export,
}

pub fn spawn() {
    let Some(app) = crate::app::state() else { return };
    let (tx, rx) = mpsc::channel::<DumpMsg>();
    *app.dump_tx.lock().unwrap() = Some(tx);
    std::thread::spawn(move || run(rx));
}

fn run(rx: Receiver<DumpMsg>) {
    let mut dumper: Option<Dumper> = None;
    while let Ok(msg) = rx.recv() {
        if dumper.is_none() {
            let dir = crate::app::state()
                .map(|a| a.dump_dir.lock().unwrap().clone())
                .unwrap_or_else(|| "hytale_dump".to_string());
            let d = Dumper::new(PathBuf::from(dir));
            if let Some(app) = crate::app::state() {
                app.set_status(format!("dumping → {}", d.root.display()));
            }
            dumper = Some(d);
        }
        let d = dumper.as_mut().unwrap();
        match msg {
            DumpMsg::Packet {
                c2s,
                id,
                name,
                payload,
            } => d.feed(c2s, id, name, payload),
            DumpMsg::Export => d.export(),
        }
        if let Some(app) = crate::app::state() {
            app.dump_files.store(d.files, Ordering::Relaxed);
        }
    }
}

struct Pending {
    name: String,
    bytes: Vec<u8>,
}

struct Dumper {
    root: PathBuf,
    pending: Option<Pending>,
    files: u64,
    jsonl: HashMap<&'static str, File>,
    block_names: HashMap<i32, String>,
}

fn info_for(id: u32, c2s: bool) -> Option<PacketInfo> {
    let primary = if c2s {
        registry::lookup_to_server(id)
    } else {
        registry::lookup_to_client(id)
    };
    primary.or_else(|| registry_table::lookup(id))
}

fn decompress(payload: &[u8], compressed: bool) -> Vec<u8> {
    if compressed && !payload.is_empty() {
        zstd::decode_all(payload).unwrap_or_else(|_| payload.to_vec())
    } else {
        payload.to_vec()
    }
}

fn sanitize(name: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for part in name.split(['/', '\\']) {
        if part.is_empty() || part == "." || part == ".." {
            continue;
        }
        out.push(part);
    }
    out
}

impl Dumper {
    fn new(root: PathBuf) -> Self {
        let _ = fs::create_dir_all(root.join("assets"));
        let _ = fs::create_dir_all(root.join("packets"));
        let _ = fs::create_dir_all(root.join("world"));
        let mut block_names = HashMap::new();
        if let Ok(bytes) = fs::read(root.join("block_names.json")) {
            if let Ok(m) = serde_json::from_slice::<HashMap<String, String>>(&bytes) {
                for (k, v) in m {
                    if let Ok(id) = k.parse::<i32>() {
                        block_names.insert(id, v);
                    }
                }
            }
        }
        Self {
            root,
            pending: None,
            files: 0,
            jsonl: HashMap::new(),
            block_names,
        }
    }

    fn write_block_names(&self) {
        let map: BTreeMap<String, String> = self
            .block_names
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect();
        if let Ok(bytes) = serde_json::to_vec_pretty(&map) {
            let _ = fs::write(self.root.join("block_names.json"), bytes);
        }
    }

    fn feed(&mut self, c2s: bool, id: u32, name: &'static str, payload: Vec<u8>) {
        let compressed = info_for(id, c2s).map(|i| i.compressed).unwrap_or(false);
        let data = decompress(&payload, compressed);
        match id {
            24 => {
                if let Ok(init) = AssetInitialize::parse(&data) {
                    self.pending = Some(Pending {
                        name: init.asset.name,
                        bytes: Vec::with_capacity(init.size.max(0) as usize),
                    });
                }
            }
            25 => {
                if let Some(p) = self.pending.as_mut() {
                    append_asset_part(&data, &mut p.bytes);
                }
            }
            26 => {
                if let Some(p) = self.pending.take() {
                    self.write_asset(&p.name, &p.bytes);
                }
            }
            40 => {
                let _ = fs::write(self.root.join("world").join("_updateblocktypes.bin"), &data);
                let names = blocktype_decode::parse_update_block_types(&data);
                self.block_names.extend(names);
                self.write_block_names();
                if let Some(app) = crate::app::state() {
                    app.set_status(format!(
                        "UpdateBlockTypes reçu → palette blocs: {} noms",
                        self.block_names.len()
                    ));
                }
            }
            131 => self.write_chunk_native(&data),
            _ => self.write_jsonl(name, c2s, id, &payload, &data),
        }
    }

    fn write_asset(&mut self, name: &str, bytes: &[u8]) {
        let path = self.root.join("assets").join(sanitize(name));
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if fs::write(&path, bytes).is_ok() {
            self.files += 1;
        }
    }

    fn write_chunk_native(&mut self, data: &[u8]) {
        if data.len() < 25 {
            return;
        }
        let null_bits = data[0];
        let x = i32::from_le_bytes(data[1..5].try_into().unwrap());
        let y = i32::from_le_bytes(data[5..9].try_into().unwrap());
        let z = i32::from_le_bytes(data[9..13].try_into().unwrap());
        if null_bits & 4 == 0 {
            return;
        }
        let off = i32::from_le_bytes(data[21..25].try_into().unwrap());
        if off < 0 {
            return;
        }
        let pos = 25usize + off as usize;
        if pos >= data.len() {
            return;
        }
        let mut cursor = &data[pos..];
        let len = match varint::read_unsigned(&mut cursor) {
            Ok(n) => n as usize,
            Err(_) => return,
        };
        if cursor.len() < len {
            return;
        }
        if let Ok(chunk) = chunk_decoder::parse_chunk_data(x, y, z, &cursor[..len]) {
            if chunk_decoder::write_chunk(&self.root, &chunk).is_ok() {
                self.files += 1;
            }
        }
    }

    fn export(&mut self) {
        let output = self.root.join("universe").join("worlds").join("default");
        let _ = fs::create_dir_all(&output);
        match world_exporter::export_world(&self.root, &output, &self.block_names) {
            Ok(Some(stats)) => {
                if let Some(app) = crate::app::state() {
                    app.set_status(format!(
                        "export: {} régions natives, {} chunks, {} noms de blocs → {}/chunks",
                        stats.regions_written,
                        stats.total_chunks,
                        self.block_names.len(),
                        output.display()
                    ));
                }
            }
            Ok(None) => {
                if let Some(app) = crate::app::state() {
                    app.set_status("export: aucun chunk capturé (world/ vide)");
                }
            }
            Err(e) => {
                if let Some(app) = crate::app::state() {
                    app.set_status(format!("export échoué: {e}"));
                }
            }
        }
    }

    fn write_jsonl(&mut self, name: &'static str, c2s: bool, id: u32, payload: &[u8], data: &[u8]) {
        let dir_enum = if c2s {
            crate::relay::Direction::ClientToServer
        } else {
            crate::relay::Direction::ServerToClient
        };
        let decoded = crate::codec::render(id, dir_enum, payload);
        let root = &self.root;
        let file = self.jsonl.entry(name).or_insert_with(|| {
            let path = root.join("packets").join(format!("{name}.jsonl"));
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .unwrap_or_else(|_| File::create("/dev/null").unwrap())
        });
        let dir = if c2s { "C2S" } else { "S2C" };
        let body = match decoded {
            Some(d) => wrap_json(&d),
            None => serde_json::to_string(&hex_string(data)).unwrap_or_default(),
        };
        let line = format!("{{\"dir\":\"{dir}\",\"data\":{body}}}\n");
        let _ = file.write_all(line.as_bytes());
    }
}

fn wrap_json(s: &str) -> String {
    let t = s.trim();
    if (t.starts_with('{') || t.starts_with('[')) && serde_json::from_str::<serde_json::Value>(t).is_ok() {
        t.to_string()
    } else {
        serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
    }
}

fn hex_string(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len().min(4096) * 2);
    for b in data.iter().take(4096) {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn append_asset_part(payload: &[u8], out: &mut Vec<u8>) {
    if payload.is_empty() {
        return;
    }
    let null_bits = payload[0];
    if null_bits & 1 == 0 {
        return;
    }
    let mut cursor = &payload[1..];
    let len = match varint::read_unsigned(&mut cursor) {
        Ok(n) => n as usize,
        Err(_) => return,
    };
    if cursor.len() < len {
        return;
    }
    out.extend_from_slice(&cursor[..len]);
}

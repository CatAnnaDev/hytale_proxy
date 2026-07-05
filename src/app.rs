use std::collections::{BTreeMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::oneshot;

pub static APP: OnceLock<Arc<AppState>> = OnceLock::new();

pub fn state() -> Option<&'static Arc<AppState>> {
    APP.get()
}

pub fn init(app: Arc<AppState>) {
    let _ = APP.set(app);
}

#[derive(Clone)]
pub struct PacketEvent {
    pub ts_ms: u64,
    pub c2s: bool,
    pub id: u32,
    pub name: &'static str,
    pub len: u32,
    pub decoded: Option<String>,
    pub injected: bool,
    pub payload: Vec<u8>,
}

#[derive(Clone)]
pub struct StatRow {
    pub name: &'static str,
    pub c2s: bool,
    pub count: u64,
    pub bytes: u64,
    pub last_ms: u64,
}

pub struct Sinks {
    pub to_server: UnboundedSender<Vec<u8>>,
    pub to_client: UnboundedSender<Vec<u8>>,
}

pub enum Verdict {
    Forward(Vec<u8>),
    Drop,
}

pub struct Held {
    pub seq: u64,
    pub c2s: bool,
    pub id: u32,
    pub name: &'static str,
    pub len: u32,
    pub edit_hex: String,
    pub decoded: Option<String>,
    pub verdict: Option<oneshot::Sender<Verdict>>,
}

#[derive(Default)]
pub struct Intercept {
    pub enabled: bool,
    pub ids: HashSet<u32>,
}

#[derive(Clone, Copy, PartialEq)]
pub enum RuleDir {
    C2S,
    S2C,
    Both,
}

impl RuleDir {
    pub fn matches(self, c2s: bool) -> bool {
        match self {
            RuleDir::C2S => c2s,
            RuleDir::S2C => !c2s,
            RuleDir::Both => true,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            RuleDir::C2S => "C→S",
            RuleDir::S2C => "S→C",
            RuleDir::Both => "both",
        }
    }
}

#[derive(Clone, PartialEq)]
pub enum RuleAction {
    Drop,
    ReplaceBytes { find: Vec<u8>, replace: Vec<u8> },
    ReplaceText { find: String, replace: String },
}

pub struct Rule {
    pub enabled: bool,
    pub dir: RuleDir,
    pub id: Option<u32>,
    pub contains: Option<String>,
    pub action: RuleAction,
    pub hits: u64,
}

pub struct AppState {
    pub events: Mutex<VecDeque<PacketEvent>>,
    pub stats: Mutex<BTreeMap<u32, StatRow>>,
    pub sinks: Mutex<Option<Sinks>>,
    pub intercept: Mutex<Intercept>,
    pub rules: Mutex<Vec<Rule>>,
    pub held: Mutex<VecDeque<Held>>,
    pub seq: AtomicU64,
    pub total: AtomicU64,
    pub total_bytes: AtomicU64,
    pub c2s_count: AtomicU64,
    pub s2c_count: AtomicU64,
    pub connected: AtomicBool,
    pub status: Mutex<String>,
    pub upstream: Mutex<String>,
    pub sni_override: Mutex<Option<String>>,
    pub dump_enabled: AtomicBool,
    pub dump_dir: Mutex<String>,
    pub dump_tx: Mutex<Option<std::sync::mpsc::Sender<crate::dump::DumpMsg>>>,
    pub dump_files: AtomicU64,
    pub auto_cmds: Mutex<Vec<String>>,
    pub auto_on_connect: AtomicBool,
    pub fly_target: Mutex<Option<[f64; 3]>>,
    pub last_pos: Mutex<Option<[f64; 3]>>,
    pub suppress_client_move: AtomicBool,
    pub started_ms: u64,
    pub cap: usize,
}

impl AppState {
    pub fn new() -> Self {
        Self {
            events: Mutex::new(VecDeque::new()),
            stats: Mutex::new(BTreeMap::new()),
            sinks: Mutex::new(None),
            intercept: Mutex::new(Intercept::default()),
            rules: Mutex::new(Vec::new()),
            held: Mutex::new(VecDeque::new()),
            seq: AtomicU64::new(1),
            total: AtomicU64::new(0),
            total_bytes: AtomicU64::new(0),
            c2s_count: AtomicU64::new(0),
            s2c_count: AtomicU64::new(0),
            connected: AtomicBool::new(false),
            status: Mutex::new("waiting for client".to_string()),
            upstream: Mutex::new(String::new()),
            sni_override: Mutex::new(None),
            dump_enabled: AtomicBool::new(false),
            dump_dir: Mutex::new("hytale_dump".to_string()),
            dump_tx: Mutex::new(None),
            dump_files: AtomicU64::new(0),
            auto_cmds: Mutex::new(Vec::new()),
            auto_on_connect: AtomicBool::new(false),
            fly_target: Mutex::new(None),
            last_pos: Mutex::new(None),
            suppress_client_move: AtomicBool::new(false),
            started_ms: now_ms(),
            cap: 6000,
        }
    }

    pub fn dump(&self, msg: crate::dump::DumpMsg) {
        if let Some(tx) = self.dump_tx.lock().unwrap().as_ref() {
            let _ = tx.send(msg);
        }
    }

    pub fn request_export(&self) {
        self.dump(crate::dump::DumpMsg::Export);
    }

    pub fn upstream(&self) -> String {
        self.upstream.lock().unwrap().clone()
    }

    pub fn push(&self, ev: PacketEvent) {
        {
            let mut stats = self.stats.lock().unwrap();
            let row = stats.entry(ev.id).or_insert(StatRow {
                name: ev.name,
                c2s: ev.c2s,
                count: 0,
                bytes: 0,
                last_ms: 0,
            });
            row.count += 1;
            row.bytes += ev.len as u64;
            row.name = ev.name;
            row.last_ms = ev.ts_ms;
        }
        self.total.fetch_add(1, Ordering::Relaxed);
        self.total_bytes.fetch_add(ev.len as u64, Ordering::Relaxed);
        if ev.c2s {
            self.c2s_count.fetch_add(1, Ordering::Relaxed);
        } else {
            self.s2c_count.fetch_add(1, Ordering::Relaxed);
        }
        let mut events = self.events.lock().unwrap();
        if events.len() >= self.cap {
            events.pop_front();
        }
        events.push_back(ev);
    }

    pub fn set_status(&self, s: impl Into<String>) {
        *self.status.lock().unwrap() = s.into();
    }

    pub fn inject(&self, to_server: bool, frame: Vec<u8>) -> bool {
        let guard = self.sinks.lock().unwrap();
        if let Some(sinks) = guard.as_ref() {
            let sender = if to_server {
                &sinks.to_server
            } else {
                &sinks.to_client
            };
            sender.send(frame).is_ok()
        } else {
            false
        }
    }

    pub fn send_command(&self, cmd: &str) -> bool {
        let cmd = cmd.trim();
        if cmd.is_empty() {
            return false;
        }
        self.inject(true, crate::commands::chat_frame(cmd))
    }

    pub fn run_auto_commands(&self) -> usize {
        let cmds = self.auto_cmds.lock().unwrap().clone();
        cmds.iter().filter(|c| self.send_command(c)).count()
    }

    pub fn send_position(&self, x: f64, y: f64, z: f64) -> bool {
        self.inject(true, crate::commands::movement_frame(x, y, z))
    }

    pub fn intercept_snapshot(&self) -> Option<HashSet<u32>> {
        let i = self.intercept.lock().unwrap();
        if i.enabled && !i.ids.is_empty() {
            Some(i.ids.clone())
        } else {
            None
        }
    }

    pub fn next_seq(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed)
    }

    pub fn push_held(&self, held: Held) {
        self.held.lock().unwrap().push_back(held);
    }
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

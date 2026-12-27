use std::collections::{BTreeMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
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
    pub walk_target: Mutex<Option<[f64; 3]>>,
    pub last_pos: Mutex<Option<[f64; 3]>>,
    pub suppress_client_move: AtomicBool,
    pub active_slot: AtomicI32,
    pub place_block_id: AtomicI32,
    pub build_queue: Mutex<VecDeque<(i32, i32, i32)>>,
    pub dig_queue: Mutex<VecDeque<(i32, i32, i32)>>,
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
            walk_target: Mutex::new(None),
            last_pos: Mutex::new(None),
            suppress_client_move: AtomicBool::new(false),
            active_slot: AtomicI32::new(0),
            place_block_id: AtomicI32::new(1),
            build_queue: Mutex::new(VecDeque::new()),
            dig_queue: Mutex::new(VecDeque::new()),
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

    fn enqueue_shape(&self, shape: &str, args: &[&str], dig: bool) -> String {
        let ints: Option<Vec<i32>> = args.iter().map(|s| s.parse().ok()).collect();
        let ints = match ints {
            Some(v) => v,
            None => return "args invalides (entiers attendus)".to_string(),
        };
        match crate::shapes::generate(shape, &ints) {
            Ok(blocks) => {
                let n = blocks.len();
                if dig {
                    self.dig_queue.lock().unwrap().extend(blocks);
                } else {
                    self.build_queue.lock().unwrap().extend(blocks);
                }
                self.suppress_client_move.store(true, Ordering::Relaxed);
                format!(
                    "{} {}: {} blocs",
                    if dig { "creuse" } else { "construit" },
                    shape,
                    n
                )
            }
            Err(e) => format!("erreur {}: {}", shape, e),
        }
    }

    pub fn place_block(&self, x: i32, y: i32, z: i32) -> bool {
        let id = self.place_block_id.load(Ordering::Relaxed);
        self.inject(true, crate::commands::place_block_frame(x, y, z, id))
    }

    pub fn dig_block(&self, x: i32, y: i32, z: i32) -> bool {
        let slot = self.active_slot.load(Ordering::Relaxed);
        let ts = now_ms() as i64;
        let a = self.inject(true, crate::commands::mouse_interaction_frame(x, y, z, slot, ts, true));
        let b = self.inject(true, crate::commands::mouse_interaction_frame(x, y, z, slot, ts, false));
        a && b
    }

    pub fn bot_command(&self, line: &str) -> String {
        let rest = match line.trim().strip_prefix('!') {
            Some(r) => r,
            None => return "pas une commande (prefixe !)".to_string(),
        };
        let mut it = rest.split_whitespace();
        let name = match it.next() {
            Some(n) => n.to_lowercase(),
            None => return "commande vide".to_string(),
        };
        let args: Vec<&str> = it.collect();
        let coords = |a: &[&str]| -> Option<(i32, i32, i32)> {
            if a.len() != 3 {
                return None;
            }
            Some((a[0].parse().ok()?, a[1].parse().ok()?, a[2].parse().ok()?))
        };
        match name.as_str() {
            "pos" => match *self.last_pos.lock().unwrap() {
                Some(p) => format!("pos {:.1} {:.1} {:.1}", p[0], p[1], p[2]),
                None => "position inconnue".to_string(),
            },
            "block" => match args.first().and_then(|s| s.parse().ok()) {
                Some(id) => {
                    self.place_block_id.store(id, Ordering::Relaxed);
                    format!("place block id = {}", id)
                }
                None => "usage: !block <id>".to_string(),
            },
            "place" => match coords(&args) {
                Some((x, y, z)) => {
                    self.place_block(x, y, z);
                    format!("place {} {} {}", x, y, z)
                }
                None => "usage: !place x y z".to_string(),
            },
            "dig" | "break" => match coords(&args) {
                Some((x, y, z)) => {
                    self.dig_block(x, y, z);
                    format!("dig {} {} {}", x, y, z)
                }
                None => "usage: !dig x y z".to_string(),
            },
            "tp" => match coords(&args) {
                Some((x, y, z)) => {
                    self.send_position(x as f64, y as f64, z as f64);
                    format!("tp {} {} {}", x, y, z)
                }
                None => "usage: !tp x y z".to_string(),
            },
            "goto" => match coords(&args) {
                Some((x, y, z)) => {
                    let start = self
                        .last_pos
                        .lock()
                        .unwrap()
                        .or(*self.fly_target.lock().unwrap());
                    *self.fly_target.lock().unwrap() = start;
                    *self.walk_target.lock().unwrap() = Some([x as f64, y as f64, z as f64]);
                    self.suppress_client_move.store(true, Ordering::Relaxed);
                    format!("marche vers {} {} {}", x, y, z)
                }
                None => "usage: !goto x y z".to_string(),
            },
            "fill" | "box" | "wall" | "floor" | "sphere" | "ball" | "dome" | "cyl" | "cylinder" => {
                self.enqueue_shape(&name, &args, false)
            }
            "clear" => self.enqueue_shape("fill", &args, true),
            "cancel" => {
                self.build_queue.lock().unwrap().clear();
                self.dig_queue.lock().unwrap().clear();
                *self.walk_target.lock().unwrap() = None;
                if self.fly_target.lock().unwrap().is_none() {
                    self.suppress_client_move.store(false, Ordering::Relaxed);
                }
                "annulé".to_string()
            }
            "stop" | "halt" => {
                *self.walk_target.lock().unwrap() = None;
                *self.fly_target.lock().unwrap() = None;
                self.build_queue.lock().unwrap().clear();
                self.dig_queue.lock().unwrap().clear();
                self.suppress_client_move.store(false, Ordering::Relaxed);
                "stop".to_string()
            }
            "say" => {
                let m = args.join(" ");
                if m.is_empty() {
                    "usage: !say <texte>".to_string()
                } else {
                    self.send_command(&m);
                    format!("say {}", m)
                }
            }
            other => format!("commande inconnue: !{}", other),
        }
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

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use eframe::egui;

use crate::app::{now_ms, AppState, Rule, RuleAction, RuleDir, Verdict};
use crate::relay::Direction;

pub fn run(state: Arc<AppState>) -> anyhow::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([1400.0, 880.0]),
        ..Default::default()
    };
    eframe::run_native(
        "hytale_proxy",
        options,
        Box::new(|_cc| Ok(Box::new(Gui::new(state)))),
    )
    .map_err(|e| anyhow::anyhow!("eframe: {e}"))
}

struct Gui {
    state: Arc<AppState>,
    filter: String,
    hide_ids: String,
    show_c2s: bool,
    show_s2c: bool,
    autoscroll: bool,

    b_to_server: bool,
    b_id: String,
    b_hex: String,
    b_zstd: bool,
    b_result: String,

    new_bp: String,
    upstream_edit: String,
    upstream_seeded: bool,
    dump_dir_edit: String,

    cmd_line: String,
    cmd_result: String,
    auto_text: String,
    auto_seeded: bool,

    mv_x: String,
    mv_y: String,
    mv_z: String,

    r_dir: RuleDir,
    r_id: String,
    r_action: u8,
    r_contains: String,
    r_find: String,
    r_replace: String,

    last_sample_ms: u64,
    last_total: u64,
    last_bytes: u64,
    pps: f64,
    bps: f64,
}

impl Gui {
    fn new(state: Arc<AppState>) -> Self {
        Self {
            state,
            filter: String::new(),
            hide_ids: "3 4 64 110 131 132 133 134 135 136 146 160 161 162 217 227 230 241".to_string(),
            show_c2s: true,
            show_s2c: true,
            autoscroll: true,
            b_to_server: true,
            b_id: String::new(),
            b_hex: String::new(),
            b_zstd: false,
            b_result: String::new(),
            new_bp: String::new(),
            upstream_edit: String::new(),
            upstream_seeded: false,
            dump_dir_edit: String::new(),
            cmd_line: String::new(),
            cmd_result: String::new(),
            auto_text: String::new(),
            auto_seeded: false,
            mv_x: String::new(),
            mv_y: String::new(),
            mv_z: String::new(),
            r_dir: RuleDir::Both,
            r_id: String::new(),
            r_action: 0,
            r_contains: String::new(),
            r_find: String::new(),
            r_replace: String::new(),
            last_sample_ms: now_ms(),
            last_total: 0,
            last_bytes: 0,
            pps: 0.0,
            bps: 0.0,
        }
    }

    fn build_frame(&self) -> Result<(u32, Vec<u8>), String> {
        let id: u32 = self
            .b_id
            .trim()
            .parse()
            .map_err(|_| "packet id must be a number".to_string())?;
        let mut payload = parse_hex(&self.b_hex)?;
        if self.b_zstd {
            payload = zstd::encode_all(&payload[..], 0).map_err(|e| format!("zstd: {e}"))?;
        }
        Ok((id, frame_bytes(id, &payload)))
    }

    fn builder_preview(&self) -> String {
        let id: u32 = match self.b_id.trim().parse() {
            Ok(v) => v,
            Err(_) => return "(id invalide)".to_string(),
        };
        let payload = match parse_hex(&self.b_hex) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let dir = if self.b_to_server {
            Direction::ClientToServer
        } else {
            Direction::ServerToClient
        };
        crate::codec::render(id, dir, &payload).unwrap_or_else(|| "(non décodable)".to_string())
    }

    fn top_ui(&mut self, ui: &mut egui::Ui) {
        let state = self.state.clone();
        let connected = state.connected.load(Ordering::Relaxed);
        let total = state.total.load(Ordering::Relaxed);
        let total_bytes = state.total_bytes.load(Ordering::Relaxed);
        let c2s = state.c2s_count.load(Ordering::Relaxed);
        let s2c = state.s2c_count.load(Ordering::Relaxed);
        let status = state.status.lock().unwrap().clone();

        let now = now_ms();
        if now.saturating_sub(self.last_sample_ms) >= 500 {
            let dt = (now - self.last_sample_ms) as f64 / 1000.0;
            if dt > 0.0 {
                self.pps = (total - self.last_total) as f64 / dt;
                self.bps = (total_bytes - self.last_bytes) as f64 / dt;
            }
            self.last_sample_ms = now;
            self.last_total = total;
            self.last_bytes = total_bytes;
        }
        let uptime = now.saturating_sub(state.started_ms) / 1000;
        if !self.upstream_seeded {
            self.upstream_edit = state.upstream();
            self.dump_dir_edit = state.dump_dir.lock().unwrap().clone();
            self.upstream_seeded = true;
        }

        ui.add_space(3.0);
        ui.horizontal(|ui| {
            ui.heading(if connected { "🟢 hytale_proxy" } else { "🔴 hytale_proxy" });
            ui.separator();
            ui.label(egui::RichText::new(status).italics());
        });
        ui.horizontal(|ui| {
            ui.label(format!("⏱ {}", fmt_dur(uptime)));
            ui.separator();
            ui.label(format!("Σ {total} pkts ({c2s} C→S / {s2c} S→C)"));
            ui.separator();
            ui.label(format!("{} total", human(total_bytes)));
            ui.separator();
            ui.strong(format!("{:.0} pkt/s", self.pps));
            ui.strong(format!("{}/s", human(self.bps as u64)));
        });
        ui.horizontal(|ui| {
            ui.label("serveur cible:");
            ui.add(egui::TextEdit::singleline(&mut self.upstream_edit).desired_width(240.0));
            if ui.button("Appliquer").clicked() {
                *state.upstream.lock().unwrap() = self.upstream_edit.trim().to_string();
            }
            ui.weak(format!("(actuel: {})", state.upstream()));
        });
        ui.horizontal(|ui| {
            let mut en = state.dump_enabled.load(Ordering::Relaxed);
            if ui
                .checkbox(&mut en, "💾 dump tout (assets/sons/UI + monde + jsonl)")
                .changed()
            {
                state.dump_enabled.store(en, Ordering::Relaxed);
                if !en {
                    state.request_export();
                }
            }
            ui.label("dossier:");
            ui.add(egui::TextEdit::singleline(&mut self.dump_dir_edit).desired_width(180.0));
            if ui.button("set").clicked() {
                *state.dump_dir.lock().unwrap() = self.dump_dir_edit.trim().to_string();
            }
            if ui.button("🌍 exporter le monde (régions natives)").clicked() {
                state.request_export();
            }
            ui.weak(format!(
                "fichiers écrits: {}",
                state.dump_files.load(Ordering::Relaxed)
            ));
        });
        ui.add_space(3.0);
    }

    fn stats_ui(&mut self, ui: &mut egui::Ui, total: u64) {
        let state = self.state.clone();
        ui.horizontal(|ui| {
            ui.heading("Stats");
            if ui.button("reset").clicked() {
                state.stats.lock().unwrap().clear();
            }
            if ui.button("clear log").clicked() {
                state.events.lock().unwrap().clear();
            }
        });
        ui.separator();
        let mut rows: Vec<(u32, crate::app::StatRow)> = state
            .stats
            .lock()
            .unwrap()
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        rows.sort_by(|a, b| b.1.count.cmp(&a.1.count));
        let total = total.max(1);
        egui::ScrollArea::vertical()
            .id_salt("stats_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Grid::new("stats_grid")
                    .num_columns(5)
                    .striped(true)
                    .spacing([10.0, 2.0])
                    .show(ui, |ui| {
                        ui.strong("dir");
                        ui.strong("packet");
                        ui.strong("id");
                        ui.strong("count");
                        ui.strong("bytes");
                        ui.end_row();
                        for (id, r) in rows {
                            ui.colored_label(dir_color(r.c2s), if r.c2s { "C→S" } else { "S→C" });
                            let pct = r.count as f64 / total as f64 * 100.0;
                            ui.label(format!("{} ({pct:.0}%)", r.name));
                            ui.label(id.to_string());
                            ui.label(r.count.to_string());
                            ui.label(human(r.bytes));
                            ui.end_row();
                        }
                    });
            });
    }

    fn build_rule(&self) -> Option<Rule> {
        let id = if self.r_id.trim().is_empty() {
            None
        } else {
            Some(self.r_id.trim().parse().ok()?)
        };
        let contains = if self.r_contains.trim().is_empty() {
            None
        } else {
            Some(self.r_contains.clone())
        };
        let action = match self.r_action {
            0 => RuleAction::Drop,
            1 => RuleAction::ReplaceText {
                find: self.r_find.clone(),
                replace: self.r_replace.clone(),
            },
            2 => RuleAction::ReplaceBytes {
                find: parse_hex(&self.r_find).ok()?,
                replace: parse_hex(&self.r_replace).ok()?,
            },
            _ => return None,
        };
        Some(Rule {
            enabled: true,
            dir: self.r_dir,
            id,
            contains,
            action,
            hits: 0,
        })
    }

    fn rules_ui(&mut self, ui: &mut egui::Ui) {
        let state = self.state.clone();
        ui.heading("⚙ Règles auto");
        let mut remove = None;
        {
            let mut rules = state.rules.lock().unwrap();
            for (i, r) in rules.iter_mut().enumerate() {
                ui.horizontal(|ui| {
                    ui.checkbox(&mut r.enabled, "");
                    ui.label(format!(
                        "{} id={} · {} ×{}",
                        r.dir.label(),
                        r.id.map(|x| x.to_string()).unwrap_or_else(|| "any".into()),
                        action_label(&r.action),
                        r.hits
                    ));
                    if ui.button("✖").clicked() {
                        remove = Some(i);
                    }
                });
            }
            if let Some(i) = remove {
                rules.remove(i);
            }
        }
        ui.separator();
        ui.horizontal(|ui| {
            ui.label("sens:");
            ui.selectable_value(&mut self.r_dir, RuleDir::Both, "both");
            ui.selectable_value(&mut self.r_dir, RuleDir::C2S, "C→S");
            ui.selectable_value(&mut self.r_dir, RuleDir::S2C, "S→C");
            ui.label("id:");
            ui.add(egui::TextEdit::singleline(&mut self.r_id).desired_width(48.0));
        });
        ui.horizontal(|ui| {
            ui.label("action:");
            ui.selectable_value(&mut self.r_action, 0u8, "Drop");
            ui.selectable_value(&mut self.r_action, 1u8, "Replace texte");
            ui.selectable_value(&mut self.r_action, 2u8, "Replace hex");
        });
        ui.horizontal(|ui| {
            ui.label("contient:");
            ui.add(egui::TextEdit::singleline(&mut self.r_contains).desired_width(100.0));
            ui.label("find:");
            ui.add(egui::TextEdit::singleline(&mut self.r_find).desired_width(90.0));
            ui.label("→");
            ui.add(egui::TextEdit::singleline(&mut self.r_replace).desired_width(90.0));
        });
        if self.r_action != 0 && self.r_id.trim().is_empty() {
            ui.colored_label(
                egui::Color32::from_rgb(255, 140, 60),
                "⚠ replace sans id = risque de corrompre les paquets binaires. Mets un id précis (ex 217 = HUD).",
            );
        }
        if ui.button("+ ajouter la règle").clicked() {
            if let Some(rule) = self.build_rule() {
                state.rules.lock().unwrap().push(rule);
            }
        }
        ui.separator();
    }

    fn intercept_ui(&mut self, ui: &mut egui::Ui) {
        self.rules_ui(ui);
        let state = self.state.clone();
        ui.heading("Interception live");
        {
            let mut ic = state.intercept.lock().unwrap();
            ui.checkbox(&mut ic.enabled, "activer (retient les paquets ciblés)");
            ui.horizontal(|ui| {
                ui.label("breakpoint id:");
                ui.add(egui::TextEdit::singleline(&mut self.new_bp).desired_width(60.0));
                if ui.button("+").clicked() {
                    if let Ok(id) = self.new_bp.trim().parse::<u32>() {
                        ic.ids.insert(id);
                        self.new_bp.clear();
                    }
                }
                if ui.button("clear").clicked() {
                    ic.ids.clear();
                }
            });
            let mut ids: Vec<u32> = ic.ids.iter().copied().collect();
            ids.sort_unstable();
            let mut remove = None;
            ui.horizontal_wrapped(|ui| {
                for id in ids {
                    if ui.button(format!("✖ {id}")).clicked() {
                        remove = Some(id);
                    }
                }
            });
            if let Some(id) = remove {
                ic.ids.remove(&id);
            }
        }
        ui.separator();
        ui.label("paquets retenus (édite le hex, puis Forward/Drop) :");

        let mut actions: Vec<(u64, bool, Option<Vec<u8>>)> = Vec::new();
        {
            let mut held = state.held.lock().unwrap();
            held.retain(|h| h.verdict.as_ref().map(|t| !t.is_closed()).unwrap_or(false));
            egui::ScrollArea::vertical()
                .id_salt("held_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for h in held.iter_mut() {
                        ui.group(|ui| {
                            ui.horizontal(|ui| {
                                ui.colored_label(dir_color(h.c2s), if h.c2s { "C→S" } else { "S→C" });
                                ui.strong(format!("{} (id={}, {}B)", h.name, h.id, h.len));
                            });
                            if let Some(d) = &h.decoded {
                                ui.label(egui::RichText::new(truncate(d, 300)).monospace().weak());
                            }
                            ui.add(
                                egui::TextEdit::multiline(&mut h.edit_hex)
                                    .desired_rows(2)
                                    .desired_width(f32::INFINITY)
                                    .font(egui::TextStyle::Monospace),
                            );
                            ui.horizontal(|ui| {
                                if ui.button("▶ Forward").clicked() {
                                    if let Ok(p) = parse_hex(&h.edit_hex) {
                                        actions.push((h.seq, true, Some(frame_bytes(h.id, &p))));
                                    }
                                }
                                if ui.button("⛔ Drop").clicked() {
                                    actions.push((h.seq, false, None));
                                }
                            });
                        });
                    }
                });
        }
        for (seq, forward, frame) in actions {
            let mut held = state.held.lock().unwrap();
            if let Some(pos) = held.iter().position(|h| h.seq == seq) {
                if let Some(mut h) = held.remove(pos) {
                    if let Some(tx) = h.verdict.take() {
                        let verdict = if forward {
                            Verdict::Forward(frame.unwrap_or_default())
                        } else {
                            Verdict::Drop
                        };
                        let _ = tx.send(verdict);
                    }
                }
            }
        }
    }

    fn commands_ui(&mut self, ui: &mut egui::Ui) {
        let state = self.state.clone();
        if !self.auto_seeded {
            self.auto_text = state.auto_cmds.lock().unwrap().join("\n");
            self.auto_seeded = true;
        }
        ui.horizontal(|ui| {
            ui.heading("⌘ Commandes");
            ui.weak("(envoyées en chat EN TANT QUE TOI — n'op/give que là où tu as déjà les droits)");
        });
        ui.horizontal(|ui| {
            ui.label("cmd:");
            let resp = ui.add(
                egui::TextEdit::singleline(&mut self.cmd_line)
                    .desired_width(360.0)
                    .hint_text("/op FelineCraft"),
            );
            let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if ui.button("✉ Envoyer").clicked() || enter {
                let line = self.cmd_line.trim().to_string();
                self.cmd_result = if line.starts_with('!') {
                    state.bot_command(&line)
                } else if state.send_command(&line) {
                    format!("envoyé: {}", line)
                } else {
                    "aucune session active".to_string()
                };
            }
            if ui.button("/op moi").clicked() {
                self.cmd_line = "/op FelineCraft".to_string();
            }
            if ui.button("/give").clicked() {
                self.cmd_line = "/give FelineCraft ".to_string();
            }
            if !self.cmd_result.is_empty() {
                ui.weak(&self.cmd_result);
            }
        });
        ui.label("commandes auto (une par ligne):");
        ui.add(
            egui::TextEdit::multiline(&mut self.auto_text)
                .desired_rows(3)
                .desired_width(f32::INFINITY)
                .font(egui::TextStyle::Monospace),
        );
        ui.horizontal(|ui| {
            if ui.button("💾 enregistrer").clicked() {
                *state.auto_cmds.lock().unwrap() = self.parsed_auto();
            }
            let mut on = state.auto_on_connect.load(Ordering::Relaxed);
            if ui
                .checkbox(&mut on, "envoyer à la connexion (~5s après le join)")
                .changed()
            {
                state.auto_on_connect.store(on, Ordering::Relaxed);
            }
            if ui.button("▶ envoyer maintenant").clicked() {
                *state.auto_cmds.lock().unwrap() = self.parsed_auto();
                let n = state.run_auto_commands();
                self.cmd_result = format!("{n} commande(s) envoyée(s)");
            }
        });
    }

    fn mv_parsed(&self) -> Option<[f64; 3]> {
        Some([
            self.mv_x.trim().parse().ok()?,
            self.mv_y.trim().parse().ok()?,
            self.mv_z.trim().parse().ok()?,
        ])
    }

    fn mv_set(&mut self, p: [f64; 3]) {
        self.mv_x = format!("{:.2}", p[0]);
        self.mv_y = format!("{:.2}", p[1]);
        self.mv_z = format!("{:.2}", p[2]);
    }

    fn movement_ui(&mut self, ui: &mut egui::Ui) {
        let state = self.state.clone();
        ui.horizontal(|ui| {
            ui.heading("✈ Mouvement");
            ui.weak("(exploit ClientMovement 108 — le serveur gobe la position, aucune validation)");
        });
        ui.horizontal(|ui| {
            ui.label("x");
            ui.add(egui::TextEdit::singleline(&mut self.mv_x).desired_width(90.0));
            ui.label("y");
            ui.add(egui::TextEdit::singleline(&mut self.mv_y).desired_width(90.0));
            ui.label("z");
            ui.add(egui::TextEdit::singleline(&mut self.mv_z).desired_width(90.0));
            if ui.button("⟲ pos actuelle").clicked() {
                if let Some(p) = *state.last_pos.lock().unwrap() {
                    self.mv_set(p);
                }
            }
            if ui.button("⚡ Teleport").clicked() {
                if let Some([x, y, z]) = self.mv_parsed() {
                    let ok = state.send_position(x, y, z);
                    self.cmd_result = if ok {
                        format!("teleport → {x:.1} {y:.1} {z:.1}")
                    } else {
                        "aucune session active".to_string()
                    };
                }
            }
        });
        ui.horizontal(|ui| {
            let nudges: [(&str, [f64; 3]); 6] = [
                ("Y+10", [0.0, 10.0, 0.0]),
                ("Y+50", [0.0, 50.0, 0.0]),
                ("Y-10", [0.0, -10.0, 0.0]),
                ("X+10", [10.0, 0.0, 0.0]),
                ("Z+10", [0.0, 0.0, 10.0]),
                ("↓ sol", [0.0, -300.0, 0.0]),
            ];
            for (label, d) in nudges {
                if ui.button(label).clicked() {
                    let base = self.mv_parsed().or(*state.last_pos.lock().unwrap());
                    if let Some(b) = base {
                        let p = [b[0] + d[0], b[1] + d[1], b[2] + d[2]];
                        self.mv_set(p);
                        state.send_position(p[0], p[1], p[2]);
                    }
                }
            }
            let mut fly = state.fly_target.lock().unwrap().is_some();
            if ui
                .checkbox(&mut fly, "Fly (stream 20/s + drop mvt client réel)")
                .changed()
            {
                if fly {
                    let target = self.mv_parsed().or(*state.last_pos.lock().unwrap());
                    *state.fly_target.lock().unwrap() = target;
                    state.suppress_client_move.store(target.is_some(), Ordering::Relaxed);
                    if let Some(p) = target {
                        self.mv_set(p);
                    }
                } else {
                    *state.fly_target.lock().unwrap() = None;
                    state.suppress_client_move.store(false, Ordering::Relaxed);
                }
            }
        });
    }

    fn parsed_auto(&self) -> Vec<String> {
        self.auto_text
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect()
    }

    fn builder_ui(&mut self, ui: &mut egui::Ui) {
        let state = self.state.clone();
        ui.heading("Constructeur de paquets");
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.b_to_server, true, "→ serveur");
            ui.selectable_value(&mut self.b_to_server, false, "→ client");
            ui.separator();
            ui.label("id:");
            ui.add(egui::TextEdit::singleline(&mut self.b_id).desired_width(60.0));
            ui.checkbox(&mut self.b_zstd, "zstd");
            if ui.button("✉ Envoyer").clicked() {
                match self.build_frame() {
                    Ok((id, frame)) => {
                        let ok = state.inject(self.b_to_server, frame);
                        self.b_result = if ok {
                            format!(
                                "envoyé id={id} vers {}",
                                if self.b_to_server { "serveur" } else { "client" }
                            )
                        } else {
                            "aucune session active".to_string()
                        };
                    }
                    Err(e) => self.b_result = e,
                }
            }
            if !self.b_result.is_empty() {
                ui.label(&self.b_result);
            }
        });
        let preview = self.builder_preview();
        ui.columns(2, |cols| {
            cols[0].label("payload (hex):");
            cols[0].add(
                egui::TextEdit::multiline(&mut self.b_hex)
                    .desired_rows(4)
                    .desired_width(f32::INFINITY)
                    .font(egui::TextStyle::Monospace),
            );
            cols[1].label("aperçu décodé:");
            egui::ScrollArea::vertical()
                .id_salt("preview_scroll")
                .max_height(90.0)
                .auto_shrink([false, false])
                .show(&mut cols[1], |ui| {
                    ui.label(egui::RichText::new(preview).monospace());
                });
        });
    }

    fn log_ui(&mut self, ui: &mut egui::Ui) {
        let state = self.state.clone();
        ui.horizontal(|ui| {
            ui.label("filtre:");
            ui.add(egui::TextEdit::singleline(&mut self.filter).desired_width(200.0));
            ui.label("masquer ids:");
            ui.add(egui::TextEdit::singleline(&mut self.hide_ids).desired_width(150.0));
            ui.checkbox(&mut self.show_c2s, "C→S");
            ui.checkbox(&mut self.show_s2c, "S→C");
            ui.checkbox(&mut self.autoscroll, "auto-scroll");
        });
        ui.separator();

        let filter = self.filter.to_lowercase();
        let hide: std::collections::HashSet<u32> = self
            .hide_ids
            .split(|c: char| !c.is_ascii_digit())
            .filter_map(|s| s.parse::<u32>().ok())
            .collect();
        let rows: Vec<crate::app::PacketEvent> = {
            let events = state.events.lock().unwrap();
            events
                .iter()
                .filter(|e| !hide.contains(&e.id))
                .filter(|e| if e.c2s { self.show_c2s } else { self.show_s2c })
                .filter(|e| {
                    filter.is_empty()
                        || e.name.to_lowercase().contains(&filter)
                        || e.decoded.as_ref().map(|d| d.to_lowercase().contains(&filter)).unwrap_or(false)
                })
                .cloned()
                .collect()
        };

        let mut prefill: Option<(bool, u32, Vec<u8>)> = None;
        egui::ScrollArea::vertical()
            .id_salt("log_scroll")
            .auto_shrink([false, false])
            .stick_to_bottom(self.autoscroll)
            .show_rows(ui, 18.0, rows.len(), |ui, range| {
                for i in range {
                    let e = &rows[i];
                    let dir = if e.c2s { "C→S" } else { "S→C" };
                    let color = if e.injected {
                        egui::Color32::from_rgb(255, 170, 60)
                    } else {
                        dir_color(e.c2s)
                    };
                    let tag = if e.injected { "INJ " } else { "" };
                    let head = format!("{} {dir} {tag}{} (id={}, {}B)", fmt_time(e.ts_ms), e.name, e.id, e.len);
                    ui.horizontal(|ui| {
                        let clicked = ui
                            .add(egui::Label::new(egui::RichText::new(head).color(color)).sense(egui::Sense::click()))
                            .clicked();
                        if clicked {
                            prefill = Some((e.c2s, e.id, e.payload.clone()));
                        }
                        if let Some(d) = &e.decoded {
                            ui.label(egui::RichText::new(truncate(d, 200)).monospace().weak());
                        }
                    });
                }
            });

        if let Some((c2s, id, payload)) = prefill {
            self.b_to_server = c2s;
            self.b_id = id.to_string();
            self.b_hex = to_hex(&payload);
            self.b_zstd = false;
            self.b_result = format!("pré-rempli depuis id={id}");
        }
    }
}

impl eframe::App for Gui {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        ctx.request_repaint_after(Duration::from_millis(200));
        let total = self.state.total.load(Ordering::Relaxed);

        egui::TopBottomPanel::top("top").show(ctx, |ui| self.top_ui(ui));
        egui::SidePanel::left("stats")
            .resizable(true)
            .default_width(340.0)
            .show(ctx, |ui| self.stats_ui(ui, total));
        egui::SidePanel::right("intercept")
            .resizable(true)
            .default_width(430.0)
            .show(ctx, |ui| self.intercept_ui(ui));
        egui::TopBottomPanel::bottom("builder")
            .resizable(true)
            .default_height(430.0)
            .show(ctx, |ui| {
                self.commands_ui(ui);
                ui.separator();
                self.movement_ui(ui);
                ui.separator();
                self.builder_ui(ui);
            });
        egui::CentralPanel::default().show(ctx, |ui| self.log_ui(ui));
    }
}

fn frame_bytes(id: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(8 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&id.to_le_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn parse_hex(s: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if cleaned.len() % 2 != 0 {
        return Err("hex: nombre impair de digits".to_string());
    }
    let b = cleaned.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    let mut i = 0;
    while i < b.len() {
        let hi = (b[i] as char).to_digit(16).unwrap() as u8;
        let lo = (b[i + 1] as char).to_digit(16).unwrap() as u8;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 3);
    for b in bytes {
        s.push_str(&format!("{b:02x} "));
    }
    s.trim_end().to_string()
}

fn action_label(a: &RuleAction) -> String {
    match a {
        RuleAction::Drop => "DROP".to_string(),
        RuleAction::ReplaceText { find, replace } => format!("txt '{find}'→'{replace}'"),
        RuleAction::ReplaceBytes { find, replace } => {
            format!("hex {}B→{}B", find.len(), replace.len())
        }
    }
}

fn dir_color(c2s: bool) -> egui::Color32 {
    if c2s {
        egui::Color32::from_rgb(120, 200, 255)
    } else {
        egui::Color32::from_rgb(170, 230, 170)
    }
}

fn human(bytes: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

fn fmt_dur(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs / 60) % 60;
    let s = secs % 60;
    if h > 0 {
        format!("{h}h{m:02}m{s:02}s")
    } else {
        format!("{m:02}m{s:02}s")
    }
}

fn fmt_time(ts_ms: u64) -> String {
    let secs = ts_ms / 1000;
    let ms = ts_ms % 1000;
    let h = (secs / 3600) % 24;
    let m = (secs / 60) % 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02}.{ms:03}")
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut t = s.chars().take(max).collect::<String>();
        t.push('…');
        t
    }
}

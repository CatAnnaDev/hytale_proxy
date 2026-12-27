use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::BytesMut;
use quinn::{Connection, RecvStream, SendStream};
use tokio::sync::mpsc::{self, UnboundedReceiver};
use tokio::sync::oneshot;
use tracing::info;

use crate::app::{Held, Sinks, Verdict};
use crate::codec::{self, FrameMeta, FrameScanner};
use crate::relay::{pump_bi, pump_datagrams, pump_uni, Direction};
use crate::rules::Outcome;

const HOLD_TIMEOUT: Duration = Duration::from_secs(8);

#[allow(clippy::too_many_arguments)]
pub async fn run(
    client_conn: Connection,
    to_client: SendStream,
    from_client: RecvStream,
    from_client_leftover: BytesMut,
    server_conn: Connection,
    to_server: SendStream,
    from_server: RecvStream,
    from_server_leftover: BytesMut,
) {
    info!("bridge started (stream #1 paired, relaying all channels)");

    let (to_server_tx, to_server_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (to_client_tx, to_client_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    if let Some(app) = crate::app::state() {
        *app.sinks.lock().unwrap() = Some(Sinks {
            to_server: to_server_tx,
            to_client: to_client_tx,
        });
        app.connected.store(true, Ordering::Relaxed);
        app.set_status("in session — bridging");
    }

    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(5)).await;
        if let Some(app) = crate::app::state() {
            if app.auto_on_connect.load(Ordering::Relaxed) {
                let n = app.run_auto_commands();
                if n > 0 {
                    info!("auto: {n} commande(s) envoyée(s) au serveur en tant que joueur");
                }
            }
        }
    });

    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let Some(app) = crate::app::state() else { break };
            if !app.connected.load(Ordering::Relaxed) {
                break;
            }
            let walk = *app.walk_target.lock().unwrap();
            if let Some([tx, ty, tz]) = walk {
                let cur = app
                    .fly_target
                    .lock()
                    .unwrap()
                    .or(*app.last_pos.lock().unwrap())
                    .unwrap_or([tx, ty, tz]);
                let (dx, dy, dz) = (tx - cur[0], ty - cur[1], tz - cur[2]);
                let dist = (dx * dx + dy * dy + dz * dz).sqrt();
                let step = 0.35;
                let next = if dist <= step {
                    *app.walk_target.lock().unwrap() = None;
                    [tx, ty, tz]
                } else {
                    [
                        cur[0] + dx / dist * step,
                        cur[1] + dy / dist * step,
                        cur[2] + dz / dist * step,
                    ]
                };
                *app.fly_target.lock().unwrap() = Some(next);
            }
            let target = *app.fly_target.lock().unwrap();
            if let Some([x, y, z]) = target {
                app.send_position(x, y, z);
            }
        }
    });

    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let Some(app) = crate::app::state() else { break };
            if !app.connected.load(Ordering::Relaxed) {
                break;
            }
            let place = app.build_queue.lock().unwrap().pop_front();
            let dig = if place.is_none() {
                app.dig_queue.lock().unwrap().pop_front()
            } else {
                None
            };
            match (place, dig) {
                (Some((bx, by, bz)), _) => {
                    app.inject(
                        true,
                        crate::commands::movement_frame(bx as f64 + 0.5, by as f64 + 2.0, bz as f64 + 0.5),
                    );
                    app.place_block(bx, by, bz);
                }
                (None, Some((bx, by, bz))) => {
                    app.inject(
                        true,
                        crate::commands::movement_frame(bx as f64 + 0.5, by as f64 + 2.0, bz as f64 + 0.5),
                    );
                    app.dig_block(bx, by, bz);
                }
                (None, None) => {
                    if app.walk_target.lock().unwrap().is_none()
                        && app.fly_target.lock().unwrap().is_none()
                    {
                        app.suppress_client_move.store(false, Ordering::Relaxed);
                    }
                }
            }
        }
    });

    tokio::select! {
        _ = relay_stream1(from_client, to_server, from_client_leftover, Direction::ClientToServer, to_server_rx) => {}
        _ = relay_stream1(from_server, to_client, from_server_leftover, Direction::ServerToClient, to_client_rx) => {}
        _ = pump_uni(client_conn.clone(), server_conn.clone(), Direction::ClientToServer) => {}
        _ = pump_uni(server_conn.clone(), client_conn.clone(), Direction::ServerToClient) => {}
        _ = pump_bi(client_conn.clone(), server_conn.clone(), Direction::ClientToServer) => {}
        _ = pump_bi(server_conn.clone(), client_conn.clone(), Direction::ServerToClient) => {}
        _ = pump_datagrams(client_conn.clone(), server_conn.clone(), Direction::ClientToServer) => {}
        _ = pump_datagrams(server_conn.clone(), client_conn.clone(), Direction::ServerToClient) => {}
    }

    if let Some(app) = crate::app::state() {
        *app.sinks.lock().unwrap() = None;
        app.connected.store(false, Ordering::Relaxed);
        app.set_status("session closed");
    }
    info!("bridge ended");
}

fn rebuild(id: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(8 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&id.to_le_bytes());
    frame.extend_from_slice(payload);
    frame
}

async fn forward_frames(
    scanner: &mut FrameScanner,
    send: &mut SendStream,
    dir: Direction,
) -> bool {
    let c2s = matches!(dir, Direction::ClientToServer);
    while let Some(frame) = scanner.next(dir) {
        let FrameMeta { id, len: _, name, payload } = frame;
        let compressed = codec::compressed(id, dir);
        let payload = match crate::rules::apply(dir, id, compressed, &payload) {
            Outcome::Drop => {
                codec::log_dropped(dir, id, name);
                continue;
            }
            Outcome::Replace(new_payload) => new_payload,
            Outcome::Pass => payload,
        };
        if c2s && id == 108 {
            if let Some(app) = crate::app::state() {
                if let Some(pos) = crate::commands::parse_abs_pos(&payload) {
                    *app.last_pos.lock().unwrap() = Some(pos);
                }
                if app.suppress_client_move.load(Ordering::Relaxed) {
                    continue;
                }
            }
        }
        if c2s && id == 211 {
            if let Some(text) = crate::commands::parse_chat(&payload) {
                if text.trim_start().starts_with('!') {
                    if let Some(app) = crate::app::state() {
                        let result = app.bot_command(text.trim());
                        info!(dir = dir.tag(), "bot command: {} -> {}", text.trim(), result);
                    }
                    continue;
                }
            }
        }
        if !c2s && id == 177 {
            if let Some(app) = crate::app::state() {
                if let Some(slot) = crate::commands::parse_active_slot(&payload) {
                    app.active_slot.store(slot, Ordering::Relaxed);
                }
            }
        }
        let raw = rebuild(id, &payload);
        let intercept = crate::app::state()
            .and_then(|a| a.intercept_snapshot())
            .map(|ids| ids.contains(&id))
            .unwrap_or(false);

        if intercept {
            let app = crate::app::state().unwrap();
            let (tx, rx) = oneshot::channel();
            app.push_held(Held {
                seq: app.next_seq(),
                c2s,
                id,
                name,
                len: payload.len() as u32,
                edit_hex: to_hex(&payload),
                decoded: codec::render(id, dir, &payload),
                verdict: Some(tx),
            });
            info!(dir = dir.tag(), id = id, "HELD {}", name);
            let outcome = tokio::time::timeout(HOLD_TIMEOUT, rx).await;
            match outcome {
                Ok(Ok(Verdict::Forward(bytes))) => {
                    if send.write_all(&bytes).await.is_err() {
                        return false;
                    }
                }
                Ok(Ok(Verdict::Drop)) => {}
                _ => {
                    if send.write_all(&raw).await.is_err() {
                        return false;
                    }
                }
            }
        } else {
            if send.write_all(&raw).await.is_err() {
                return false;
            }
            codec::log_frame(
                FrameMeta {
                    id,
                    len: payload.len() as u32,
                    name,
                    payload,
                },
                dir,
            );
        }
    }
    true
}

async fn drain_injections(send: &mut SendStream, pending: &mut Vec<Vec<u8>>, dir: Direction) -> bool {
    for frame in pending.drain(..) {
        if send.write_all(&frame).await.is_err() {
            return false;
        }
        codec::log_injected(dir, &frame);
    }
    true
}

async fn relay_stream1(
    mut recv: RecvStream,
    mut send: SendStream,
    leftover: BytesMut,
    dir: Direction,
    mut inject_rx: UnboundedReceiver<Vec<u8>>,
) {
    let mut scanner = FrameScanner::new();
    let mut pending: Vec<Vec<u8>> = Vec::new();

    scanner.extend(&leftover);
    if !forward_frames(&mut scanner, &mut send, dir).await {
        return;
    }

    let mut buf = vec![0u8; 64 * 1024];
    loop {
        if !drain_injections(&mut send, &mut pending, dir).await {
            return;
        }
        tokio::select! {
            read = recv.read(&mut buf) => {
                match read {
                    Ok(Some(n)) => {
                        scanner.extend(&buf[..n]);
                        if !forward_frames(&mut scanner, &mut send, dir).await {
                            return;
                        }
                    }
                    Ok(None) => {
                        let _ = send.finish();
                        return;
                    }
                    Err(_) => return,
                }
            }
            injected = inject_rx.recv() => {
                if let Some(frame) = injected {
                    pending.push(frame);
                }
            }
        }
    }
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 3);
    for b in bytes {
        s.push_str(&format!("{b:02x} "));
    }
    s.trim_end().to_string()
}

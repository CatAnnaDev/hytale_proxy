use quinn::{Connection, RecvStream, SendStream};
use tracing::{debug, warn};

use crate::codec::FrameScanner;

#[derive(Clone, Copy)]
pub enum Direction {
    ClientToServer,
    ServerToClient,
}

impl Direction {
    pub fn tag(self) -> &'static str {
        match self {
            Direction::ClientToServer => "C->S",
            Direction::ServerToClient => "S->C",
        }
    }

    fn flip(self) -> Direction {
        match self {
            Direction::ClientToServer => Direction::ServerToClient,
            Direction::ServerToClient => Direction::ClientToServer,
        }
    }
}

pub async fn pump_bi(source: Connection, dest: Connection, dir: Direction) {
    loop {
        match source.accept_bi().await {
            Ok((src_send, src_recv)) => match dest.open_bi().await {
                Ok((dst_send, dst_recv)) => {
                    tokio::spawn(relay_stream(src_recv, dst_send, dir));
                    tokio::spawn(relay_stream(dst_recv, src_send, dir.flip()));
                }
                Err(e) => {
                    warn!(dir = dir.tag(), error = %e, "failed to open upstream bi stream");
                    return;
                }
            },
            Err(_) => return,
        }
    }
}

pub async fn pump_uni(source: Connection, dest: Connection, dir: Direction) {
    loop {
        match source.accept_uni().await {
            Ok(src_recv) => match dest.open_uni().await {
                Ok(dst_send) => {
                    tokio::spawn(relay_stream(src_recv, dst_send, dir));
                }
                Err(e) => {
                    warn!(dir = dir.tag(), error = %e, "failed to open upstream uni stream");
                    return;
                }
            },
            Err(_) => return,
        }
    }
}

pub async fn pump_datagrams(source: Connection, dest: Connection, dir: Direction) {
    loop {
        match source.read_datagram().await {
            Ok(datagram) => {
                debug!(dir = dir.tag(), len = datagram.len(), "datagram");
                if let Err(e) = dest.send_datagram(datagram) {
                    warn!(dir = dir.tag(), error = %e, "failed to forward datagram");
                    return;
                }
            }
            Err(_) => return,
        }
    }
}

async fn relay_stream(mut recv: RecvStream, mut send: SendStream, dir: Direction) {
    let mut buf = vec![0u8; 64 * 1024];
    let mut scanner = FrameScanner::new();
    loop {
        match recv.read(&mut buf).await {
            Ok(Some(n)) => {
                if send.write_all(&buf[..n]).await.is_err() {
                    return;
                }
                scanner.extend(&buf[..n]);
                while let Some(frame) = scanner.next(dir) {
                    crate::codec::log_frame(frame, dir);
                }
            }
            Ok(None) => {
                let _ = send.finish();
                return;
            }
            Err(_) => return,
        }
    }
}

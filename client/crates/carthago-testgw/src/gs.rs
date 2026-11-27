//! The game-server side of the test gateway: `/v1/gs` (watch, kick, trust) and `/v1/ingest`
//! (gameplay batches, each acknowledged) on one port, under the server key of the test.

use std::io::ErrorKind;
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use carthago_proto::v1 as pb;
use prost::Message;
use tungstenite::handshake::server::{Request, Response};
use tungstenite::Message as WsMessage;

pub const SERVER_KEY: &str = "test-server-key";

#[derive(Default)]
struct Ctl {
    stop: AtomicBool,
    refuse: AtomicBool,
    unknown_sessions: AtomicBool,
    drop_epoch: AtomicU64,
    connections: AtomicU64,
    /// Messages for every open `/v1/gs` connection.
    outbox: Mutex<Vec<pb::GsServerMsg>>,
    watched: Mutex<Vec<String>>,
    unwatched: Mutex<Vec<String>>,
    batches: Mutex<Vec<pb::GameplayBatch>>,
    conns: Mutex<Vec<TcpStream>>,
}

pub struct TestGsGateway {
    ctl: Arc<Ctl>,
    port: u16,
    accept: Option<JoinHandle<()>>,
}

impl TestGsGateway {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("local addr").port();
        listener.set_nonblocking(true).expect("nonblocking");
        let ctl = Arc::new(Ctl::default());
        let c = ctl.clone();
        let accept = std::thread::spawn(move || {
            while !c.stop.load(Relaxed) {
                match listener.accept() {
                    Ok((conn, _)) => {
                        c.connections.fetch_add(1, Relaxed);
                        if c.refuse.load(Relaxed) {
                            let _ = conn.shutdown(Shutdown::Both);
                            continue;
                        }
                        if let Ok(clone) = conn.try_clone() {
                            c.conns.lock().unwrap().push(clone);
                        }
                        let c = c.clone();
                        std::thread::spawn(move || {
                            let _ = serve(&c, conn);
                        });
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5))
                    }
                    Err(_) => return,
                }
            }
        });
        Self {
            ctl,
            port,
            accept: Some(accept),
        }
    }

    pub fn gs_url(&self) -> String {
        format!("ws://127.0.0.1:{}/v1/gs", self.port)
    }

    pub fn ingest_url(&self) -> String {
        format!("ws://127.0.0.1:{}/v1/ingest", self.port)
    }

    pub fn kick(&self, session_id: &str, reason: &str, player_hash: &str) {
        self.ctl.outbox.lock().unwrap().push(pb::GsServerMsg {
            body: Some(pb::gs_server_msg::Body::Kick(pb::Kick {
                session_id: session_id.into(),
                reason: reason.into(),
                at_ms: 0,
                player_hash: player_hash.into(),
            })),
        });
    }

    pub fn trust(&self, session_id: &str, player_hash: &str, level: u32, flags: u64) {
        self.ctl.outbox.lock().unwrap().push(pb::GsServerMsg {
            body: Some(pb::gs_server_msg::Body::Trust(pb::TrustUpdate {
                session_id: session_id.into(),
                trust_level: level,
                attest_flags: flags,
                at_ms: 0,
                player_hash: player_hash.into(),
                attested_at_ms: 0,
            })),
        });
    }

    /// While set, a watch is answered with "not known", as a gateway that restarted and
    /// lost its sessions answers.
    pub fn forget_sessions(&self, on: bool) {
        self.ctl.unknown_sessions.store(on, Relaxed);
    }

    pub fn drop_connections(&self) {
        self.ctl.drop_epoch.fetch_add(1, Relaxed);
        for c in self.ctl.conns.lock().unwrap().drain(..) {
            let _ = c.shutdown(Shutdown::Both);
        }
    }

    pub fn refuse(&self, on: bool) {
        self.ctl.refuse.store(on, Relaxed);
    }

    pub fn connections(&self) -> u64 {
        self.ctl.connections.load(Relaxed)
    }

    /// Every watch received, in order (a session watched again after a reconnect is
    /// listed again).
    pub fn watched(&self) -> Vec<String> {
        self.ctl.watched.lock().unwrap().clone()
    }

    pub fn unwatched(&self) -> Vec<String> {
        self.ctl.unwatched.lock().unwrap().clone()
    }

    pub fn batches(&self) -> Vec<pb::GameplayBatch> {
        self.ctl.batches.lock().unwrap().clone()
    }
}

impl Drop for TestGsGateway {
    fn drop(&mut self) {
        self.ctl.stop.store(true, Relaxed);
        self.drop_connections();
        if let Some(t) = self.accept.take() {
            let _ = t.join();
        }
    }
}

// The callback's error type is tungstenite's.
#[allow(clippy::result_large_err)]
fn serve(ctl: &Ctl, conn: TcpStream) -> Result<(), String> {
    conn.set_nonblocking(false).map_err(|e| e.to_string())?;
    conn.set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    let epoch = ctl.drop_epoch.load(Relaxed);
    let mut path = String::new();
    let mut authorized = false;
    let mut ws = tungstenite::accept_hdr(conn, |req: &Request, resp: Response| {
        path = req.uri().path().to_owned();
        authorized = req
            .headers()
            .get("Authorization")
            .and_then(|v| v.to_str().ok())
            == Some(&format!("Bearer {SERVER_KEY}"));
        Ok(resp)
    })
    .map_err(|e| e.to_string())?;
    if !authorized {
        let _ = ws.close(None);
        let _ = ws.flush();
        return Err("wrong server key".into());
    }
    ws.get_ref()
        .set_read_timeout(Some(Duration::from_millis(10)))
        .map_err(|e| e.to_string())?;
    let ingest = path == "/v1/ingest";
    loop {
        if ctl.stop.load(Relaxed) || ctl.drop_epoch.load(Relaxed) != epoch {
            let _ = ws.get_ref().shutdown(Shutdown::Both);
            return Ok(());
        }
        if !ingest {
            for m in ctl.outbox.lock().unwrap().drain(..) {
                ws.send(WsMessage::Binary(m.encode_to_vec().into()))
                    .map_err(|e| e.to_string())?;
            }
        }
        let data = match ws.read() {
            Ok(WsMessage::Binary(b)) => b,
            Ok(WsMessage::Close(_)) => return Ok(()),
            Ok(_) => continue,
            Err(tungstenite::Error::Io(e))
                if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
            {
                continue
            }
            Err(e) => return Err(e.to_string()),
        };
        if ingest {
            let b = pb::GameplayBatch::decode(&data[..]).map_err(|e| e.to_string())?;
            let ack = pb::IngestAck {
                match_id: b.match_id.clone(),
                batch_seq: b.batch_seq,
                accepted: true,
                ..Default::default()
            };
            ctl.batches.lock().unwrap().push(b);
            ws.send(WsMessage::Binary(ack.encode_to_vec().into()))
                .map_err(|e| e.to_string())?;
            continue;
        }
        match pb::GsClientMsg::decode(&data[..]).ok().and_then(|m| m.body) {
            Some(pb::gs_client_msg::Body::Watch(w)) => {
                ctl.watched.lock().unwrap().push(w.session_id.clone());
                let ack = pb::GsServerMsg {
                    body: Some(pb::gs_server_msg::Body::WatchAck(pb::WatchAck {
                        session_id: w.session_id,
                        known: !ctl.unknown_sessions.load(Relaxed),
                    })),
                };
                ws.send(WsMessage::Binary(ack.encode_to_vec().into()))
                    .map_err(|e| e.to_string())?;
            }
            Some(pb::gs_client_msg::Body::Unwatch(u)) => {
                ctl.unwatched.lock().unwrap().push(u.session_id)
            }
            None => {}
        }
    }
}

//! Game-server control channel to the gateway (`/v1/gs`): watch verified sessions, receive
//! kicks (heartbeat timeout, protocol violation). Reconnects with backoff and re-watches.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::mpsc::{channel, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use carthago_net::{Pin, Stream};
use carthago_proto::v1 as pb;
use prost::Message as _;
use tungstenite::client::IntoClientRequest;
use tungstenite::{Message as WsMessage, WebSocket};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GsEvent {
    Connected,
    Disconnected(String),
    WatchAck {
        session_id: String,
        known: bool,
    },
    Kick {
        session_id: String,
        reason: String,
        player_hash: String,
    },
    /// The trust level of a watched session changed after its token was issued: its
    /// attestation was not renewed in time (`attest_flags` has
    /// `carthago_crypto::trust::ATTESTATION_EXPIRED`), or was renewed again. The token
    /// this server verified still says what was true when it was signed.
    Trust {
        session_id: String,
        player_hash: String,
        trust_level: u32,
        attest_flags: u64,
        /// Unix milliseconds of the device key's last answer; 0 if it never answered.
        attested_at_ms: u64,
    },
}

enum Cmd {
    Watch(String),
    Unwatch(String),
}

/// Whether the listener is connected to the gateway, and since when it is not.
pub(crate) struct Link {
    connected: AtomicBool,
    down_since: Mutex<Instant>,
}

impl Link {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            connected: AtomicBool::new(false),
            down_since: Mutex::new(Instant::now()),
        })
    }

    fn up(&self) {
        self.connected.store(true, Relaxed);
    }

    fn down(&self) {
        if self.connected.swap(false, Relaxed) {
            *self
                .down_since
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Instant::now();
        }
    }
}

pub struct KickListener {
    cmd: Option<Sender<Cmd>>,
    thread: Option<JoinHandle<()>>,
    link: Arc<Link>,
}

impl KickListener {
    /// `url` is e.g. `wss://gateway.example:8750/v1/gs` (or `ws://` on loopback);
    /// `server_key` is the tenant's server API key; `tls_pins` are the gateway's pinned TLS
    /// keys (SHA-256 of the SPKI), required for `wss://`.
    pub fn start(url: &str, server_key: &str, tls_pins: &[Pin]) -> (Self, Receiver<GsEvent>) {
        let (url, key, pins) = (url.to_owned(), server_key.to_owned(), tls_pins.to_vec());
        Self::start_with(move |cmd_rx, ev_tx, link| {
            std::thread::Builder::new()
                .name("carthago-gs-kick".into())
                .spawn(move || run(&url, &key, &pins, cmd_rx, ev_tx, &link))
        })
    }

    /// A listener whose thread could not be started (the process is out of threads or
    /// memory) reports [`GsEvent::Disconnected`] once and stays disconnected; it does not
    /// take the game server down.
    fn start_with(
        spawn: impl FnOnce(Receiver<Cmd>, Sender<GsEvent>, Arc<Link>) -> std::io::Result<JoinHandle<()>>,
    ) -> (Self, Receiver<GsEvent>) {
        let (cmd_tx, cmd_rx) = channel();
        let (ev_tx, ev_rx) = channel();
        let link = Link::new();
        match spawn(cmd_rx, ev_tx.clone(), link.clone()) {
            Ok(thread) => (
                Self {
                    cmd: Some(cmd_tx),
                    thread: Some(thread),
                    link,
                },
                ev_rx,
            ),
            Err(e) => {
                let _ = ev_tx.send(GsEvent::Disconnected(format!(
                    "kick listener thread not started: {e}"
                )));
                (
                    Self {
                        cmd: None,
                        thread: None,
                        link,
                    },
                    ev_rx,
                )
            }
        }
    }

    pub fn watch(&self, session_id: &str) {
        if let Some(c) = &self.cmd {
            let _ = c.send(Cmd::Watch(session_id.to_owned()));
        }
    }

    pub fn unwatch(&self, session_id: &str) {
        if let Some(c) = &self.cmd {
            let _ = c.send(Cmd::Unwatch(session_id.to_owned()));
        }
    }

    /// Whether the channel to the gateway is up right now. While it is down this server
    /// receives no kick and no trust change; they arrive when the sessions are watched
    /// again after the reconnect.
    pub fn connected(&self) -> bool {
        self.link.connected.load(Relaxed)
    }

    /// How long the channel has been down: `None` while it is up. A listener that never
    /// connected has been down since it was started.
    pub fn down_for(&self) -> Option<Duration> {
        if self.connected() {
            return None;
        }
        Some(
            self.link
                .down_since
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .elapsed(),
        )
    }
}

impl Drop for KickListener {
    fn drop(&mut self) {
        self.cmd.take();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

pub(crate) fn connect(url: &str, key: &str, pins: &[Pin]) -> Result<WebSocket<Stream>, String> {
    let mut req = url.into_client_request().map_err(|e| e.to_string())?;
    req.headers_mut().insert(
        "Authorization",
        format!("Bearer {key}")
            .parse()
            .map_err(|_| "bad server key")?,
    );
    let ws = carthago_net::connect(req, pins, Duration::from_secs(5)).map_err(|e| e.to_string())?;
    ws.get_ref()
        .set_read_timeout(Some(Duration::from_millis(50)))
        .ok();
    Ok(ws)
}

fn send(ws: &mut WebSocket<Stream>, body: pb::gs_client_msg::Body) -> tungstenite::Result<()> {
    ws.send(WsMessage::Binary(
        pb::GsClientMsg { body: Some(body) }.encode_to_vec().into(),
    ))
}

fn run(url: &str, key: &str, pins: &[Pin], cmd: Receiver<Cmd>, ev: Sender<GsEvent>, link: &Link) {
    let mut watched: HashSet<String> = HashSet::new();
    let mut backoff = Duration::from_millis(250);
    loop {
        let mut ws = match connect(url, key, pins) {
            Ok(ws) => ws,
            Err(e) => {
                let _ = ev.send(GsEvent::Disconnected(e));
                // Keep draining commands so watches made while offline are applied on reconnect.
                let deadline = std::time::Instant::now() + backoff;
                while std::time::Instant::now() < deadline {
                    match cmd.recv_timeout(Duration::from_millis(50)) {
                        Ok(Cmd::Watch(s)) => {
                            watched.insert(s);
                        }
                        Ok(Cmd::Unwatch(s)) => {
                            watched.remove(&s);
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                        Err(_) => return,
                    }
                }
                backoff = (backoff * 2).min(Duration::from_secs(10));
                continue;
            }
        };
        backoff = Duration::from_millis(250);
        link.up();
        let _ = ev.send(GsEvent::Connected);
        let mut ok = watched.iter().all(|s| {
            send(
                &mut ws,
                pb::gs_client_msg::Body::Watch(pb::WatchSession {
                    session_id: s.clone(),
                }),
            )
            .is_ok()
        });
        while ok {
            loop {
                match cmd.try_recv() {
                    Ok(Cmd::Watch(s)) => {
                        ok &= send(
                            &mut ws,
                            pb::gs_client_msg::Body::Watch(pb::WatchSession {
                                session_id: s.clone(),
                            }),
                        )
                        .is_ok();
                        watched.insert(s);
                    }
                    Ok(Cmd::Unwatch(s)) => {
                        ok &= send(
                            &mut ws,
                            pb::gs_client_msg::Body::Unwatch(pb::UnwatchSession {
                                session_id: s.clone(),
                            }),
                        )
                        .is_ok();
                        watched.remove(&s);
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        let _ = ws.close(None);
                        let _ = ws.flush();
                        return;
                    }
                }
            }
            match ws.read() {
                Ok(WsMessage::Binary(b)) => {
                    match pb::GsServerMsg::decode(&b[..]).ok().and_then(|m| m.body) {
                        Some(pb::gs_server_msg::Body::Kick(k)) => {
                            watched.remove(&k.session_id);
                            let _ = ev.send(GsEvent::Kick {
                                session_id: k.session_id,
                                reason: k.reason,
                                player_hash: k.player_hash,
                            });
                        }
                        Some(pb::gs_server_msg::Body::Trust(t)) => {
                            let _ = ev.send(GsEvent::Trust {
                                session_id: t.session_id,
                                player_hash: t.player_hash,
                                trust_level: t.trust_level,
                                attest_flags: t.attest_flags,
                                attested_at_ms: t.attested_at_ms,
                            });
                        }
                        Some(pb::gs_server_msg::Body::WatchAck(a)) => {
                            let _ = ev.send(GsEvent::WatchAck {
                                session_id: a.session_id,
                                known: a.known,
                            });
                        }
                        None => {}
                    }
                }
                Ok(WsMessage::Close(_)) => ok = false,
                Ok(_) => {}
                Err(tungstenite::Error::Io(e))
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(_) => ok = false,
            }
        }
        link.down();
        let _ = ev.send(GsEvent::Disconnected("connection lost".into()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_listener_without_a_thread_reports_it_and_stays_usable() {
        let (listener, events) =
            KickListener::start_with(|_, _, _| Err(std::io::Error::other("no threads left")));
        match events.try_recv() {
            Ok(GsEvent::Disconnected(why)) => assert!(why.contains("no threads left"), "{why}"),
            other => panic!("expected a Disconnected event, got {other:?}"),
        }
        listener.watch("session");
        listener.unwatch("session");
        assert!(!listener.connected());
        assert!(listener.down_for().is_some());
        drop(listener);
        assert!(events.try_recv().is_err());
    }
}

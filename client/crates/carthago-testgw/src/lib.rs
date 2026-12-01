//! A gateway for tests. It speaks the real protocol with the keys of the test (Hello,
//! Challenge, Prove, Session, heartbeats and their acks, tokens a game server can verify)
//! and does what a test tells it: drop the connection, refuse new ones, refuse a player as
//! banned, kick, or renew the token at another trust level. It judges nothing: the Go
//! gateway is the product, and `tools/carthago-sdk-check.sh` runs the same client code
//! against it.

mod gs;

pub use gs::{TestGsGateway, SERVER_KEY};

use std::io::ErrorKind;
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use carthago_crypto::time::format_rfc3339;
use carthago_crypto::token::{sign_token, Claims, TOKEN_ISSUER};
use carthago_crypto::{Channel, SigningKey};
use carthago_proto::v1 as pb;
use ed25519_dalek::{Signer, Verifier};
use prost::Message;
use sha2::{Digest, Sha256};
use tungstenite::{Message as WsMessage, WebSocket};

const IDENTITY_SEED: [u8; 32] = [0x42; 32];
const TOKEN_SEED: [u8; 32] = [0x43; 32];
const TOKEN_TTL_SECS: i64 = 900;

#[derive(Default)]
struct Ctl {
    stop: AtomicBool,
    /// New connections are closed before the WebSocket upgrade.
    refuse: AtomicBool,
    /// Handshakes are answered with a signed ban refusal.
    ban: AtomicBool,
    /// Bumped to make every open session drop its connection without a word.
    drop_epoch: AtomicU64,
    kick: Mutex<Option<String>>,
    /// The trust level and flags of the next renewed token.
    renew: Mutex<Option<(u32, u64)>>,
    trust_level: AtomicU32,
    attest_flags: AtomicU64,
    connections: AtomicU64,
    sessions: AtomicU64,
    heartbeats: AtomicU64,
    players: Mutex<Vec<String>>,
    tickets: Mutex<Vec<String>>,
    resumes: Mutex<Vec<String>>,
    session_ids: Mutex<Vec<String>>,
    conns: Mutex<Vec<TcpStream>>,
}

pub struct TestGateway {
    ctl: Arc<Ctl>,
    port: u16,
    accept: Option<JoinHandle<()>>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// 32 bytes that differ per call. Good enough to key a test session, nothing more.
fn test_random(n: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"carthago-testgw");
    h.update(n.to_le_bytes());
    h.update(now_ms().to_le_bytes());
    h.update(std::process::id().to_le_bytes());
    h.update(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos())
            .to_le_bytes(),
    );
    h.finalize().into()
}

impl TestGateway {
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
                        let n = c.connections.fetch_add(1, Relaxed);
                        if c.refuse.load(Relaxed) {
                            let _ = conn.shutdown(Shutdown::Both);
                            continue;
                        }
                        if let Ok(clone) = conn.try_clone() {
                            c.conns.lock().unwrap().push(clone);
                        }
                        let c = c.clone();
                        std::thread::spawn(move || {
                            let _ = session(&c, conn, n);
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

    pub fn url(&self) -> String {
        format!("ws://127.0.0.1:{}/v1/client", self.port)
    }

    pub fn identity(&self) -> carthago_crypto::VerifyingKey {
        SigningKey::from_bytes(&IDENTITY_SEED).verifying_key()
    }

    pub fn identity_hex(&self) -> String {
        hex::encode(self.identity().as_bytes())
    }

    /// What the real gateway writes as `public-keys.json`.
    pub fn public_keys_json(&self) -> String {
        public_keys_json()
    }

    /// Sessions get this trust level and these flags from now on.
    pub fn set_session_trust(&self, level: u32, flags: u64) {
        self.ctl.trust_level.store(level, Relaxed);
        self.ctl.attest_flags.store(flags, Relaxed);
    }

    /// Every open connection is cut, as a network that fails does it.
    pub fn drop_connections(&self) {
        self.ctl.drop_epoch.fetch_add(1, Relaxed);
        for c in self.ctl.conns.lock().unwrap().drain(..) {
            let _ = c.shutdown(Shutdown::Both);
        }
    }

    /// While set, new connections are closed at once (a gateway that is down).
    pub fn refuse(&self, on: bool) {
        self.ctl.refuse.store(on, Relaxed);
    }

    /// While set, a handshake is answered with a signed ban refusal.
    pub fn ban(&self, on: bool) {
        self.ctl.ban.store(on, Relaxed);
    }

    /// The open session is told it was kicked, with the next message.
    pub fn kick(&self, reason: &str) {
        *self.ctl.kick.lock().unwrap() = Some(reason.to_owned());
    }

    /// The next heartbeat ack renews the token at this trust level and these flags.
    pub fn renew_token(&self, level: u32, flags: u64) {
        *self.ctl.renew.lock().unwrap() = Some((level, flags));
    }

    pub fn connections(&self) -> u64 {
        self.ctl.connections.load(Relaxed)
    }

    /// Handshakes that ended with a session.
    pub fn sessions(&self) -> u64 {
        self.ctl.sessions.load(Relaxed)
    }

    pub fn heartbeats(&self) -> u64 {
        self.ctl.heartbeats.load(Relaxed)
    }

    /// The player of each session, in the order the sessions were opened.
    pub fn players(&self) -> Vec<String> {
        self.ctl.players.lock().unwrap().clone()
    }

    /// The `player_ticket` sent on each opened session.
    pub fn tickets(&self) -> Vec<String> {
        self.ctl.tickets.lock().unwrap().clone()
    }

    /// The `resume_token` sent on each opened session.
    pub fn resumes(&self) -> Vec<String> {
        self.ctl.resumes.lock().unwrap().clone()
    }

    /// The hex id of each session, in the order the sessions were opened.
    pub fn session_ids(&self) -> Vec<String> {
        self.ctl.session_ids.lock().unwrap().clone()
    }
}

impl Drop for TestGateway {
    fn drop(&mut self) {
        self.ctl.stop.store(true, Relaxed);
        self.drop_connections();
        if let Some(t) = self.accept.take() {
            let _ = t.join();
        }
    }
}

/// A session token as this gateway signs it, for a test that needs one without a client:
/// valid from `now_unix + iat_offset_secs` for 15 minutes.
pub fn mint_token(
    tenant: &str,
    player: &str,
    session_id_hex: &str,
    level: u32,
    flags: u64,
    iat_offset_secs: i64,
) -> String {
    let now = (now_ms() / 1000) as i64 + iat_offset_secs;
    sign_token(
        &SigningKey::from_bytes(&TOKEN_SEED),
        &Claims {
            iss: TOKEN_ISSUER.into(),
            tenant: tenant.into(),
            player_hash: player.into(),
            device_id: "00".repeat(16),
            session_id: session_id_hex.into(),
            iat: format_rfc3339(now),
            exp: format_rfc3339(now + TOKEN_TTL_SECS),
            trust_level: level,
            attest_flags: flags,
            attested_at: String::new(),
            player_bound: true,
        },
    )
}

/// What the real gateway writes as `public-keys.json`, for the keys of this crate.
pub fn public_keys_json() -> String {
    let id = SigningKey::from_bytes(&IDENTITY_SEED).verifying_key();
    let tk = SigningKey::from_bytes(&TOKEN_SEED).verifying_key();
    format!(
        r#"{{"server_identity":{{"kid":"{}","public_key":"{}"}},"token_keys":[{{"kid":"{}","public_key":"{}"}}]}}"#,
        carthago_crypto::key_id(&id),
        hex::encode(id.as_bytes()),
        carthago_crypto::key_id(&tk),
        hex::encode(tk.as_bytes())
    )
}

fn token(
    session_id: &[u8],
    tenant: &str,
    player: &str,
    device_id: &str,
    level: u32,
    flags: u64,
) -> String {
    let now = (now_ms() / 1000) as i64;
    sign_token(
        &SigningKey::from_bytes(&TOKEN_SEED),
        &Claims {
            iss: TOKEN_ISSUER.into(),
            tenant: tenant.into(),
            player_hash: player.into(),
            device_id: device_id.into(),
            session_id: hex::encode(session_id),
            iat: format_rfc3339(now),
            exp: format_rfc3339(now + TOKEN_TTL_SECS),
            trust_level: level,
            attest_flags: flags,
            attested_at: String::new(),
            player_bound: true,
        },
    )
}

fn send(
    ws: &mut WebSocket<TcpStream>,
    chan: &mut Channel,
    body: pb::server_msg::Body,
) -> Result<(), String> {
    let m = pb::ServerMsg {
        seq: chan.next_send_seq(),
        session_id: chan.session_id().to_vec(),
        server_ts_ms: now_ms(),
        body: Some(body),
    };
    let frame = chan.seal_next(&m.encode_to_vec());
    ws.send(WsMessage::Binary(frame.into()))
        .map_err(|e| e.to_string())
}

fn read_binary(ws: &mut WebSocket<TcpStream>, ctl: &Ctl, epoch: u64) -> Result<Vec<u8>, String> {
    loop {
        if ctl.stop.load(Relaxed) || ctl.drop_epoch.load(Relaxed) != epoch {
            return Err("dropped".into());
        }
        match ws.read() {
            Ok(WsMessage::Binary(b)) => return Ok(b.to_vec()),
            Ok(WsMessage::Close(_)) => return Err("closed".into()),
            Ok(_) => {}
            Err(tungstenite::Error::Io(e))
                if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
            {
                return Err("timeout".into())
            }
            Err(e) => return Err(e.to_string()),
        }
    }
}

fn session(ctl: &Ctl, conn: TcpStream, n: u64) -> Result<(), String> {
    conn.set_nonblocking(false).map_err(|e| e.to_string())?;
    conn.set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    let epoch = ctl.drop_epoch.load(Relaxed);
    let mut ws = tungstenite::accept(conn).map_err(|e| e.to_string())?;
    let identity = SigningKey::from_bytes(&IDENTITY_SEED);

    let hello_frame = read_binary(&mut ws, ctl, epoch)?;
    if hello_frame.first() != Some(&carthago_crypto::FRAME_HELLO) {
        return Err("expected Hello".into());
    }
    let hello_bytes = &hello_frame[1..];
    let hello = pb::Hello::decode(hello_bytes).map_err(|e| e.to_string())?;
    let client_eph: [u8; 32] = hello
        .client_eph_pub
        .as_slice()
        .try_into()
        .map_err(|_| "client_eph_pub length")?;
    let device = hello.device_key.clone().ok_or("no device key")?;

    let eph = test_random(n);
    let session_id = test_random(n ^ 0x5eed)[..carthago_crypto::SESSION_ID_LEN].to_vec();
    let body = pb::ChallengeBody {
        server_nonce: test_random(n ^ 0xa11ce).to_vec(),
        server_eph_pub: carthago_crypto::x25519_public(&eph).to_vec(),
        session_id: session_id.clone(),
        server_ts_ms: now_ms(),
        attest: None,
        heartbeat_interval_ms: 500,
        heartbeat_timeout_ms: 5000,
    }
    .encode_to_vec();
    let th = carthago_crypto::transcript_hash(hello_bytes, &body);
    let challenge = pb::Challenge {
        server_sig: identity
            .sign(&carthago_crypto::challenge_sig_input(&th))
            .to_bytes()
            .to_vec(),
        server_key_id: carthago_crypto::key_id(&identity.verifying_key()),
        body,
    };
    let mut frame = vec![carthago_crypto::FRAME_CHALLENGE];
    frame.extend_from_slice(&challenge.encode_to_vec());
    ws.send(WsMessage::Binary(frame.into()))
        .map_err(|e| e.to_string())?;

    let shared = carthago_crypto::x25519(&eph, &client_eph).map_err(|e| e.to_string())?;
    let keys = carthago_crypto::derive_keys(&shared, &th);
    let mut chan = Channel::server(&keys, &session_id);

    let prove_frame = read_binary(&mut ws, ctl, epoch)?;
    let (seq, pt) = chan.open_next(&prove_frame).map_err(|e| e.to_string())?;
    let msg = pb::ClientMsg::decode(pt.as_slice()).map_err(|e| e.to_string())?;
    if msg.seq != seq || msg.session_id != session_id {
        return Err("Prove does not match its frame".into());
    }
    let Some(pb::client_msg::Body::Prove(prove)) = msg.body else {
        return Err("expected Prove".into());
    };
    // The software key only: this gateway asks for no TPM evidence.
    if device.alg == pb::DeviceKeyAlg::Ed25519Software as i32 {
        let key = carthago_crypto::VerifyingKey::from_bytes(
            device
                .public_key
                .as_slice()
                .try_into()
                .map_err(|_| "device key length")?,
        )
        .map_err(|e| e.to_string())?;
        let sig =
            ed25519_dalek::Signature::from_slice(&prove.device_sig).map_err(|e| e.to_string())?;
        key.verify(&carthago_crypto::prove_digest(&th), &sig)
            .map_err(|_| "the device key did not sign this handshake")?;
    }

    if ctl.ban.load(Relaxed) {
        let body = pb::BanRefusalBody {
            session_id: session_id.clone(),
            tenant_id: hello.tenant_id.clone(),
            player_id_hash: hello.player_id_hash.clone(),
            issued_at_ms: now_ms(),
            ban_ref: "CW-TEST-0001".into(),
        }
        .encode_to_vec();
        let refusal = pb::BanRefusal {
            server_sig: identity
                .sign(&carthago_crypto::ban_sig_input(&body))
                .to_bytes()
                .to_vec(),
            server_key_id: carthago_crypto::key_id(&identity.verifying_key()),
            body,
        };
        send(&mut ws, &mut chan, pb::server_msg::Body::Banned(refusal))?;
        let _ = ws.close(None);
        let _ = ws.flush();
        return Ok(());
    }

    let device_id = carthago_crypto::device_id(device.alg as u8, &device.public_key);
    let (mut level, mut flags) = (
        ctl.trust_level.load(Relaxed),
        ctl.attest_flags.load(Relaxed),
    );
    let tok = |level, flags| {
        token(
            &session_id,
            &hello.tenant_id,
            &hello.player_id_hash,
            &device_id,
            level,
            flags,
        )
    };
    send(
        &mut ws,
        &mut chan,
        pb::server_msg::Body::Session(pb::Session {
            session_token: tok(level, flags),
            trust_level: level,
            attest_flags: flags,
            expires_at_ms: now_ms() + TOKEN_TTL_SECS as u64 * 1000,
            notes: Vec::new(),
            player_bound: true,
        }),
    )?;
    ctl.players
        .lock()
        .unwrap()
        .push(hello.player_id_hash.clone());
    ctl.tickets
        .lock()
        .unwrap()
        .push(hello.player_ticket.clone());
    ctl.resumes.lock().unwrap().push(hello.resume_token.clone());
    ctl.session_ids
        .lock()
        .unwrap()
        .push(hex::encode(&session_id));
    ctl.sessions.fetch_add(1, Relaxed);

    ws.get_ref()
        .set_read_timeout(Some(Duration::from_millis(10)))
        .map_err(|e| e.to_string())?;
    loop {
        if let Some(reason) = ctl.kick.lock().unwrap().take() {
            send(
                &mut ws,
                &mut chan,
                pb::server_msg::Body::Kicked(pb::Kicked { reason }),
            )?;
            let _ = ws.close(None);
            let _ = ws.flush();
            return Ok(());
        }
        let frame = match read_binary(&mut ws, ctl, epoch) {
            Ok(f) => f,
            Err(e) if e == "timeout" => continue,
            Err(e) => {
                let _ = ws.get_ref().shutdown(Shutdown::Both);
                return Err(e);
            }
        };
        let (seq, pt) = chan.open_next(&frame).map_err(|e| e.to_string())?;
        let msg = pb::ClientMsg::decode(pt.as_slice()).map_err(|e| e.to_string())?;
        if msg.seq != seq || msg.session_id != session_id {
            return Err("message does not match its frame".into());
        }
        if let Some(pb::client_msg::Body::Heartbeat(_)) = msg.body {
            ctl.heartbeats.fetch_add(1, Relaxed);
            let mut ack = pb::HeartbeatAck::default();
            if let Some((l, f)) = ctl.renew.lock().unwrap().take() {
                (level, flags) = (l, f);
                ack.renewed_token = tok(level, flags);
                ack.renewed_expires_at_ms = now_ms() + TOKEN_TTL_SECS as u64 * 1000;
            }
            send(&mut ws, &mut chan, pb::server_msg::Body::HeartbeatAck(ack))?;
        }
    }
}

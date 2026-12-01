//! Client side of the Hello/Challenge/Prove handshake and the sealed session channel.

use std::net::TcpStream;
use std::time::Duration;

use carthago_crypto::{Channel, VerifyingKey};
use carthago_net::{Pin, Stream};
use carthago_proto::v1 as pb;
use ed25519_dalek::Verifier;
use prost::Message;
use tungstenite::{Message as WsMessage, WebSocket};

use crate::device::DeviceIdentity;

pub const SDK_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("connect: {0}")]
    Connect(String),
    #[error("transport: {0}")]
    Transport(String),
    #[error("server identity check failed: {0}")]
    ServerIdentity(&'static str),
    #[error("protocol: {0}")]
    Protocol(String),
    #[error("rejected by gateway: {code}: {message}")]
    Rejected { code: String, message: String },
    #[error("device key: {0}")]
    Device(String),
    /// The account or this device's key is banned. The refusal is verified.
    #[error("banned (reference {})", .0.reference)]
    Banned(crate::ban::BanRefusal),
}

pub struct Params {
    pub gateway_url: String,
    pub tenant_id: String,
    pub build_id: String,
    pub player_id_hash: String,
    /// Studio-issued single-use player ticket binding this handshake to `player_id_hash`.
    pub player_ticket: String,
    /// Token of this device's earlier bound session, used when reconnecting without a new ticket.
    pub resume_token: String,
    /// Pinned server identity keys (current, plus optional backup keys for rotation).
    pub server_identities: Vec<VerifyingKey>,
    /// Pinned gateway TLS keys (SHA-256 of the SPKI), current plus backup; required for wss://.
    pub tls_pins: Vec<Pin>,
}

pub struct Established {
    pub ws: WebSocket<Stream>,
    pub chan: Channel,
    pub session: pb::Session,
    /// The pinned server identity key that signed this session's Challenge (used to verify
    /// notices for this session).
    pub server_identity: VerifyingKey,
    /// The gateway's timestamp on the Session message: the first heartbeat echoes it.
    pub server_ts_ms: u64,
    pub heartbeat_interval: Duration,
    pub heartbeat_timeout: Duration,
    /// Timings for the log: handshake total and the TPM evidence part.
    pub handshake_ms: u128,
    pub tpm_ms: u128,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn connect(
    url: &str,
    pins: &[Pin],
    on_tcp: &dyn Fn(&TcpStream),
) -> Result<WebSocket<Stream>, SessionError> {
    carthago_net::connect_observed(url, pins, Duration::from_secs(5), on_tcp)
        .map_err(|e| SessionError::Connect(e.to_string()))
}

fn read_binary(ws: &mut WebSocket<Stream>) -> Result<Vec<u8>, SessionError> {
    loop {
        match ws.read() {
            Ok(WsMessage::Binary(b)) => return Ok(b.to_vec()),
            Ok(WsMessage::Close(f)) => {
                return Err(SessionError::Transport(format!(
                    "closed by gateway: {}",
                    f.map(|f| f.reason.to_string()).unwrap_or_default()
                )))
            }
            Ok(_) => continue,
            Err(e) => return Err(SessionError::Transport(e.to_string())),
        }
    }
}

fn send_sealed(
    ws: &mut WebSocket<Stream>,
    chan: &mut Channel,
    mut m: pb::ClientMsg,
) -> Result<(), SessionError> {
    m.seq = chan.next_send_seq();
    m.session_id = chan.session_id().to_vec();
    m.client_ts_ms = now_ms();
    let frame = chan.seal_next(&m.encode_to_vec());
    ws.send(WsMessage::Binary(frame.into()))
        .map_err(|e| SessionError::Transport(e.to_string()))
}

/// Opens and decodes one sealed server frame, checking the inner seq and session id.
pub fn open_server_msg(chan: &mut Channel, frame: &[u8]) -> Result<pb::ServerMsg, SessionError> {
    let (seq, pt) = chan
        .open_next(frame)
        .map_err(|e| SessionError::Protocol(e.to_string()))?;
    let m = pb::ServerMsg::decode(pt.as_slice())
        .map_err(|e| SessionError::Protocol(format!("decode ServerMsg: {e}")))?;
    if m.seq != seq || m.session_id != chan.session_id() {
        return Err(SessionError::Protocol(
            "ServerMsg seq/session_id do not match the frame".into(),
        ));
    }
    Ok(m)
}

pub fn send_heartbeat(
    ws: &mut WebSocket<Stream>,
    chan: &mut Channel,
    hb: pb::Heartbeat,
) -> Result<(), SessionError> {
    send_sealed(
        ws,
        chan,
        pb::ClientMsg {
            body: Some(pb::client_msg::Body::Heartbeat(hb)),
            ..Default::default()
        },
    )
}

/// `on_tcp` receives the connection's socket before any byte is exchanged, so the caller can
/// shut it down from another thread to end a handshake that is waiting on the gateway.
pub fn handshake(
    p: &Params,
    device: &DeviceIdentity,
    log: &dyn Fn(u8, &str),
    on_tcp: &dyn Fn(&TcpStream),
) -> Result<Established, SessionError> {
    let t0 = std::time::Instant::now();
    let mut ws = connect(&p.gateway_url, &p.tls_pins, on_tcp)?;

    let mut eph = [0u8; 32];
    crate::device::getrandom(&mut eph).map_err(SessionError::Device)?;
    #[cfg(windows)]
    let (elevated, dma_protection) = (
        carthago_attest::current_token()
            .map(|t| t.elevated)
            .unwrap_or(false),
        match carthago_attest::dma_protection() {
            carthago_attest::DmaProtection::Enabled => pb::DmaProtectionStatus::On as i32,
            carthago_attest::DmaProtection::Disabled => pb::DmaProtectionStatus::Off as i32,
            carthago_attest::DmaProtection::Unavailable => {
                pb::DmaProtectionStatus::Unavailable as i32
            }
        },
    );
    #[cfg(not(windows))]
    let (elevated, dma_protection) = (false, pb::DmaProtectionStatus::Unavailable as i32);
    let hello = pb::Hello {
        protocol_version: carthago_crypto::PROTOCOL_VERSION,
        sdk_version: SDK_VERSION.into(),
        tenant_id: p.tenant_id.clone(),
        build_id: p.build_id.clone(),
        client_eph_pub: carthago_crypto::x25519_public(&eph).to_vec(),
        device_key: Some(device.device_key()),
        player_id_hash: p.player_id_hash.clone(),
        env: Some(pb::EnvReport {
            os_build: crate::os_build(),
            elevated,
            tpm_present: device.is_tpm(),
            tpm_manufacturer: device.tpm_manufacturer(),
            dma_protection,
        }),
        tpm_enrollment: device.enrollment(),
        tpm_attestation_available: device.is_tpm(),
        client_ts_ms: now_ms(),
        player_ticket: p.player_ticket.clone(),
        resume_token: p.resume_token.clone(),
    }
    .encode_to_vec();
    let mut frame = vec![carthago_crypto::FRAME_HELLO];
    frame.extend_from_slice(&hello);
    ws.send(WsMessage::Binary(frame.into()))
        .map_err(|e| SessionError::Transport(e.to_string()))?;

    let ch = read_binary(&mut ws)?;
    if ch.first() != Some(&carthago_crypto::FRAME_CHALLENGE) {
        return Err(SessionError::Protocol("expected Challenge".into()));
    }
    let ch = pb::Challenge::decode(&ch[1..])
        .map_err(|e| SessionError::Protocol(format!("decode Challenge: {e}")))?;
    let matched_identity = p
        .server_identities
        .iter()
        .copied()
        .find(|k| ch.server_key_id == carthago_crypto::key_id(k))
        .ok_or(SessionError::ServerIdentity(
            "Challenge signed by an unpinned key id",
        ))?;
    let th = carthago_crypto::transcript_hash(&hello, &ch.body);
    let sig = ed25519_dalek::Signature::from_slice(&ch.server_sig)
        .map_err(|_| SessionError::ServerIdentity("bad signature encoding"))?;
    matched_identity
        .verify(&carthago_crypto::challenge_sig_input(&th), &sig)
        .map_err(|_| {
            SessionError::ServerIdentity("Challenge signature does not verify under the pinned key")
        })?;
    let body = pb::ChallengeBody::decode(ch.body.as_slice())
        .map_err(|e| SessionError::Protocol(format!("decode ChallengeBody: {e}")))?;
    let server_eph: [u8; 32] = body
        .server_eph_pub
        .as_slice()
        .try_into()
        .map_err(|_| SessionError::Protocol("server_eph_pub length".into()))?;
    if body.session_id.len() != carthago_crypto::SESSION_ID_LEN {
        return Err(SessionError::Protocol("session_id length".into()));
    }
    let shared = carthago_crypto::x25519(&eph, &server_eph)
        .map_err(|e| SessionError::Protocol(e.to_string()))?;
    let keys = carthago_crypto::derive_keys(&shared, &th);
    let mut chan = Channel::client(&keys, &body.session_id);

    let t_tpm = std::time::Instant::now();
    let attestation = body
        .attest
        .as_ref()
        .and_then(|req| device.evidence(req, &carthago_crypto::quote_nonce(&th)));
    if let Some(e) = attestation.as_ref().filter(|e| !e.error.is_empty()) {
        log(2, &format!("TPM evidence incomplete: {}", e.error));
    }
    let device_sig = device
        .sign_prove(&carthago_crypto::prove_digest(&th))
        .map_err(SessionError::Device)?;
    let tpm_ms = t_tpm.elapsed().as_millis();
    // Windows' signed driver list, when this Windows has one. Without it the session is
    // opened all the same.
    #[cfg(windows)]
    let driver_list = {
        let list = carthago_attest::driver_list(&carthago_crypto::driver_list_nonce(&th));
        log(1, &format!("driver list: {}", list.describe()));
        Some(driver_list_message(list))
    };
    // No such interface off Windows: said as plainly as on a Windows that lacks it.
    #[cfg(not(windows))]
    let driver_list = Some(pb::DriverList {
        package: Vec::new(),
        unavailable: pb::DriverListUnavailable::NoInterface as i32,
        win32_error: 0,
    });
    send_sealed(
        &mut ws,
        &mut chan,
        pb::ClientMsg {
            body: Some(pb::client_msg::Body::Prove(pb::Prove {
                device_sig,
                attestation,
                driver_list,
            })),
            ..Default::default()
        },
    )?;

    let reply = read_binary(&mut ws)?;
    let reply = open_server_msg(&mut chan, &reply)?;
    let server_ts_ms = reply.server_ts_ms;
    match reply.body {
        Some(pb::server_msg::Body::Session(session)) => Ok(Established {
            ws,
            chan,
            session,
            server_identity: matched_identity,
            server_ts_ms,
            heartbeat_interval: Duration::from_millis(body.heartbeat_interval_ms.max(500) as u64),
            heartbeat_timeout: Duration::from_millis(body.heartbeat_timeout_ms as u64),
            handshake_ms: t0.elapsed().as_millis(),
            tpm_ms,
        }),
        Some(pb::server_msg::Body::Error(e)) => Err(SessionError::Rejected {
            code: e.code,
            message: e.message,
        }),
        // Only a refusal signed for this handshake counts: anything else is a failed
        // handshake, so nobody on the path can show a player a ban that does not exist.
        Some(pb::server_msg::Body::Banned(b)) => match crate::ban::BanRefusal::verify_for_session(
            &matched_identity,
            &b,
            &body.session_id,
        ) {
            Ok(refusal) => Err(SessionError::Banned(refusal)),
            Err(e) => Err(SessionError::Protocol(format!("ban refusal: {e}"))),
        },
        _ => Err(SessionError::Protocol("expected Session".into())),
    }
}

/// The driver list as Prove carries it: the package, or why there is none.
#[cfg(windows)]
pub fn driver_list_message(list: carthago_attest::DriverList) -> pb::DriverList {
    use carthago_attest::DriverList as L;
    use pb::DriverListUnavailable as U;
    let (package, unavailable, win32_error) = match list {
        L::Package(p) => (p, U::Unspecified, 0),
        L::NoInterface => (Vec::new(), U::NoInterface, 0),
        L::HvciOff(e) => (Vec::new(), U::HvciOff, e),
        L::VbsOff(e) => (Vec::new(), U::VbsOff, e),
        L::Failed(e) => (Vec::new(), U::Failed, e),
    };
    pb::DriverList {
        package,
        unavailable: unavailable as i32,
        win32_error,
    }
}

/// True for the read-timeout errors that just mean "no frame yet".
pub fn is_timeout(e: &tungstenite::Error) -> bool {
    carthago_net::is_timeout(e)
}

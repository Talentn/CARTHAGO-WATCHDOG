//! Studio-signed player tickets (mirrors `backend/internal/protocol/ticket.go`).
//!
//! Format: `cwt1.<base64url(JSON)>.<base64url(HMAC-SHA256)>` where the MAC is over
//! `"cwt1.<base64url(JSON)>"` under `ticket_key(server_key) = HMAC-SHA256(server_key,
//! "carthago/v1/player-ticket")`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::time::format_rfc3339;

type HmacSha256 = Hmac<Sha256>;

const TICKET_PREFIX: &str = "cwt1.";
const DST_TICKET_KEY: &[u8] = b"carthago/v1/player-ticket";

pub const MAX_TICKET_LEN: usize = 1024;
pub const MAX_TICKET_TTL_SECS: i64 = 15 * 60;
pub const DEFAULT_TICKET_TTL_SECS: i64 = 5 * 60;
const MIN_TICKET_NONCE: usize = 16;
const MAX_TICKET_NONCE: usize = 64;

/// Prefix of the player name assigned to an unbound session (`unbound:<device_id>`).
/// Real accounts and tickets may not start with it.
pub const UNBOUND_PLAYER_PREFIX: &str = "unbound:";

pub fn unbound_player(device_id: &str) -> String {
    format!("{UNBOUND_PLAYER_PREFIX}{device_id}")
}

/// Field order is part of `proto/testvectors/ticket.json`; keep in sync with Go `Ticket`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ticket {
    pub tenant: String,
    pub player_hash: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub device_id: String,
    pub iat: i64,
    pub exp: i64,
    pub nonce: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TicketError {
    #[error("malformed ticket: {0}")]
    Malformed(&'static str),
    #[error("ticket MAC invalid")]
    BadMac,
    #[error("ticket expired at {0}")]
    Expired(String),
    #[error("ticket not valid until {0}")]
    NotYetValid(String),
    #[error("ticket lifetime invalid: {0}")]
    Lifetime(&'static str),
}

impl TicketError {
    /// Error class names used in `proto/testvectors/ticket.json`.
    pub fn class(&self) -> &'static str {
        match self {
            Self::Malformed(_) => "malformed",
            Self::BadMac => "bad_mac",
            Self::Expired(_) => "expired",
            Self::NotYetValid(_) => "not_yet_valid",
            Self::Lifetime(_) => "lifetime",
        }
    }
}

/// Derives a studio's 32-byte ticket key from its server key.
pub fn ticket_key(server_key: &str) -> [u8; 32] {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(server_key.as_bytes())
        .expect("HMAC accepts any key size");
    mac.update(DST_TICKET_KEY);
    mac.finalize().into_bytes().into()
}

fn ticket_mac(key: &[u8; 32], signed: &str) -> [u8; 32] {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key).expect("HMAC accepts 32-byte key");
    mac.update(signed.as_bytes());
    mac.finalize().into_bytes().into()
}

fn check_ticket(t: &Ticket) -> Result<(), TicketError> {
    if t.tenant.is_empty() || t.player_hash.is_empty() {
        return Err(TicketError::Malformed("no tenant or no player"));
    }
    if t.player_hash.starts_with(UNBOUND_PLAYER_PREFIX) {
        return Err(TicketError::Malformed("reserved player prefix"));
    }
    if t.nonce.len() < MIN_TICKET_NONCE || t.nonce.len() > MAX_TICKET_NONCE {
        return Err(TicketError::Malformed("nonce length"));
    }
    if t.exp <= t.iat {
        return Err(TicketError::Lifetime("exp not after iat"));
    }
    if t.exp - t.iat > MAX_TICKET_TTL_SECS {
        return Err(TicketError::Lifetime("exceeds max lifetime"));
    }
    Ok(())
}

/// Builds a ticket with a fresh 128-bit random nonce valid from `now_unix` for `ttl_secs`.
pub fn new_ticket(
    tenant: impl Into<String>,
    player_hash: impl Into<String>,
    device_id: impl Into<String>,
    now_unix: i64,
    ttl_secs: i64,
) -> Result<Ticket, TicketError> {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw).map_err(|_| TicketError::Malformed("rng unavailable"))?;
    let t = Ticket {
        tenant: tenant.into(),
        player_hash: player_hash.into(),
        device_id: device_id.into(),
        iat: now_unix,
        exp: now_unix.saturating_add(ttl_secs),
        nonce: URL_SAFE_NO_PAD.encode(raw),
    };
    check_ticket(&t)?;
    Ok(t)
}

/// Serializes and authenticates a player ticket under `key`.
pub fn issue_ticket(key: &[u8; 32], t: &Ticket) -> Result<String, TicketError> {
    check_ticket(t)?;
    let body = serde_json::to_vec(t).map_err(|_| TicketError::Malformed("encode json"))?;
    let signed = format!("{TICKET_PREFIX}{}", URL_SAFE_NO_PAD.encode(body));
    let mac = ticket_mac(key, &signed);
    let text = format!("{signed}.{}", URL_SAFE_NO_PAD.encode(mac));
    if text.len() > MAX_TICKET_LEN {
        return Err(TicketError::Malformed("ticket too long"));
    }
    Ok(text)
}

/// Checks a ticket's form, MAC against any key in `keys`, and validity window.
pub fn verify_ticket(
    keys: &[[u8; 32]],
    text: &str,
    now_unix: i64,
    leeway_secs: i64,
) -> Result<Ticket, TicketError> {
    if text.len() > MAX_TICKET_LEN || !text.starts_with(TICKET_PREFIX) {
        return Err(TicketError::Malformed("prefix or length"));
    }
    let dot = text
        .rfind('.')
        .ok_or(TicketError::Malformed("missing separator"))?;
    if dot < TICKET_PREFIX.len() || text[TICKET_PREFIX.len()..dot].contains('.') {
        return Err(TicketError::Malformed("unexpected dot"));
    }
    let signed = &text[..dot];
    let mac_b64 = &text[dot + 1..];
    let mac = URL_SAFE_NO_PAD
        .decode(mac_b64)
        .map_err(|_| TicketError::Malformed("mac base64"))?;
    if mac.len() != 32 {
        return Err(TicketError::Malformed("mac length"));
    }
    let body = URL_SAFE_NO_PAD
        .decode(&signed[TICKET_PREFIX.len()..])
        .map_err(|_| TicketError::Malformed("body base64"))?;

    // Check every key in constant time so timing does not leak which key matched.
    let mut matched = 0u8;
    for k in keys {
        let want = ticket_mac(k, signed);
        let mut diff = 0u8;
        for (a, b) in want.iter().zip(mac.iter()) {
            diff |= a ^ b;
        }
        matched |= u8::from(diff == 0);
    }
    if matched == 0 {
        return Err(TicketError::BadMac);
    }
    let t: Ticket =
        serde_json::from_slice(&body).map_err(|_| TicketError::Malformed("body json"))?;
    check_ticket(&t)?;
    if now_unix >= t.exp.saturating_add(leeway_secs) {
        return Err(TicketError::Expired(format_rfc3339(t.exp)));
    }
    if now_unix.saturating_add(leeway_secs) < t.iat {
        return Err(TicketError::NotYetValid(format_rfc3339(t.iat)));
    }
    Ok(t)
}

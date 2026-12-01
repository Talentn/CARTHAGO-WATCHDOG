//! C ABI of the game-server SDK. The header is `sdk/native/include/carthago_gameserver.h`;
//! this file and the header must change together (`tests/abi-check` compares them).
//!
//! A dedicated server written in C or C++ (an Unreal or a custom engine server), or in C#
//! through P/Invoke (a Unity headless server), gets the same things the Rust crate
//! `carthago-server` gives: the offline token check bound to the account, the kick and trust
//! channel, the fail-closed admission option, and the gameplay telemetry recorder.
//!
//! Every call returns at once: the network runs on the SDK's own threads. No panic crosses
//! the boundary. A handle may be used from any thread; calls on one match must not overlap.

use std::collections::{HashMap, VecDeque};
use std::ffi::{c_char, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use carthago_crypto::time::parse_rfc3339;
use carthago_server::{
    pb, Admission, AdmitError, GameplayStream, GsEvent, IngestEvent, KickListener, MatchRecorder,
    PublicKeys, TicketIssuer, TokenError, Verifier, VerifyError,
};

pub const CARTHAGO_GS_ABI_VERSION: u32 = 1;

pub const CARTHAGO_GS_OK: i32 = 0;
pub const CARTHAGO_GS_ERR_INVALID_ARGUMENT: i32 = -1;
pub const CARTHAGO_GS_ERR_BAD_KEYS: i32 = -2;
pub const CARTHAGO_GS_ERR_NOT_CONFIGURED: i32 = -3;
pub const CARTHAGO_GS_ERR_QUEUE_FULL: i32 = -4;
pub const CARTHAGO_GS_ERR_INTERNAL: i32 = -5;
pub const CARTHAGO_GS_ERR_BUFFER_TOO_SMALL: i32 = -6;
pub const CARTHAGO_GS_REJECT_MALFORMED: i32 = -10;
pub const CARTHAGO_GS_REJECT_UNKNOWN_KEY: i32 = -11;
pub const CARTHAGO_GS_REJECT_BAD_SIGNATURE: i32 = -12;
pub const CARTHAGO_GS_REJECT_EXPIRED: i32 = -13;
pub const CARTHAGO_GS_REJECT_NOT_YET_VALID: i32 = -14;
pub const CARTHAGO_GS_REJECT_WRONG_ISSUER: i32 = -15;
pub const CARTHAGO_GS_REJECT_WRONG_TENANT: i32 = -16;
pub const CARTHAGO_GS_REJECT_WRONG_PLAYER: i32 = -17;
pub const CARTHAGO_GS_REJECT_TRUST_TOO_LOW: i32 = -18;
pub const CARTHAGO_GS_REJECT_ATTESTATION_TOO_OLD: i32 = -19;
pub const CARTHAGO_GS_REJECT_ATTESTATION_UNDATED: i32 = -20;
pub const CARTHAGO_GS_REJECT_GATEWAY_UNREACHABLE: i32 = -21;

pub const CARTHAGO_GS_EVENT_KICK: u32 = 1;
pub const CARTHAGO_GS_EVENT_TRUST: u32 = 2;
pub const CARTHAGO_GS_EVENT_LINK_UP: u32 = 3;
pub const CARTHAGO_GS_EVENT_LINK_DOWN: u32 = 4;
pub const CARTHAGO_GS_EVENT_SESSION_UNKNOWN: u32 = 5;
pub const CARTHAGO_GS_EVENT_BATCH_REFUSED: u32 = 6;
pub const CARTHAGO_GS_EVENT_BATCH_WARNING: u32 = 7;

pub const CARTHAGO_GS_SESSION_ID_LEN: usize = 40;
pub const CARTHAGO_GS_PLAYER_LEN: usize = 136;
pub const CARTHAGO_GS_TEXT_LEN: usize = 128;
pub const CARTHAGO_GS_DECOY_AIM_TRACK: u32 = 1;
pub const CARTHAGO_GS_DECOY_AIM_SNAP: u32 = 2;
pub const CARTHAGO_GS_DECOY_FIRE: u32 = 3;

const MAX_URL: usize = 2048;
const MAX_ID: usize = 128;
const MAX_KEYS_JSON: usize = 64 * 1024;
const MAX_TOKEN: usize = 8192;
/// Batches kept by a match while the stream's own queue is full.
const MAX_HELD_BATCHES: usize = 32;
/// Events kept for `carthago_gs_poll_event`; the oldest is dropped past this.
const MAX_EVENTS: usize = 4096;

#[repr(C)]
pub struct CarthagoGsConfig {
    pub struct_size: u32,
    pub min_trust: u32,
    pub tenant: *const c_char,
    pub public_keys_json: *const c_char,
    pub gateway_url: *const c_char,
    pub ingest_url: *const c_char,
    pub server_key: *const c_char,
    pub tls_pins: *const c_char,
    pub fail_closed_after_ms: u32,
    pub max_attestation_age_secs: u32,
}

#[repr(C)]
pub struct CarthagoGsPlayer {
    pub struct_size: u32,
    pub trust_level: u32,
    pub attest_flags: u64,
    pub expires_unix: i64,
    pub session_id: [c_char; CARTHAGO_GS_SESSION_ID_LEN],
    pub device_id: [c_char; CARTHAGO_GS_SESSION_ID_LEN],
}

#[repr(C)]
pub struct CarthagoGsEvent {
    pub struct_size: u32,
    pub kind: u32,
    pub trust_level: u32,
    pub reserved: u32,
    pub attest_flags: u64,
    pub batch_seq: u64,
    pub session_id: [c_char; CARTHAGO_GS_SESSION_ID_LEN],
    pub player_hash: [c_char; CARTHAGO_GS_PLAYER_LEN],
    pub text: [c_char; CARTHAGO_GS_TEXT_LEN],
}

#[repr(C)]
pub struct CarthagoGsShot {
    pub struct_size: u32,
    pub slot: u32,
    pub tick: u32,
    pub target_slot: i32,
    pub hit: u8,
    pub headshot: u8,
    pub kill: u8,
    pub reserved: u8,
    pub distance_m: f32,
    pub weapon: *const c_char,
}

struct Event {
    kind: u32,
    trust_level: u32,
    attest_flags: u64,
    batch_seq: u64,
    session_id: String,
    player_hash: String,
    text: String,
}

impl Event {
    fn new(kind: u32) -> Self {
        Self {
            kind,
            trust_level: 0,
            attest_flags: 0,
            batch_seq: 0,
            session_id: String::new(),
            player_hash: String::new(),
            text: String::new(),
        }
    }
}

struct Shared {
    admission: Admission,
    ticket_issuer: Option<TicketIssuer>,
    kick: Option<KickListener>,
    stream: Option<GameplayStream>,
    state: Mutex<State>,
}

struct State {
    kick_events: Option<Receiver<GsEvent>>,
    ingest_events: Option<Receiver<IngestEvent>>,
    /// account -> the session admitted for it, so a player who comes back with a new
    /// session (the client reconnected) replaces the old one.
    sessions: HashMap<String, String>,
    events: VecDeque<Event>,
}

pub struct CarthagoGs {
    shared: Arc<Shared>,
}

pub struct CarthagoGsMatch {
    shared: Arc<Shared>,
    recorder: MatchRecorder,
    held: VecDeque<pb::GameplayBatch>,
}

/// The sizes of the input structs in the first release of ABI version 1: the least a
/// caller may declare. When a struct grows, its entry here stays, so a server built against
/// the older header is still accepted and gets the default for the fields it does not have.
const CONFIG_MIN_SIZE: usize =
    std::mem::offset_of!(CarthagoGsConfig, max_attestation_age_secs) + std::mem::size_of::<u32>();
const SHOT_MIN_SIZE: usize =
    std::mem::offset_of!(CarthagoGsShot, weapon) + std::mem::size_of::<*const c_char>();

/// Copies a caller's input struct without reading past the `struct_size` it declares, its
/// first field: `None` when the pointer is NULL or the size is below `min`. Fields past
/// the declared size are zero.
///
/// # Safety
/// `p` is NULL or points to `struct_size` readable bytes, and all-zero is a valid `T`.
unsafe fn read_sized<T>(p: *const T, min: usize) -> Option<T> {
    if p.is_null() {
        return None;
    }
    // SAFETY: `struct_size` is the first field of every version of every such struct.
    let declared = unsafe { p.cast::<u32>().read_unaligned() } as usize;
    if declared < min {
        return None;
    }
    let mut v = std::mem::MaybeUninit::<T>::zeroed();
    // SAFETY: at most `declared` bytes are read and at most the size of `T` written.
    unsafe {
        std::ptr::copy_nonoverlapping(
            p.cast::<u8>(),
            v.as_mut_ptr().cast::<u8>(),
            declared.min(std::mem::size_of::<T>()),
        );
        Some(v.assume_init())
    }
}

fn guard<T>(fallback: T, f: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(fallback)
}

fn lock(shared: &Shared) -> MutexGuard<'_, State> {
    shared.state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A NUL-terminated string of at most `max` bytes; `None` for NULL, longer, or not UTF-8.
unsafe fn str_arg(p: *const c_char, max: usize) -> Option<String> {
    if p.is_null() {
        return None;
    }
    // SAFETY: the caller passes a NUL-terminated string, per the header.
    let s = unsafe { CStr::from_ptr(p) };
    if s.to_bytes().len() > max {
        return None;
    }
    s.to_str().ok().map(str::to_owned)
}

/// Copies `s` into a fixed buffer, cut at a character boundary, always NUL-terminated.
fn put<const N: usize>(dst: &mut [c_char; N], s: &str) {
    let mut n = s.len().min(N - 1);
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    for (d, b) in dst.iter_mut().zip(s.as_bytes()[..n].iter()) {
        *d = *b as c_char;
    }
    dst[n] = 0;
}

fn reject_code(e: &AdmitError) -> i32 {
    match e {
        AdmitError::GatewayUnreachable { .. } => CARTHAGO_GS_REJECT_GATEWAY_UNREACHABLE,
        AdmitError::Verify(v) => match v {
            VerifyError::Token(t) => match t {
                TokenError::Malformed(_) => CARTHAGO_GS_REJECT_MALFORMED,
                TokenError::UnknownKey(_) => CARTHAGO_GS_REJECT_UNKNOWN_KEY,
                TokenError::BadSignature => CARTHAGO_GS_REJECT_BAD_SIGNATURE,
                TokenError::Expired(_) => CARTHAGO_GS_REJECT_EXPIRED,
                TokenError::NotYetValid(_) => CARTHAGO_GS_REJECT_NOT_YET_VALID,
            },
            VerifyError::WrongIssuer(_) => CARTHAGO_GS_REJECT_WRONG_ISSUER,
            VerifyError::WrongTenant { .. } => CARTHAGO_GS_REJECT_WRONG_TENANT,
            VerifyError::TrustTooLow { .. } => CARTHAGO_GS_REJECT_TRUST_TOO_LOW,
            VerifyError::WrongPlayer => CARTHAGO_GS_REJECT_WRONG_PLAYER,
            VerifyError::AttestationTooOld { .. } => CARTHAGO_GS_REJECT_ATTESTATION_TOO_OLD,
            VerifyError::AttestationUndated => CARTHAGO_GS_REJECT_ATTESTATION_UNDATED,
        },
    }
}

/// The ABI version this library implements.
#[no_mangle]
pub extern "C" fn carthago_gs_abi_version() -> u32 {
    CARTHAGO_GS_ABI_VERSION
}

/// A stable, lower-case name for a result code ("ok", "wrong_player", ...), for logs and
/// for the reason shown to a refused player. Static; never NULL.
#[no_mangle]
pub extern "C" fn carthago_gs_result_name(code: i32) -> *const c_char {
    let s: &'static CStr = match code {
        CARTHAGO_GS_OK => c"ok",
        CARTHAGO_GS_ERR_INVALID_ARGUMENT => c"invalid_argument",
        CARTHAGO_GS_ERR_BAD_KEYS => c"bad_keys",
        CARTHAGO_GS_ERR_NOT_CONFIGURED => c"not_configured",
        CARTHAGO_GS_ERR_QUEUE_FULL => c"queue_full",
        CARTHAGO_GS_ERR_INTERNAL => c"internal",
        CARTHAGO_GS_ERR_BUFFER_TOO_SMALL => c"buffer_too_small",
        CARTHAGO_GS_REJECT_MALFORMED => c"malformed",
        CARTHAGO_GS_REJECT_UNKNOWN_KEY => c"unknown_key",
        CARTHAGO_GS_REJECT_BAD_SIGNATURE => c"bad_signature",
        CARTHAGO_GS_REJECT_EXPIRED => c"expired",
        CARTHAGO_GS_REJECT_NOT_YET_VALID => c"not_yet_valid",
        CARTHAGO_GS_REJECT_WRONG_ISSUER => c"wrong_issuer",
        CARTHAGO_GS_REJECT_WRONG_TENANT => c"wrong_tenant",
        CARTHAGO_GS_REJECT_WRONG_PLAYER => c"wrong_player",
        CARTHAGO_GS_REJECT_TRUST_TOO_LOW => c"trust_too_low",
        CARTHAGO_GS_REJECT_ATTESTATION_TOO_OLD => c"attestation_too_old",
        CARTHAGO_GS_REJECT_ATTESTATION_UNDATED => c"attestation_undated",
        CARTHAGO_GS_REJECT_GATEWAY_UNREACHABLE => c"gateway_unreachable",
        _ => c"unknown",
    };
    s.as_ptr()
}

/// Creates a server handle. See the header for the fields.
///
/// # Safety
/// `cfg` and `out` are valid; the strings are NUL-terminated or NULL.
#[no_mangle]
pub unsafe extern "C" fn carthago_gs_create(
    cfg: *const CarthagoGsConfig,
    out: *mut *mut CarthagoGs,
) -> i32 {
    guard(CARTHAGO_GS_ERR_INTERNAL, || {
        if out.is_null() {
            return CARTHAGO_GS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `out` is valid per the contract.
        unsafe { *out = std::ptr::null_mut() };
        // SAFETY: the caller's struct holds the bytes it declares; zero is valid for it.
        let Some(c) = (unsafe { read_sized(cfg, CONFIG_MIN_SIZE) }) else {
            return CARTHAGO_GS_ERR_INVALID_ARGUMENT;
        };
        // SAFETY: strings per the contract.
        let (tenant, keys, gateway, ingest, key, pins) = unsafe {
            (
                str_arg(c.tenant, MAX_ID),
                str_arg(c.public_keys_json, MAX_KEYS_JSON),
                str_arg(c.gateway_url, MAX_URL),
                str_arg(c.ingest_url, MAX_URL),
                str_arg(c.server_key, MAX_URL),
                str_arg(c.tls_pins, MAX_URL),
            )
        };
        let (Some(tenant), Some(keys)) = (tenant, keys) else {
            return CARTHAGO_GS_ERR_INVALID_ARGUMENT;
        };
        if tenant.is_empty()
            || (!c.gateway_url.is_null() && gateway.is_none())
            || (!c.ingest_url.is_null() && ingest.is_none())
            || (!c.tls_pins.is_null() && pins.is_none())
            || ((gateway.is_some() || ingest.is_some()) && key.is_none())
        {
            return CARTHAGO_GS_ERR_INVALID_ARGUMENT;
        }
        let Ok(pins) = carthago_net::parse_pins(&pins.unwrap_or_default()) else {
            return CARTHAGO_GS_ERR_INVALID_ARGUMENT;
        };
        for url in gateway.iter().chain(ingest.iter()) {
            let tls = url.starts_with("wss://");
            if !(tls || url.starts_with("ws://")) || (tls && pins.is_empty()) {
                return CARTHAGO_GS_ERR_INVALID_ARGUMENT;
            }
        }
        let Ok(keys) = PublicKeys::parse(&keys) else {
            return CARTHAGO_GS_ERR_BAD_KEYS;
        };
        let mut verifier = Verifier::new(keys.token_keys, &tenant).with_min_trust(c.min_trust);
        if c.max_attestation_age_secs > 0 {
            verifier = verifier.with_max_attestation_age(i64::from(c.max_attestation_age_secs));
        }
        let mut admission = Admission::new(verifier);
        if c.fail_closed_after_ms > 0 && gateway.is_some() {
            admission = admission
                .fail_closed_after(Duration::from_millis(u64::from(c.fail_closed_after_ms)));
        }
        let ticket_issuer = key
            .as_deref()
            .filter(|k| !k.is_empty())
            .map(|k| TicketIssuer::from_server_key(tenant.clone(), k));
        let key = key.unwrap_or_default();
        let (kick, kick_events) = match &gateway {
            Some(url) => {
                let (k, e) = KickListener::start(url, &key, &pins);
                (Some(k), Some(e))
            }
            None => (None, None),
        };
        let (stream, ingest_events) = match &ingest {
            Some(url) => {
                let (s, e) = GameplayStream::start(url, &key, &pins);
                (Some(s), Some(e))
            }
            None => (None, None),
        };
        let gs = Box::new(CarthagoGs {
            shared: Arc::new(Shared {
                admission,
                ticket_issuer,
                kick,
                stream,
                state: Mutex::new(State {
                    kick_events,
                    ingest_events,
                    sessions: HashMap::new(),
                    events: VecDeque::new(),
                }),
            }),
        });
        // SAFETY: `out` is valid per the contract.
        unsafe { *out = Box::into_raw(gs) };
        CARTHAGO_GS_OK
    })
}

/// Closes the channels and frees the handle. Waits for the SDK's threads; batches still
/// queued are delivered first if the gateway is reachable. NULL is ignored.
///
/// # Safety
/// `gs` came from `carthago_gs_create` and is not used again.
#[no_mangle]
pub unsafe extern "C" fn carthago_gs_destroy(gs: *mut CarthagoGs) {
    guard((), || {
        if !gs.is_null() {
            // SAFETY: the pointer came from `Box::into_raw` in `carthago_gs_create`.
            drop(unsafe { Box::from_raw(gs) });
        }
    })
}

/// Issues a short-lived, single-use player ticket for `player_hash` (and optional
/// `device_id`) using the configured `server_key`. `ttl_secs == 0` uses the 5-minute
/// default (max 900 s). `*out_len` is buffer size on entry and bytes written (excluding
/// NUL) on success, or required size (including NUL) on `CARTHAGO_GS_ERR_BUFFER_TOO_SMALL`.
///
/// # Safety
/// `gs` came from `carthago_gs_create`; `player_hash` is NUL-terminated; `device_id` is
/// NULL or NUL-terminated; `out_len` is valid; `out_buf` holds `*out_len` bytes when
/// non-NULL.
#[no_mangle]
pub unsafe extern "C" fn carthago_gs_issue_ticket(
    gs: *const CarthagoGs,
    player_hash: *const c_char,
    device_id: *const c_char,
    ttl_secs: u32,
    out_buf: *mut c_char,
    out_len: *mut usize,
) -> i32 {
    guard(CARTHAGO_GS_ERR_INTERNAL, || {
        if gs.is_null() || out_len.is_null() {
            return CARTHAGO_GS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `gs` is a live handle per the contract.
        let shared = &(unsafe { &*gs }).shared;
        let Some(issuer) = &shared.ticket_issuer else {
            return CARTHAGO_GS_ERR_NOT_CONFIGURED;
        };
        // SAFETY: strings per the contract.
        let Some(player) = (unsafe { str_arg(player_hash, MAX_ID) }) else {
            return CARTHAGO_GS_ERR_INVALID_ARGUMENT;
        };
        let device = if device_id.is_null() {
            None
        } else {
            match unsafe { str_arg(device_id, MAX_ID) } {
                Some(d) => Some(d),
                None => return CARTHAGO_GS_ERR_INVALID_ARGUMENT,
            }
        };
        let Ok(ticket) = issuer.issue(&player, device.as_deref(), i64::from(ttl_secs)) else {
            return CARTHAGO_GS_ERR_INVALID_ARGUMENT;
        };
        let bytes = ticket.as_bytes();
        let need = bytes.len() + 1;
        // SAFETY: `out_len` is non-null per check above.
        let cap = unsafe { *out_len };
        if out_buf.is_null() || cap < need {
            unsafe { *out_len = need };
            return CARTHAGO_GS_ERR_BUFFER_TOO_SMALL;
        }
        // SAFETY: `out_buf` has at least `need` writable bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr().cast::<c_char>(), out_buf, bytes.len());
            *out_buf.add(bytes.len()) = 0;
            *out_len = bytes.len();
        }
        CARTHAGO_GS_OK
    })
}

/// Admits a player: verifies `token` for the account `player_hash`, applies the
/// fail-closed rule and has the session watched. See the header.
///
/// # Safety
/// `gs` is a live handle; the strings are NUL-terminated; `out` is NULL or valid.
#[no_mangle]
pub unsafe extern "C" fn carthago_gs_admit(
    gs: *const CarthagoGs,
    token: *const c_char,
    player_hash: *const c_char,
    out: *mut CarthagoGsPlayer,
) -> i32 {
    guard(CARTHAGO_GS_ERR_INTERNAL, || {
        if gs.is_null() {
            return CARTHAGO_GS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: a live handle per the contract.
        let shared = unsafe { &(*gs).shared };
        // SAFETY: strings per the contract.
        let (token, player) = unsafe { (str_arg(token, MAX_TOKEN), str_arg(player_hash, MAX_ID)) };
        let Some(player) = player.filter(|p| !p.is_empty()) else {
            return CARTHAGO_GS_ERR_INVALID_ARGUMENT;
        };
        let Some(token) = token else {
            return CARTHAGO_GS_REJECT_MALFORMED;
        };
        // SAFETY: `struct_size` is the first field of every version of the struct.
        if !out.is_null()
            && (unsafe { (*out).struct_size } as usize) < std::mem::size_of::<CarthagoGsPlayer>()
        {
            return CARTHAGO_GS_ERR_INVALID_ARGUMENT;
        }
        let admission = &shared.admission;
        let claims = match admission.verifier().verify_for_player(&token, &player) {
            Ok(c) => c,
            Err(e) => return reject_code(&e.into()),
        };
        if let Some(kick) = &shared.kick {
            if let Err(e) = admission.check_link(kick.down_for()) {
                return reject_code(&e);
            }
            let before = lock(shared)
                .sessions
                .insert(player, claims.session_id.clone());
            if let Some(old) = before.filter(|old| *old != claims.session_id) {
                kick.unwatch(&old);
            }
            kick.watch(&claims.session_id);
        }
        if !out.is_null() {
            // SAFETY: checked above to be at least our size.
            let o = unsafe { &mut *out };
            o.trust_level = claims.trust_level;
            o.attest_flags = claims.attest_flags;
            o.expires_unix = parse_rfc3339(&claims.exp).unwrap_or(0);
            put(&mut o.session_id, &claims.session_id);
            put(&mut o.device_id, &claims.device_id);
        }
        CARTHAGO_GS_OK
    })
}

/// The player left: stops watching the session.
///
/// # Safety
/// `gs` is a live handle; `session_id` is NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn carthago_gs_release(
    gs: *const CarthagoGs,
    session_id: *const c_char,
) -> i32 {
    guard(CARTHAGO_GS_ERR_INTERNAL, || {
        if gs.is_null() {
            return CARTHAGO_GS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: a live handle and a string per the contract.
        let (shared, id) = unsafe { (&(*gs).shared, str_arg(session_id, MAX_ID)) };
        let Some(id) = id else {
            return CARTHAGO_GS_ERR_INVALID_ARGUMENT;
        };
        lock(shared).sessions.retain(|_, s| *s != id);
        if let Some(kick) = &shared.kick {
            kick.unwatch(&id);
        }
        CARTHAGO_GS_OK
    })
}

/// 1 while the channel to the gateway is up, 0 while it is down or not configured.
///
/// # Safety
/// `gs` is a live handle or NULL.
#[no_mangle]
pub unsafe extern "C" fn carthago_gs_link_up(gs: *const CarthagoGs) -> i32 {
    guard(0, || {
        if gs.is_null() {
            return 0;
        }
        // SAFETY: a live handle per the contract.
        let shared = unsafe { &(*gs).shared };
        i32::from(shared.kick.as_ref().is_some_and(KickListener::connected))
    })
}

fn pump(shared: &Shared, st: &mut State) {
    let mut fresh = Vec::new();
    if let Some(rx) = &st.kick_events {
        for e in rx.try_iter() {
            fresh.push(match e {
                GsEvent::Connected => Event::new(CARTHAGO_GS_EVENT_LINK_UP),
                GsEvent::Disconnected(why) => Event {
                    text: why,
                    ..Event::new(CARTHAGO_GS_EVENT_LINK_DOWN)
                },
                GsEvent::WatchAck { known: true, .. } => continue,
                GsEvent::WatchAck { session_id, .. } => Event {
                    session_id,
                    ..Event::new(CARTHAGO_GS_EVENT_SESSION_UNKNOWN)
                },
                GsEvent::Kick {
                    session_id,
                    reason,
                    player_hash,
                } => Event {
                    session_id,
                    player_hash,
                    text: reason,
                    ..Event::new(CARTHAGO_GS_EVENT_KICK)
                },
                GsEvent::Trust {
                    session_id,
                    player_hash,
                    trust_level,
                    attest_flags,
                    ..
                } => Event {
                    session_id,
                    player_hash,
                    trust_level,
                    attest_flags,
                    ..Event::new(CARTHAGO_GS_EVENT_TRUST)
                },
            });
        }
    }
    if let Some(rx) = &st.ingest_events {
        for e in rx.try_iter() {
            let (kind, match_id, batch_seq, text) = match e {
                IngestEvent::Rejected {
                    match_id,
                    batch_seq,
                    error,
                } => (CARTHAGO_GS_EVENT_BATCH_REFUSED, match_id, batch_seq, error),
                IngestEvent::Acked {
                    match_id,
                    batch_seq,
                    warning,
                    ..
                } if !warning.is_empty() => (
                    CARTHAGO_GS_EVENT_BATCH_WARNING,
                    match_id,
                    batch_seq,
                    warning,
                ),
                _ => continue,
            };
            fresh.push(Event {
                batch_seq,
                // The match the batch belongs to, in the field a session would be in.
                session_id: match_id,
                text,
                ..Event::new(kind)
            });
        }
    }
    for e in fresh {
        if e.kind == CARTHAGO_GS_EVENT_KICK {
            // A kicked session is over; its account may be admitted again with a new one.
            st.sessions.retain(|_, s| *s != e.session_id);
            if let Some(kick) = &shared.kick {
                kick.unwatch(&e.session_id);
            }
        }
        if st.events.len() == MAX_EVENTS {
            st.events.pop_front();
        }
        st.events.push_back(e);
    }
}

/// Takes the next event: 1 and `*out` filled, 0 when there is none, negative on a bad
/// argument. Call it every server frame until it returns 0. See the header.
///
/// # Safety
/// `gs` is a live handle; `out` is valid with `struct_size` set.
#[no_mangle]
pub unsafe extern "C" fn carthago_gs_poll_event(
    gs: *const CarthagoGs,
    out: *mut CarthagoGsEvent,
) -> i32 {
    guard(CARTHAGO_GS_ERR_INTERNAL, || {
        if gs.is_null() || out.is_null() {
            return CARTHAGO_GS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `struct_size` is the first field of every version of the struct.
        if (unsafe { (*out).struct_size } as usize) < std::mem::size_of::<CarthagoGsEvent>() {
            return CARTHAGO_GS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: a live handle per the contract.
        let shared = unsafe { &(*gs).shared };
        let mut st = lock(shared);
        pump(shared, &mut st);
        let Some(e) = st.events.pop_front() else {
            return 0;
        };
        // SAFETY: checked above to be at least our size.
        let o = unsafe { &mut *out };
        o.kind = e.kind;
        o.trust_level = e.trust_level;
        o.reserved = 0;
        o.attest_flags = e.attest_flags;
        o.batch_seq = e.batch_seq;
        put(&mut o.session_id, &e.session_id);
        put(&mut o.player_hash, &e.player_hash);
        put(&mut o.text, &e.text);
        1
    })
}

/// Starts recording a match. Needs `ingest_url` in the configuration.
///
/// # Safety
/// `gs` is a live handle; `match_id` is NUL-terminated; `out` is valid.
#[no_mangle]
pub unsafe extern "C" fn carthago_gs_match_begin(
    gs: *const CarthagoGs,
    match_id: *const c_char,
    tick_rate: u32,
    out: *mut *mut CarthagoGsMatch,
) -> i32 {
    guard(CARTHAGO_GS_ERR_INTERNAL, || {
        if gs.is_null() || out.is_null() {
            return CARTHAGO_GS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `out` is valid; a live handle and a string per the contract.
        let (shared, id) = unsafe {
            *out = std::ptr::null_mut();
            (&(*gs).shared, str_arg(match_id, MAX_ID))
        };
        let Some(id) = id.filter(|i| !i.is_empty() && tick_rate > 0) else {
            return CARTHAGO_GS_ERR_INVALID_ARGUMENT;
        };
        if shared.stream.is_none() {
            return CARTHAGO_GS_ERR_NOT_CONFIGURED;
        }
        let m = Box::new(CarthagoGsMatch {
            shared: shared.clone(),
            recorder: MatchRecorder::new(id, tick_rate),
            held: VecDeque::new(),
        });
        // SAFETY: `out` is valid per the contract.
        unsafe { *out = Box::into_raw(m) };
        CARTHAGO_GS_OK
    })
}

/// Runs `f` on a live match; a NULL match is an invalid argument.
unsafe fn with_match(m: *mut CarthagoGsMatch, f: impl FnOnce(&mut CarthagoGsMatch) -> i32) -> i32 {
    guard(CARTHAGO_GS_ERR_INTERNAL, || {
        // SAFETY: a live match per the contract of every caller, used by one thread at a time.
        match unsafe { m.as_mut() } {
            Some(m) => f(m),
            None => CARTHAGO_GS_ERR_INVALID_ARGUMENT,
        }
    })
}

/// Declares or updates a slot: the session admitted for it ("" or NULL for none), the
/// account, and the studio's skill rating (0 = unknown).
///
/// # Safety
/// `m` is a live match; the strings are NUL-terminated or NULL.
#[no_mangle]
pub unsafe extern "C" fn carthago_gs_match_player(
    m: *mut CarthagoGsMatch,
    slot: u32,
    session_id: *const c_char,
    player_hash: *const c_char,
    mmr: i32,
) -> i32 {
    // SAFETY: strings per the contract.
    let (session, player) = unsafe { (str_arg(session_id, MAX_ID), str_arg(player_hash, MAX_ID)) };
    if (!session_id.is_null() && session.is_none()) || (!player_hash.is_null() && player.is_none())
    {
        return CARTHAGO_GS_ERR_INVALID_ARGUMENT;
    }
    // SAFETY: a live match per the contract.
    unsafe {
        with_match(m, |m| {
            m.recorder.player(
                slot,
                &session.unwrap_or_default(),
                &player.unwrap_or_default(),
                mmr,
            );
            CARTHAGO_GS_OK
        })
    }
}

/// Marks a slot as a bot (`bot` non-zero) or not.
///
/// # Safety
/// `m` is a live match.
#[no_mangle]
pub unsafe extern "C" fn carthago_gs_match_bot(
    m: *mut CarthagoGsMatch,
    slot: u32,
    bot: i32,
) -> i32 {
    // SAFETY: a live match per the contract.
    unsafe {
        with_match(m, |m| {
            m.recorder.bot(slot, bot != 0);
            CARTHAGO_GS_OK
        })
    }
}

/// Sets the current server tick.
///
/// # Safety
/// `m` is a live match.
#[no_mangle]
pub unsafe extern "C" fn carthago_gs_match_tick(m: *mut CarthagoGsMatch, tick: u32) -> i32 {
    // SAFETY: a live match per the contract.
    unsafe {
        with_match(m, |m| {
            m.recorder.set_tick(tick);
            CARTHAGO_GS_OK
        })
    }
}

/// The view angles a slot's command carried for `tick`, in degrees.
///
/// # Safety
/// `m` is a live match.
#[no_mangle]
pub unsafe extern "C" fn carthago_gs_match_aim(
    m: *mut CarthagoGsMatch,
    slot: u32,
    tick: u32,
    yaw: f32,
    pitch: f32,
) -> i32 {
    // SAFETY: a live match per the contract.
    unsafe {
        with_match(m, |m| {
            m.recorder.aim(slot, tick, yaw, pitch);
            CARTHAGO_GS_OK
        })
    }
}

/// The game itself set a slot's view (spawn, teleport): the next aim sample is left out.
///
/// # Safety
/// `m` is a live match.
#[no_mangle]
pub unsafe extern "C" fn carthago_gs_match_view_reset(m: *mut CarthagoGsMatch, slot: u32) -> i32 {
    // SAFETY: a live match per the contract.
    unsafe {
        with_match(m, |m| {
            m.recorder.view_reset(slot);
            CARTHAGO_GS_OK
        })
    }
}

/// `count` user commands received from `slot`.
///
/// # Safety
/// `m` is a live match.
#[no_mangle]
pub unsafe extern "C" fn carthago_gs_match_commands(
    m: *mut CarthagoGsMatch,
    slot: u32,
    count: u32,
) -> i32 {
    // SAFETY: a live match per the contract.
    unsafe {
        with_match(m, |m| {
            m.recorder.commands(slot, count);
            CARTHAGO_GS_OK
        })
    }
}

/// A shot, as the server resolved it.
///
/// # Safety
/// `m` is a live match; `shot` is valid with `struct_size` set; `weapon` is NUL-terminated
/// or NULL.
#[no_mangle]
pub unsafe extern "C" fn carthago_gs_match_shot(
    m: *mut CarthagoGsMatch,
    shot: *const CarthagoGsShot,
) -> i32 {
    // SAFETY: the caller's struct holds the bytes it declares; zero is valid for it.
    let Some(s) = (unsafe { read_sized(shot, SHOT_MIN_SIZE) }) else {
        return CARTHAGO_GS_ERR_INVALID_ARGUMENT;
    };
    // SAFETY: a string per the contract.
    let weapon = unsafe { str_arg(s.weapon, MAX_ID) };
    if !s.weapon.is_null() && weapon.is_none() {
        return CARTHAGO_GS_ERR_INVALID_ARGUMENT;
    }
    let ev = pb::ShotEvent {
        slot: s.slot,
        tick: s.tick,
        target_slot: s.target_slot,
        hit: s.hit != 0,
        headshot: s.headshot != 0,
        kill: s.kill != 0,
        weapon: weapon.unwrap_or_default(),
        distance_m: s.distance_m,
    };
    // SAFETY: a live match per the contract.
    unsafe {
        with_match(m, |m| {
            m.recorder.shot(ev);
            CARTHAGO_GS_OK
        })
    }
}

/// `target` entered (`visible` non-zero) or left `observer`'s view, by the server's own
/// line-of-sight test.
///
/// # Safety
/// `m` is a live match.
#[no_mangle]
pub unsafe extern "C" fn carthago_gs_match_visibility(
    m: *mut CarthagoGsMatch,
    observer_slot: u32,
    target_slot: u32,
    tick: u32,
    visible: i32,
) -> i32 {
    // SAFETY: a live match per the contract.
    unsafe {
        with_match(m, |m| {
            m.recorder
                .visibility(observer_slot, target_slot, tick, visible != 0);
            CARTHAGO_GS_OK
        })
    }
}

/// The crosshair of `slot` came onto the enemy `target_slot` at `tick`.
///
/// # Safety
/// `m` is a live match.
#[no_mangle]
pub unsafe extern "C" fn carthago_gs_match_crosshair(
    m: *mut CarthagoGsMatch,
    slot: u32,
    target_slot: u32,
    tick: u32,
) -> i32 {
    // SAFETY: a live match per the contract.
    unsafe {
        with_match(m, |m| {
            m.recorder.crosshair(slot, target_slot, tick);
            CARTHAGO_GS_OK
        })
    }
}

/// The client timestamp (microseconds) of a trigger press, as the user command carried it.
///
/// # Safety
/// `m` is a live match.
#[no_mangle]
pub unsafe extern "C" fn carthago_gs_match_trigger(
    m: *mut CarthagoGsMatch,
    slot: u32,
    client_time_us: u64,
) -> i32 {
    // SAFETY: a live match per the contract.
    unsafe {
        with_match(m, |m| {
            m.recorder.trigger(slot, client_time_us);
            CARTHAGO_GS_OK
        })
    }
}

/// Server-observed interaction between a player slot and an invisible phantom decoy entity.
/// `kind` is one of `CARTHAGO_GS_DECOY_AIM_TRACK`, `CARTHAGO_GS_DECOY_AIM_SNAP`, or
/// `CARTHAGO_GS_DECOY_FIRE`.
///
/// # Safety
/// `m` is a live match.
#[no_mangle]
pub unsafe extern "C" fn carthago_gs_match_decoy_interaction(
    m: *mut CarthagoGsMatch,
    slot: u32,
    decoy_id: u32,
    tick: u32,
    kind: u32,
    aim_error_deg: f32,
    distance_m: f32,
) -> i32 {
    let pb_kind = match kind {
        CARTHAGO_GS_DECOY_AIM_TRACK => carthago_server::pb::DecoyInteractionKind::AimTrack,
        CARTHAGO_GS_DECOY_AIM_SNAP => carthago_server::pb::DecoyInteractionKind::AimSnap,
        CARTHAGO_GS_DECOY_FIRE => carthago_server::pb::DecoyInteractionKind::Fire,
        _ => return CARTHAGO_GS_ERR_INVALID_ARGUMENT,
    };
    if decoy_id == 0
        || !aim_error_deg.is_finite()
        || aim_error_deg < 0.0
        || !distance_m.is_finite()
        || distance_m < 0.0
    {
        return CARTHAGO_GS_ERR_INVALID_ARGUMENT;
    }
    // SAFETY: a live match per the contract.
    unsafe {
        with_match(m, |m| {
            m.recorder
                .decoy_interaction(slot, decoy_id, tick, pb_kind, aim_error_deg, distance_m);
            CARTHAGO_GS_OK
        })
    }
}

fn flush(m: &mut CarthagoGsMatch, over: bool) -> i32 {
    let batch = m.recorder.flush(over);
    if m.held.len() == MAX_HELD_BATCHES {
        m.held.pop_front();
    }
    m.held.push_back(batch);
    let Some(stream) = &m.shared.stream else {
        return CARTHAGO_GS_ERR_NOT_CONFIGURED;
    };
    while let Some(b) = m.held.pop_front() {
        if let Err(back) = stream.send(b) {
            m.held.push_front(*back);
            return CARTHAGO_GS_ERR_QUEUE_FULL;
        }
    }
    CARTHAGO_GS_OK
}

/// Hands everything recorded since the last flush to the delivery thread. Call it about
/// once a second. Never blocks. See the header for `CARTHAGO_GS_ERR_QUEUE_FULL`.
///
/// # Safety
/// `m` is a live match.
#[no_mangle]
pub unsafe extern "C" fn carthago_gs_match_flush(m: *mut CarthagoGsMatch) -> i32 {
    // SAFETY: a live match per the contract.
    unsafe { with_match(m, |m| flush(m, false)) }
}

/// Ends the match: flushes the last batch, marked as the match's end, and frees `m`.
///
/// # Safety
/// `m` came from `carthago_gs_match_begin` and is not used again.
#[no_mangle]
pub unsafe extern "C" fn carthago_gs_match_end(m: *mut CarthagoGsMatch) -> i32 {
    guard(CARTHAGO_GS_ERR_INTERNAL, || {
        if m.is_null() {
            return CARTHAGO_GS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: the pointer came from `Box::into_raw` in `carthago_gs_match_begin`.
        let mut m = unsafe { Box::from_raw(m) };
        flush(&mut m, true)
    })
}

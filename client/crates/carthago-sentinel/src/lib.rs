//! `carthago_sentinel.dll` C ABI (plan §3.1). The header is `sdk/native/include/carthago_sentinel.h`.
//! Every export catches panics; no Rust ownership crosses the boundary; callbacks run on
//! SDK-owned threads.

use std::ffi::{c_char, c_void, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, RwLock};

use carthago_core::{Config, Runtime};
use carthago_crypto::VerifyingKey;
use carthago_sched::Activity;

pub const CARTHAGO_ABI_VERSION: u32 = 1;

pub const CARTHAGO_OK: i32 = 0;
pub const CARTHAGO_ERR_INVALID_ARG: i32 = 1;
pub const CARTHAGO_ERR_NOT_INITIALIZED: i32 = 2;
pub const CARTHAGO_ERR_ALREADY_INITIALIZED: i32 = 3;
pub const CARTHAGO_ERR_BUFFER_TOO_SMALL: i32 = 4;
pub const CARTHAGO_ERR_NO_SESSION: i32 = 5;
pub const CARTHAGO_ERR_ABI_MISMATCH: i32 = 6;
pub const CARTHAGO_ERR_SESSION_FAILED: i32 = 7;
pub const CARTHAGO_ERR_NO_NOTICE: i32 = 8;
/// The session callback's result, and the state, when the gateway refused the session
/// because the account or this device's key is banned.
pub const CARTHAGO_ERR_BANNED: i32 = 9;
pub const CARTHAGO_ERR_NOT_BANNED: i32 = 10;
pub const CARTHAGO_ERR_NOT_READY: i32 = 11;
pub const CARTHAGO_STATE_IDLE: u32 = carthago_core::State::Idle as u32;
pub const CARTHAGO_STATE_CONNECTING: u32 = carthago_core::State::Connecting as u32;
pub const CARTHAGO_STATE_ACTIVE: u32 = carthago_core::State::Active as u32;
pub const CARTHAGO_STATE_KICKED: u32 = carthago_core::State::Kicked as u32;
pub const CARTHAGO_STATE_FAILED: u32 = carthago_core::State::Failed as u32;
pub const CARTHAGO_STATE_DISCONNECTED: u32 = carthago_core::State::Disconnected as u32;
pub const CARTHAGO_STATE_BANNED: u32 = carthago_core::State::Banned as u32;
pub const CARTHAGO_STATE_RECONNECTING: u32 = carthago_core::State::Reconnecting as u32;
pub const CARTHAGO_ERR_INTERNAL: i32 = 99;

/// `CarthagoActivity`.
pub const CARTHAGO_MENU: u32 = 0;
pub const CARTHAGO_LOADING: u32 = 1;
pub const CARTHAGO_IN_MATCH: u32 = 2;
pub const CARTHAGO_IN_COMBAT: u32 = 3;

/// Levels given to `CarthagoConfig.log`.
pub const CARTHAGO_LOG_DEBUG: i32 = carthago_core::LOG_DEBUG as i32;
pub const CARTHAGO_LOG_INFO: i32 = carthago_core::LOG_INFO as i32;
pub const CARTHAGO_LOG_WARN: i32 = carthago_core::LOG_WARN as i32;
pub const CARTHAGO_LOG_ERROR: i32 = carthago_core::LOG_ERROR as i32;

pub const CARTHAGO_FLAG_NO_TPM: u32 = 1;
pub const CARTHAGO_FLAG_NO_MITIGATIONS: u32 = 2;
pub const CARTHAGO_FLAG_STRICT_MITIGATIONS: u32 = 4;
pub const CARTHAGO_FLAG_NO_INPUT_MONITOR: u32 = 8;

fn mitigation_profile(flags: u32) -> carthago_core::MitigationProfile {
    use carthago_core::MitigationProfile as P;
    if flags & CARTHAGO_FLAG_NO_MITIGATIONS != 0 {
        P::Off
    } else if flags & CARTHAGO_FLAG_STRICT_MITIGATIONS != 0 {
        P::Strict
    } else {
        P::Basic
    }
}

pub type CarthagoLogFn = unsafe extern "C" fn(level: i32, msg: *const c_char, user: *mut c_void);
pub type CarthagoSessionCb =
    unsafe extern "C" fn(result: i32, trust_level: u32, attest_flags: u64, user: *mut c_void);
pub type CarthagoKickCb = unsafe extern "C" fn(reason: *const c_char, user: *mut c_void);
pub type CarthagoNoticeCb = unsafe extern "C" fn(notice: *const CarthagoNotice, user: *mut c_void);
pub type CarthagoSessionEventCb =
    unsafe extern "C" fn(event: *const CarthagoSessionEvent, user: *mut c_void);

pub const CARTHAGO_SESSION_RECONNECTING: u32 = 1;
pub const CARTHAGO_SESSION_RESTORED: u32 = 2;
pub const CARTHAGO_SESSION_LOST: u32 = 3;
pub const CARTHAGO_SESSION_TRUST_CHANGED: u32 = 4;

/// What happened to the session after it was first established.
#[repr(C)]
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub struct CarthagoSessionEvent {
    pub struct_size: u32,
    /// `CARTHAGO_SESSION_*`; ignore values not known.
    pub kind: u32,
    /// The session's trust level (restored, trust changed); otherwise 0.
    pub trust_level: u32,
    /// Which attempt is about to start (reconnecting); otherwise 0.
    pub attempt: u32,
    pub attest_flags: u64,
}

fn c_session_event(e: &carthago_core::SessionEvent) -> CarthagoSessionEvent {
    use carthago_core::SessionEvent as E;
    let (kind, trust_level, attempt, attest_flags) = match *e {
        E::Reconnecting { attempt } => (CARTHAGO_SESSION_RECONNECTING, 0, attempt, 0),
        E::Restored {
            trust_level,
            attest_flags,
        } => (CARTHAGO_SESSION_RESTORED, trust_level, 0, attest_flags),
        E::Lost => (CARTHAGO_SESSION_LOST, 0, 0, 0),
        E::TrustChanged {
            trust_level,
            attest_flags,
        } => (CARTHAGO_SESSION_TRUST_CHANGED, trust_level, 0, attest_flags),
    };
    CarthagoSessionEvent {
        struct_size: size_of::<CarthagoSessionEvent>() as u32,
        kind,
        trust_level,
        attempt,
        attest_flags,
    }
}

pub const CARTHAGO_NOTICE_TEST: u32 = carthago_core::notice::CATEGORY_TEST;
pub const CARTHAGO_NOTICE_GAME_INTEGRITY: u32 = carthago_core::notice::CATEGORY_GAME_INTEGRITY;
pub const CARTHAGO_NOTICE_DEBUGGER: u32 = carthago_core::notice::CATEGORY_DEBUGGER;
pub const CARTHAGO_NOTICE_TIME_MANIPULATION: u32 =
    carthago_core::notice::CATEGORY_TIME_MANIPULATION;
pub const CARTHAGO_NOTICE_AIM_ASSISTANCE: u32 = carthago_core::notice::CATEGORY_AIM_ASSISTANCE;
pub const CARTHAGO_NOTICE_VISIBILITY: u32 = carthago_core::notice::CATEGORY_VISIBILITY;

pub const CARTHAGO_NOTICE_SEVERITY_NOTICE: u32 = carthago_core::notice::SEVERITY_NOTICE;
pub const CARTHAGO_NOTICE_SEVERITY_HIGH: u32 = carthago_core::notice::SEVERITY_HIGH;
pub const CARTHAGO_NOTICE_SEVERITY_CRITICAL: u32 = carthago_core::notice::SEVERITY_CRITICAL;

/// The gateway's notice that this session was flagged: a category and a severity for the
/// game's own screen. The SDK has verified its signature and that it is about this session.
#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct CarthagoNotice {
    pub struct_size: u32,
    /// `CARTHAGO_NOTICE_*`; treat unknown values as "flagged".
    pub category: u32,
    /// `CARTHAGO_NOTICE_SEVERITY_*`.
    pub severity: u32,
    pub reserved: u32,
    pub issued_at_ms: u64,
    pub notice_id: [u8; 16],
    pub session_id: [u8; 16],
}

fn c_notice(n: &carthago_core::Notice) -> CarthagoNotice {
    CarthagoNotice {
        struct_size: size_of::<CarthagoNotice>() as u32,
        category: n.category,
        severity: n.severity,
        reserved: 0,
        issued_at_ms: n.issued_at_ms,
        notice_id: n.notice_id,
        session_id: n.session_id,
    }
}

/// The notice `carthago_poll_notice` reported as too large for the caller's buffer; it is
/// handed out again on the next call.
static HELD_NOTICE: std::sync::Mutex<Option<carthago_core::Notice>> = std::sync::Mutex::new(None);

#[repr(C)]
pub struct CarthagoConfig {
    pub abi_version: u32,
    pub struct_size: u32,
    pub tenant_id: *const c_char,
    pub build_id: *const c_char,
    pub gateway_url: *const c_char,
    /// Hex Ed25519 public key of the gateway identity (pinned).
    pub server_identity_key_hex: *const c_char,
    pub log: Option<CarthagoLogFn>,
    pub log_user: *mut c_void,
    pub flags: u32,
    /// Comma-separated hex SHA-256 SPKI pins of the gateway TLS key (current, backup);
    /// required for a wss:// `gateway_url`. Callers built before this field existed pass a
    /// smaller `struct_size` and are limited to ws:// on loopback.
    pub tls_pins_hex: *const c_char,
    /// Attempts to open a new session after an established one lost its connection;
    /// 0 (and every caller built before this field existed) ends the session instead.
    pub reconnect_max_attempts: u32,
    /// Optional NUL-terminated UTF-8 YARA rule source supplied by the studio (at most
    /// 256 KiB). NULL or empty (and callers built before this field existed) disables YARA
    /// scanning. Compiled off the game thread on the SDK thread.
    pub yara_rules: *const c_char,
}

/// The smallest `CarthagoConfig` accepted: the layout before `tls_pins_hex` was added.
const CARTHAGO_CONFIG_MIN_SIZE: usize = std::mem::offset_of!(CarthagoConfig, tls_pins_hex);

#[repr(C)]
#[derive(Default)]
pub struct CarthagoStatus {
    pub struct_size: u32,
    pub state: u32,
    pub trust_level: u32,
    /// Sessions established so far. It was a reserved field that read 0.
    pub session_epoch: u32,
    pub attest_flags: u64,
    pub heartbeats_sent: u64,
    pub heartbeats_acked: u64,
    pub last_ack_age_ms: u64,
    pub sched_worker_cpu_ns: u64,
    pub sched_slices: u64,
    pub frames: u64,
}

#[derive(Clone, Copy)]
struct UserPtr(*mut c_void);
// SAFETY: opaque user pointers are only handed back to the caller's own callbacks.
unsafe impl Send for UserPtr {}
unsafe impl Sync for UserPtr {}

static RT: RwLock<Option<Arc<Runtime>>> = RwLock::new(None);

fn guard<T>(fallback: T, f: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(fallback)
}

/// Longest accepted string arguments. The gateway refuses longer identifiers, and nothing
/// sensible is longer, so an oversized (or unterminated) string is refused here rather than
/// copied into every Hello and log line.
const MAX_ID: usize = 128;
const MAX_TICKET: usize = 1024;
const MAX_URL: usize = 2048;
const MAX_PINS: usize = 2048;
const MAX_YARA_RULES: usize = carthago_core::MAX_YARA_SOURCE_BYTES;
/// More attempts than this are not more patience, they are a loop: with the waits capped
/// at 30 s this is about half an hour.
const MAX_RECONNECT_ATTEMPTS: u32 = 64;

/// NUL-terminated for `carthago_sdk_version`.
static SDK_VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "\0");

/// The ABI version this library implements (`CARTHAGO_ABI_VERSION` of its header). A
/// wrapper compares it with the header it was built against before anything else.
#[no_mangle]
pub extern "C" fn carthago_abi_version() -> u32 {
    CARTHAGO_ABI_VERSION
}

/// The SDK's version as a NUL-terminated string that stays valid for the life of the
/// library. For logs and support; compatibility is decided by the ABI version.
#[no_mangle]
pub extern "C" fn carthago_sdk_version() -> *const c_char {
    SDK_VERSION.as_ptr().cast()
}

/// A NUL-terminated UTF-8 argument of at most `max` bytes; `None` if it is null, longer, or
/// not UTF-8. At most `max + 1` bytes are read, so a missing terminator is not followed.
unsafe fn str_arg(p: *const c_char, max: usize) -> Option<String> {
    if p.is_null() {
        return None;
    }
    let len = (0..=max).find(|&i| unsafe { *p.add(i) } == 0)?;
    let bytes = unsafe { std::slice::from_raw_parts(p.cast::<u8>(), len) };
    std::str::from_utf8(bytes).ok().map(str::to_owned)
}

/// The player id hash is sent to the gateway, logged and shown in the dashboard: printable
/// ASCII without spaces, the rule the gateway enforces (it would refuse the session).
fn is_id(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| (0x21..0x7f).contains(&b))
}

/// Tenant and build names end up in log lines: no control characters.
fn is_name(s: &str) -> bool {
    !s.chars().any(char::is_control)
}

const MAX_IDENTITY_KEYS: usize = 4;

fn parse_identity_keys(raw: &str) -> Option<(VerifyingKey, Vec<VerifyingKey>)> {
    let mut keys = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            return None;
        }
        let bytes: [u8; 32] = hex::decode(trimmed).ok()?.try_into().ok()?;
        let vk = VerifyingKey::from_bytes(&bytes).ok()?;
        keys.push(vk);
        if keys.len() > MAX_IDENTITY_KEYS {
            return None;
        }
    }
    let mut it = keys.into_iter();
    let primary = it.next()?;
    Some((primary, it.collect()))
}

/// Copies the caller's config without reading past the `struct_size` it declares: fields a
/// caller built against an older header does not have read as zero (null).
unsafe fn read_config(p: *const CarthagoConfig) -> Result<CarthagoConfig, i32> {
    if p.is_null() {
        return Err(CARTHAGO_ERR_INVALID_ARG);
    }
    let [abi_version, struct_size] = unsafe { p.cast::<[u32; 2]>().read_unaligned() };
    if abi_version != CARTHAGO_ABI_VERSION || (struct_size as usize) < CARTHAGO_CONFIG_MIN_SIZE {
        return Err(CARTHAGO_ERR_ABI_MISMATCH);
    }
    let mut cfg = std::mem::MaybeUninit::<CarthagoConfig>::zeroed();
    let n = (struct_size as usize).min(size_of::<CarthagoConfig>());
    // SAFETY: the caller declared `struct_size` readable bytes; all-zero is a valid value
    // for every field (integers, null pointers, a `None` callback).
    unsafe {
        std::ptr::copy_nonoverlapping(p.cast::<u8>(), cfg.as_mut_ptr().cast::<u8>(), n);
        Ok(cfg.assume_init())
    }
}

fn runtime() -> Option<Arc<Runtime>> {
    RT.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// # Safety
/// `cfg` must point to a valid `CarthagoConfig` whose strings are NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn carthago_init(cfg: *const CarthagoConfig) -> i32 {
    guard(CARTHAGO_ERR_INTERNAL, || {
        let cfg = match unsafe { read_config(cfg) } {
            Ok(c) => c,
            Err(e) => return e,
        };
        let pins_hex = if cfg.tls_pins_hex.is_null() {
            String::new()
        } else {
            let Some(p) = (unsafe { str_arg(cfg.tls_pins_hex, MAX_PINS) }) else {
                return CARTHAGO_ERR_INVALID_ARG;
            };
            p
        };
        let Ok(tls_pins) = carthago_net::parse_pins(&pins_hex) else {
            return CARTHAGO_ERR_INVALID_ARG;
        };
        let yara_rules = if cfg.yara_rules.is_null() {
            None
        } else {
            let Some(src) = (unsafe { str_arg(cfg.yara_rules, MAX_YARA_RULES) }) else {
                return CARTHAGO_ERR_INVALID_ARG;
            };
            (!src.trim().is_empty()).then_some(src)
        };
        let (Some(tenant_id), Some(build_id), Some(gateway_url), Some(key_hex)) = (unsafe {
            (
                str_arg(cfg.tenant_id, MAX_ID),
                str_arg(cfg.build_id, MAX_ID),
                str_arg(cfg.gateway_url, MAX_URL),
                str_arg(cfg.server_identity_key_hex, MAX_PINS),
            )
        }) else {
            return CARTHAGO_ERR_INVALID_ARG;
        };
        if tenant_id.is_empty() || !is_name(&tenant_id) || !is_name(&build_id) {
            return CARTHAGO_ERR_INVALID_ARG;
        }
        let Some((server_identity, server_identity_backups)) = parse_identity_keys(&key_hex) else {
            return CARTHAGO_ERR_INVALID_ARG;
        };
        let mut slot = RT.write().unwrap_or_else(|e| e.into_inner());
        if slot.is_some() {
            return CARTHAGO_ERR_ALREADY_INITIALIZED;
        }
        let log = cfg.log.map(|f| {
            let user = UserPtr(cfg.log_user);
            Arc::new(move |level: u8, msg: &str| {
                let user = user;
                if let Ok(c) = CString::new(msg.replace('\0', " ")) {
                    unsafe { f(level as i32, c.as_ptr(), user.0) };
                }
            }) as carthago_core::LogFn
        });
        let config = Config {
            tenant_id,
            build_id,
            gateway_url,
            server_identity,
            server_identity_backups,
            tls_pins,
            allow_tpm: cfg.flags & CARTHAGO_FLAG_NO_TPM == 0,
            log,
            mitigations: mitigation_profile(cfg.flags),
            input_monitor: cfg.flags & CARTHAGO_FLAG_NO_INPUT_MONITOR == 0,
            jobs: None,
            reconnect: (cfg.reconnect_max_attempts > 0).then(|| {
                carthago_core::Reconnect::attempts(
                    cfg.reconnect_max_attempts.min(MAX_RECONNECT_ATTEMPTS),
                )
            }),
            yara_rules,
        };
        match Runtime::start(config) {
            Ok(rt) => {
                *slot = Some(Arc::new(rt));
                CARTHAGO_OK
            }
            Err(_) => CARTHAGO_ERR_INTERNAL,
        }
    })
}

fn begin_session_inner(
    player: String,
    ticket: String,
    on_ready: Option<CarthagoSessionCb>,
    user: *mut c_void,
) -> i32 {
    let Some(rt) = runtime() else {
        return CARTHAGO_ERR_NOT_INITIALIZED;
    };
    let user = UserPtr(user);
    let ok = rt.begin_session_with_ticket(
        player,
        ticket,
        Box::new(move |r| {
            let user = user;
            if let Some(cb) = on_ready {
                match r {
                    Ok(s) => unsafe { cb(CARTHAGO_OK, s.trust_level, s.attest_flags, user.0) },
                    Err(_) => {
                        let banned = runtime().is_some_and(|rt| rt.ban().is_some());
                        unsafe {
                            cb(
                                if banned {
                                    CARTHAGO_ERR_BANNED
                                } else {
                                    CARTHAGO_ERR_SESSION_FAILED
                                },
                                0,
                                0,
                                user.0,
                            )
                        }
                    }
                }
            }
        }),
    );
    if ok {
        CARTHAGO_OK
    } else {
        CARTHAGO_ERR_NOT_INITIALIZED
    }
}

/// Starts the handshake on the SDK thread without a player ticket (only accepted by
/// gateways configured with `-player-tickets <tenant>=optional`); `on_ready` runs there
/// when it completes.
///
/// # Safety
/// `player_id_hash` must be a NUL-terminated string (the studio's HMAC of the platform id).
#[no_mangle]
pub unsafe extern "C" fn carthago_begin_session(
    player_id_hash: *const c_char,
    on_ready: Option<CarthagoSessionCb>,
    user: *mut c_void,
) -> i32 {
    guard(CARTHAGO_ERR_INTERNAL, || {
        let Some(player) = (unsafe { str_arg(player_id_hash, MAX_ID) }).filter(|p| is_id(p)) else {
            return CARTHAGO_ERR_INVALID_ARG;
        };
        begin_session_inner(player, String::new(), on_ready, user)
    })
}

/// Starts the handshake on the SDK thread with a studio-issued single-use player ticket.
///
/// # Safety
/// `player_id_hash` and `player_ticket` must be NUL-terminated strings.
#[no_mangle]
pub unsafe extern "C" fn carthago_begin_session_with_ticket(
    player_id_hash: *const c_char,
    player_ticket: *const c_char,
    on_ready: Option<CarthagoSessionCb>,
    user: *mut c_void,
) -> i32 {
    guard(CARTHAGO_ERR_INTERNAL, || {
        let Some(player) = (unsafe { str_arg(player_id_hash, MAX_ID) }).filter(|p| is_id(p)) else {
            return CARTHAGO_ERR_INVALID_ARG;
        };
        let Some(ticket) = (unsafe { str_arg(player_ticket, MAX_TICKET) }).filter(|t| is_id(t))
        else {
            return CARTHAGO_ERR_INVALID_ARG;
        };
        begin_session_inner(player, ticket, on_ready, user)
    })
}

/// Supplies a fresh studio-issued player ticket for the next automatic reconnect attempt
/// (or clears a pending one when NULL or empty).
///
/// # Safety
/// `player_ticket` is NULL or a NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn carthago_set_player_ticket(player_ticket: *const c_char) -> i32 {
    guard(CARTHAGO_ERR_INTERNAL, || {
        let ticket = if player_ticket.is_null() {
            String::new()
        } else {
            match unsafe { str_arg(player_ticket, MAX_TICKET) } {
                Some(t) if t.is_empty() || is_id(&t) => t,
                _ => return CARTHAGO_ERR_INVALID_ARG,
            }
        };
        let Some(rt) = runtime() else {
            return CARTHAGO_ERR_NOT_INITIALIZED;
        };
        rt.set_player_ticket(ticket);
        CARTHAGO_OK
    })
}

/// Copies the hex id of this device's key (32 hex chars + NUL). Returns
/// `CARTHAGO_ERR_NOT_READY` until the SDK thread has opened the device identity.
///
/// # Safety
/// `len` must be valid; `buf` must have room for `*len` bytes (or be null to query size).
#[no_mangle]
pub unsafe extern "C" fn carthago_get_device_id(buf: *mut c_char, len: *mut usize) -> i32 {
    guard(CARTHAGO_ERR_INTERNAL, || {
        let Some(len) = (unsafe { len.as_mut() }) else {
            return CARTHAGO_ERR_INVALID_ARG;
        };
        let Some(rt) = runtime() else {
            return CARTHAGO_ERR_NOT_INITIALIZED;
        };
        let Some(id) = rt.device_id() else {
            return CARTHAGO_ERR_NOT_READY;
        };
        let need = id.len() + 1;
        if buf.is_null() || *len < need {
            *len = need;
            return CARTHAGO_ERR_BUFFER_TOO_SMALL;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(id.as_ptr(), buf.cast::<u8>(), id.len());
            *buf.add(id.len()) = 0;
        }
        *len = id.len();
        CARTHAGO_OK
    })
}

/// Copies the current session token (NUL-terminated). On `CARTHAGO_ERR_BUFFER_TOO_SMALL`, `*len`
/// is set to the required size including the NUL.
///
/// # Safety
/// `len` must be valid; `buf` must have room for `*len` bytes (or be null to query the size).
#[no_mangle]
pub unsafe extern "C" fn carthago_get_session_token(buf: *mut c_char, len: *mut usize) -> i32 {
    guard(CARTHAGO_ERR_INTERNAL, || {
        let Some(len) = (unsafe { len.as_mut() }) else {
            return CARTHAGO_ERR_INVALID_ARG;
        };
        let Some(rt) = runtime() else {
            return CARTHAGO_ERR_NOT_INITIALIZED;
        };
        let Some(tok) = rt.token() else {
            return CARTHAGO_ERR_NO_SESSION;
        };
        let need = tok.len() + 1;
        if buf.is_null() || *len < need {
            *len = need;
            return CARTHAGO_ERR_BUFFER_TOO_SMALL;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(tok.as_ptr(), buf.cast::<u8>(), tok.len());
            *buf.add(tok.len()) = 0;
        }
        *len = tok.len();
        CARTHAGO_OK
    })
}

/// After a session request was refused with `CARTHAGO_ERR_BANNED`: copies the ban's
/// reference (NUL-terminated), which is all a player is told and can quote to the studio.
/// `signed`/`signed_len` are optional: when given, the gateway's signed refusal is copied
/// there for passing on to the game's server. On `CARTHAGO_ERR_BUFFER_TOO_SMALL`, `*len` and
/// `*signed_len` are the sizes needed. `CARTHAGO_ERR_NOT_BANNED` when the last request was
/// not refused for a ban.
///
/// # Safety
/// `len` must be valid; `reference` must have room for `*len` bytes (or be null to query
/// the size). `signed`, if not null, must have room for `*signed_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn carthago_get_ban(
    reference: *mut c_char,
    len: *mut usize,
    signed: *mut u8,
    signed_len: *mut usize,
) -> i32 {
    guard(CARTHAGO_ERR_INTERNAL, || {
        let Some(len) = (unsafe { len.as_mut() }) else {
            return CARTHAGO_ERR_INVALID_ARG;
        };
        let Some(rt) = runtime() else {
            return CARTHAGO_ERR_NOT_INITIALIZED;
        };
        let Some(ban) = rt.ban() else {
            return CARTHAGO_ERR_NOT_BANNED;
        };
        let need = ban.reference.len() + 1;
        let signed_len = unsafe { signed_len.as_mut() };
        let signed_short = signed_len
            .as_ref()
            .is_some_and(|l| signed.is_null() || **l < ban.signed.len());
        if reference.is_null() || *len < need || signed_short {
            *len = need;
            if let Some(l) = signed_len {
                *l = ban.signed.len();
            }
            return CARTHAGO_ERR_BUFFER_TOO_SMALL;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(
                ban.reference.as_ptr(),
                reference.cast::<u8>(),
                ban.reference.len(),
            );
            *reference.add(ban.reference.len()) = 0;
        }
        *len = ban.reference.len();
        if let Some(l) = signed_len {
            unsafe { std::ptr::copy_nonoverlapping(ban.signed.as_ptr(), signed, ban.signed.len()) };
            *l = ban.signed.len();
        }
        CARTHAGO_OK
    })
}

/// Per-frame call from the game thread. Never blocks and never scans on the caller.
#[no_mangle]
pub extern "C" fn carthago_tick() {
    guard((), || {
        let g = match RT.try_read() {
            Ok(g) => g,
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return,
        };
        if let Some(rt) = g.as_ref() {
            rt.tick();
        }
    })
}

/// `CarthagoActivity`; a value this library does not know counts as gameplay.
#[no_mangle]
pub extern "C" fn carthago_set_activity(activity: u32) {
    guard((), || {
        let a = match activity {
            CARTHAGO_MENU => Activity::Menu,
            CARTHAGO_LOADING => Activity::Loading,
            _ => Activity::Gameplay,
        };
        if let Some(rt) = runtime() {
            rt.set_activity(a);
        }
    })
}

/// Requests an immediate heartbeat (heartbeats are otherwise automatic and jittered).
#[no_mangle]
pub extern "C" fn carthago_heartbeat_now() -> i32 {
    guard(CARTHAGO_ERR_INTERNAL, || match runtime() {
        Some(rt) => {
            rt.heartbeat_now();
            CARTHAGO_OK
        }
        None => CARTHAGO_ERR_NOT_INITIALIZED,
    })
}

/// # Safety
/// `out` must point to an `CarthagoStatus` with `struct_size` set.
#[no_mangle]
pub unsafe extern "C" fn carthago_get_status(out: *mut CarthagoStatus) -> i32 {
    guard(CARTHAGO_ERR_INTERNAL, || {
        if out.is_null() {
            return CARTHAGO_ERR_INVALID_ARG;
        }
        // Only the size field is read before it is known how much the caller allocated.
        if (unsafe { out.cast::<u32>().read_unaligned() } as usize) < size_of::<CarthagoStatus>() {
            return CARTHAGO_ERR_ABI_MISMATCH;
        }
        let Some(rt) = runtime() else {
            return CARTHAGO_ERR_NOT_INITIALIZED;
        };
        let s = rt.status();
        let status = CarthagoStatus {
            struct_size: size_of::<CarthagoStatus>() as u32,
            state: s.state,
            trust_level: s.trust_level,
            session_epoch: s.session_epoch,
            attest_flags: s.attest_flags,
            heartbeats_sent: s.heartbeats_sent,
            heartbeats_acked: s.heartbeats_acked,
            last_ack_age_ms: s.last_ack_age_ms,
            sched_worker_cpu_ns: s.sched_worker_cpu_ns,
            sched_slices: s.sched_slices,
            frames: s.frames,
        };
        unsafe { out.write_unaligned(status) };
        CARTHAGO_OK
    })
}

/// Informational: the gateway ended this client's session. The game server enforces kicks.
#[no_mangle]
pub extern "C" fn carthago_set_kick_callback(cb: Option<CarthagoKickCb>, user: *mut c_void) {
    guard((), || {
        let Some(rt) = runtime() else { return };
        let user = UserPtr(user);
        rt.set_kick_callback(cb.map(|f| {
            Arc::new(move |reason: &str| {
                let user = user;
                if let Ok(c) = CString::new(reason.replace('\0', " ")) {
                    unsafe { f(c.as_ptr(), user.0) };
                }
            }) as carthago_core::KickFn
        }));
    })
}

/// What happens to the session after it was established: the SDK is reconnecting, a new
/// session with a new token replaced the lost one, the SDK gave up, or the gateway changed
/// the trust level. `cb` runs on the SDK thread; `event` is valid for the duration of the
/// call.
#[no_mangle]
pub extern "C" fn carthago_set_session_callback(
    cb: Option<CarthagoSessionEventCb>,
    user: *mut c_void,
) {
    guard((), || {
        let Some(rt) = runtime() else { return };
        let user = UserPtr(user);
        rt.set_session_callback(cb.map(|f| {
            Arc::new(move |e: &carthago_core::SessionEvent| {
                let user = user;
                let c = c_session_event(e);
                unsafe { f(&c, user.0) };
            }) as carthago_core::SessionEventFn
        }));
    })
}

/// The gateway flagged this session. `cb` runs on the SDK thread; `notice` is valid for the
/// duration of the call. Nothing else happens: the session stays up and what the game shows
/// or does is its own decision.
#[no_mangle]
pub extern "C" fn carthago_set_notice_callback(cb: Option<CarthagoNoticeCb>, user: *mut c_void) {
    guard((), || {
        let Some(rt) = runtime() else { return };
        let user = UserPtr(user);
        rt.set_notice_callback(cb.map(|f| {
            Arc::new(move |n: &carthago_core::Notice| {
                let user = user;
                let c = c_notice(n);
                unsafe { f(&c, user.0) };
            }) as carthago_core::NoticeFn
        }));
    })
}

/// Takes the oldest notice not yet taken: `CARTHAGO_OK` and `*out` filled, or
/// `CARTHAGO_ERR_NO_NOTICE`. For a game that polls from its own thread; notices are queued
/// whether or not a callback is set. `signed`/`signed_len` are optional: when given, the
/// signed notice is copied there for passing on to the game's server (`*signed_len`: in =
/// buffer size, out = length). On `CARTHAGO_ERR_BUFFER_TOO_SMALL`, `*signed_len` is the
/// size needed and the notice is returned again by the next call.
///
/// # Safety
/// `out` must point to a `CarthagoNotice` with `struct_size` set. `signed`, if not null,
/// must have room for `*signed_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn carthago_poll_notice(
    out: *mut CarthagoNotice,
    signed: *mut u8,
    signed_len: *mut usize,
) -> i32 {
    guard(CARTHAGO_ERR_INTERNAL, || {
        let Some(out) = (unsafe { out.as_mut() }) else {
            return CARTHAGO_ERR_INVALID_ARG;
        };
        if (out.struct_size as usize) < size_of::<CarthagoNotice>() {
            return CARTHAGO_ERR_ABI_MISMATCH;
        }
        let Some(rt) = runtime() else {
            return CARTHAGO_ERR_NOT_INITIALIZED;
        };
        let mut held = HELD_NOTICE.lock().unwrap_or_else(|e| e.into_inner());
        let Some(n) = held.take().or_else(|| rt.poll_notice()) else {
            return CARTHAGO_ERR_NO_NOTICE;
        };
        if let Some(len) = unsafe { signed_len.as_mut() } {
            if signed.is_null() || *len < n.signed.len() {
                *len = n.signed.len();
                *held = Some(n);
                return CARTHAGO_ERR_BUFFER_TOO_SMALL;
            }
            unsafe { std::ptr::copy_nonoverlapping(n.signed.as_ptr(), signed, n.signed.len()) };
            *len = n.signed.len();
        }
        *out = c_notice(&n);
        CARTHAGO_OK
    })
}

#[no_mangle]
pub extern "C" fn carthago_shutdown() {
    guard((), || {
        let rt = RT.write().unwrap_or_else(|e| e.into_inner()).take();
        HELD_NOTICE.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(rt) = rt {
            rt.shutdown();
        }
    })
}

/// Test hook (feature `dev-hooks`): keep the connection but stop heartbeating.
#[cfg(feature = "dev-hooks")]
#[no_mangle]
pub extern "C" fn carthago_dev_suppress_heartbeats(on: i32) {
    guard((), || {
        if let Some(rt) = runtime() {
            rt.suppress_heartbeats(on != 0);
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    fn cfg(key: &CStr) -> CarthagoConfig {
        CarthagoConfig {
            abi_version: CARTHAGO_ABI_VERSION,
            struct_size: size_of::<CarthagoConfig>() as u32,
            tenant_id: c"demo".as_ptr(),
            build_id: c"test".as_ptr(),
            gateway_url: c"ws://127.0.0.1:1/v1/client".as_ptr(),
            server_identity_key_hex: key.as_ptr(),
            log: None,
            log_user: std::ptr::null_mut(),
            flags: CARTHAGO_FLAG_NO_TPM,
            tls_pins_hex: std::ptr::null(),
            reconnect_max_attempts: 0,
            yara_rules: std::ptr::null(),
        }
    }

    #[test]
    fn a_notice_keeps_its_layout_and_values() {
        assert_eq!(size_of::<CarthagoNotice>(), 56);
        assert_eq!(std::mem::offset_of!(CarthagoNotice, issued_at_ms), 16);
        assert_eq!(std::mem::offset_of!(CarthagoNotice, notice_id), 24);
        assert_eq!(std::mem::offset_of!(CarthagoNotice, session_id), 40);
        assert_eq!(
            [
                CARTHAGO_NOTICE_TEST,
                CARTHAGO_NOTICE_GAME_INTEGRITY,
                CARTHAGO_NOTICE_DEBUGGER,
                CARTHAGO_NOTICE_TIME_MANIPULATION,
                CARTHAGO_NOTICE_AIM_ASSISTANCE,
                CARTHAGO_NOTICE_VISIBILITY
            ],
            [1, 2, 3, 4, 5, 6]
        );
        assert_eq!(
            [
                CARTHAGO_NOTICE_SEVERITY_NOTICE,
                CARTHAGO_NOTICE_SEVERITY_HIGH,
                CARTHAGO_NOTICE_SEVERITY_CRITICAL
            ],
            [1, 2, 3]
        );
        let n = carthago_core::Notice {
            notice_id: [7; 16],
            session_id: [9; 16],
            tenant_id: "demo".into(),
            player_id_hash: "p".into(),
            issued_at_ms: 1_794_225_800_000,
            category: CARTHAGO_NOTICE_AIM_ASSISTANCE,
            severity: CARTHAGO_NOTICE_SEVERITY_HIGH,
            signed: vec![1, 2, 3],
        };
        let c = c_notice(&n);
        assert_eq!(
            (c.struct_size, c.category, c.severity, c.issued_at_ms),
            (56, 5, 2, 1_794_225_800_000)
        );
        assert_eq!((c.notice_id, c.session_id), ([7; 16], [9; 16]));
    }

    #[test]
    fn rejects_bad_config_and_reports_uninitialized() {
        let good_key = c"290184ec194e65f6578796e87f8cd2c3beaa96857a0d883c19ee85b71781a548";
        unsafe {
            assert_eq!(carthago_init(std::ptr::null()), CARTHAGO_ERR_INVALID_ARG);
            let mut c = cfg(good_key);
            c.abi_version = 2;
            assert_eq!(carthago_init(&c), CARTHAGO_ERR_ABI_MISMATCH);
            let mut c = cfg(good_key);
            c.struct_size = 8;
            assert_eq!(carthago_init(&c), CARTHAGO_ERR_ABI_MISMATCH);
            let mut c = cfg(good_key);
            c.tls_pins_hex = c"not-hex".as_ptr();
            assert_eq!(carthago_init(&c), CARTHAGO_ERR_INVALID_ARG);
            assert_eq!(carthago_init(&cfg(c"zz")), CARTHAGO_ERR_INVALID_ARG);
            let mut c = cfg(good_key);
            c.tenant_id = std::ptr::null();
            assert_eq!(carthago_init(&c), CARTHAGO_ERR_INVALID_ARG);

            let mut len = 0usize;
            assert_eq!(
                carthago_get_session_token(std::ptr::null_mut(), &mut len),
                CARTHAGO_ERR_NOT_INITIALIZED
            );
            assert_eq!(
                carthago_begin_session(c"p".as_ptr(), None, std::ptr::null_mut()),
                CARTHAGO_ERR_NOT_INITIALIZED
            );
            carthago_tick();
            carthago_shutdown();

            assert_eq!(carthago_init(&cfg(good_key)), CARTHAGO_OK);
            assert_eq!(
                carthago_init(&cfg(good_key)),
                CARTHAGO_ERR_ALREADY_INITIALIZED
            );
            assert_eq!(
                carthago_get_session_token(std::ptr::null_mut(), &mut len),
                CARTHAGO_ERR_NO_SESSION
            );
            assert_eq!(
                carthago_begin_session(c"".as_ptr(), None, std::ptr::null_mut()),
                CARTHAGO_ERR_INVALID_ARG
            );
            assert_eq!(
                carthago_begin_session_with_ticket(
                    c"p".as_ptr(),
                    c"".as_ptr(),
                    None,
                    std::ptr::null_mut()
                ),
                CARTHAGO_ERR_INVALID_ARG
            );
            assert_eq!(
                carthago_set_player_ticket(c"has space".as_ptr()),
                CARTHAGO_ERR_INVALID_ARG
            );
            assert_eq!(carthago_set_player_ticket(c"ct1.ok".as_ptr()), CARTHAGO_OK);
            assert_eq!(carthago_set_player_ticket(std::ptr::null()), CARTHAGO_OK);
            let mut dev = [0i8; 64];
            let mut dev_len = dev.len();
            let mut got_dev = CARTHAGO_ERR_NOT_READY;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
            while std::time::Instant::now() < deadline {
                dev_len = dev.len();
                got_dev = carthago_get_device_id(dev.as_mut_ptr(), &mut dev_len);
                if got_dev != CARTHAGO_ERR_NOT_READY {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            assert_eq!(got_dev, CARTHAGO_OK);
            assert_eq!(dev_len, 32);
            let mut small = 4usize;
            assert_eq!(
                carthago_get_device_id(dev.as_mut_ptr(), &mut small),
                CARTHAGO_ERR_BUFFER_TOO_SMALL
            );
            assert_eq!(small, 33);
            let mut notice = CarthagoNotice {
                struct_size: size_of::<CarthagoNotice>() as u32,
                ..Default::default()
            };
            assert_eq!(
                carthago_poll_notice(&mut notice, std::ptr::null_mut(), std::ptr::null_mut()),
                CARTHAGO_ERR_NO_NOTICE
            );
            assert_eq!(
                carthago_poll_notice(
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut()
                ),
                CARTHAGO_ERR_INVALID_ARG
            );
            notice.struct_size = 8;
            assert_eq!(
                carthago_poll_notice(&mut notice, std::ptr::null_mut(), std::ptr::null_mut()),
                CARTHAGO_ERR_ABI_MISMATCH
            );
            carthago_set_notice_callback(None, std::ptr::null_mut());
            let mut st = CarthagoStatus {
                struct_size: size_of::<CarthagoStatus>() as u32,
                ..Default::default()
            };
            assert_eq!(carthago_get_status(&mut st), CARTHAGO_OK);
            st.struct_size = 4;
            assert_eq!(carthago_get_status(&mut st), CARTHAGO_ERR_ABI_MISMATCH);
            for _ in 0..100 {
                carthago_tick();
            }
            carthago_shutdown();
            assert_eq!(
                carthago_get_session_token(std::ptr::null_mut(), &mut len),
                CARTHAGO_ERR_NOT_INITIALIZED
            );

            // A caller built against the header without tls_pins_hex is still accepted;
            // the garbage past its struct_size is never read.
            let mut c = cfg(good_key);
            c.struct_size = CARTHAGO_CONFIG_MIN_SIZE as u32;
            c.tls_pins_hex = c"not-hex".as_ptr();
            assert_eq!(carthago_init(&c), CARTHAGO_OK);
            carthago_shutdown();
            // The same caller's struct really is shorter: only its own bytes are read.
            let old =
                std::slice::from_raw_parts((&raw const c).cast::<u8>(), CARTHAGO_CONFIG_MIN_SIZE)
                    .to_vec();
            let copy = read_config(old.as_ptr().cast()).ok().unwrap();
            assert!(
                copy.tls_pins_hex.is_null()
                    && copy.tenant_id == c.tenant_id
                    && copy.flags == c.flags
            );

            // Oversized or unprintable strings are refused before anything is started.
            let long = CString::new("a".repeat(MAX_ID + 1)).unwrap();
            let longest = CString::new("a".repeat(MAX_ID)).unwrap();
            for bad in [long.as_c_str(), c"line\nbreak", c""] {
                let mut c = cfg(good_key);
                c.tenant_id = bad.as_ptr();
                assert_eq!(
                    carthago_init(&c),
                    CARTHAGO_ERR_INVALID_ARG,
                    "tenant {bad:?}"
                );
            }
            let mut c = cfg(good_key);
            c.build_id = long.as_ptr();
            assert_eq!(carthago_init(&c), CARTHAGO_ERR_INVALID_ARG);
            let url = CString::new(format!("ws://127.0.0.1:1/{}", "a".repeat(MAX_URL))).unwrap();
            let mut c = cfg(good_key);
            c.gateway_url = url.as_ptr();
            assert_eq!(carthago_init(&c), CARTHAGO_ERR_INVALID_ARG);
            let mut c = cfg(good_key);
            c.tenant_id = longest.as_ptr();
            assert_eq!(carthago_init(&c), CARTHAGO_OK);
            for bad in [long.as_c_str(), c"has space", c"\x01"] {
                assert_eq!(
                    carthago_begin_session(bad.as_ptr(), None, std::ptr::null_mut()),
                    CARTHAGO_ERR_INVALID_ARG,
                    "player {bad:?}"
                );
            }
            carthago_shutdown();
            assert_eq!(str_arg(c"abc".as_ptr(), 3).as_deref(), Some("abc"));
            assert_eq!(str_arg(c"abcd".as_ptr(), 3), None);
            assert_eq!(str_arg(std::ptr::null(), 3), None);

            // A status struct smaller than the current one is not written to.
            let mut small = [u32::MAX; 2];
            small[0] = 8;
            assert_eq!(
                carthago_get_status(small.as_mut_ptr().cast()),
                CARTHAGO_ERR_ABI_MISMATCH
            );
            assert_eq!(small, [8, u32::MAX]);
            let mut c = cfg(good_key);
            let pins = CString::new(format!("{},{}", "ab".repeat(32), "cd".repeat(32))).unwrap();
            c.tls_pins_hex = pins.as_ptr();
            assert_eq!(carthago_init(&c), CARTHAGO_OK);
            carthago_shutdown();

            // Comma-separated current,backup server identity keys are accepted; malformed pairs are rejected.
            let backup = carthago_crypto::SigningKey::from_bytes(&[0x77; 32]).verifying_key();
            let pair = CString::new(format!(
                "{},{}",
                good_key.to_str().unwrap(),
                hex::encode(backup.as_bytes())
            ))
            .unwrap();
            let c = cfg(pair.as_c_str());
            assert_eq!(carthago_init(&c), CARTHAGO_OK);
            carthago_shutdown();
            let bad_pair = CString::new(format!("{},", good_key.to_str().unwrap())).unwrap();
            let c = cfg(bad_pair.as_c_str());
            assert_eq!(carthago_init(&c), CARTHAGO_ERR_INVALID_ARG);

            // Oversized YARA rule source is rejected immediately; valid synthetic source is accepted.
            let huge_yara = CString::new("a".repeat(MAX_YARA_RULES + 1)).unwrap();
            let mut c = cfg(good_key);
            c.yara_rules = huge_yara.as_ptr();
            assert_eq!(carthago_init(&c), CARTHAGO_ERR_INVALID_ARG);
            let mut c = cfg(good_key);
            c.yara_rules = c"rule synthetic_init { condition: false }".as_ptr();
            assert_eq!(carthago_init(&c), CARTHAGO_OK);
            carthago_shutdown();
        }
    }
}

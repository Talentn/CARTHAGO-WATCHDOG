//! Client SDK runtime behind `carthago_sentinel.dll` (plan §3.1): one SDK thread owns the device
//! identity and the gateway session (handshake, heartbeats), the budgeted scan scheduler runs
//! on its own worker, and the game thread only calls [`Runtime::tick`].

pub mod ban;
pub mod device;
pub mod notice;
pub mod session;

use std::collections::VecDeque;
use std::net::{Shutdown, TcpStream};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering::Relaxed};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, TryLockError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use carthago_crypto::VerifyingKey;
use carthago_proto::v1 as pb;
use carthago_sched::{Activity, Scheduler};
use tungstenite::Message as WsMessage;

pub use ban::BanRefusal;
use device::DeviceIdentity;
pub use notice::Notice;

pub use carthago_harden::Profile as MitigationProfile;

pub type LogFn = Arc<dyn Fn(u8, &str) + Send + Sync>;

pub const LOG_DEBUG: u8 = 0;
pub const LOG_INFO: u8 = 1;
pub const LOG_WARN: u8 = 2;
pub const LOG_ERROR: u8 = 3;

/// Maximum UTF-8 byte length accepted for studio-supplied YARA rule source.
pub const MAX_YARA_SOURCE_BYTES: usize = carthago_scan::yara::DEFAULT_MAX_SOURCE_BYTES;

pub struct Config {
    pub tenant_id: String,
    pub build_id: String,
    pub gateway_url: String,
    pub server_identity: VerifyingKey,
    /// Optional backup gateway identity keys accepted during key rotation (BE-07).
    pub server_identity_backups: Vec<VerifyingKey>,
    /// Pinned gateway TLS keys (SHA-256 of the SPKI); required for a wss:// gateway_url.
    pub tls_pins: Vec<carthago_net::Pin>,
    pub allow_tpm: bool,
    pub log: Option<LogFn>,
    /// Process mitigation profile applied at init (plan §6.3).
    pub mitigations: MitigationProfile,
    /// Low-level mouse hook for injected-input statistics (plan §6.1).
    pub input_monitor: bool,
    /// Scan jobs to run instead of the in-process Phase 1 set. `None` for a game that links
    /// the SDK; a companion beside a game passes `carthago_scan::external::jobs`.
    pub jobs: Option<JobFactory>,
    /// What to do when an established session loses its connection: `None` ends the
    /// session (state [`State::Disconnected`]), as the SDK always did; a policy makes the
    /// SDK open a new session for the same player by itself.
    pub reconnect: Option<Reconnect>,
    /// Optional studio-supplied YARA rule source compiled on the SDK thread and executed
    /// incrementally over the game process (loaded modules and allowed executable memory).
    /// `None` disables YARA scanning.
    pub yara_rules: Option<String>,
}

/// Automatic reconnection after an established session lost its connection to the gateway.
/// Each attempt is a full handshake: the session that comes back is a new one, with a new
/// id and a new token ([`SessionEvent::Restored`]), which the game hands to its server
/// again. A kick, a ban and a shutdown are never followed by an attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reconnect {
    /// Attempts after one loss before the SDK gives up (state [`State::Disconnected`]).
    pub max_attempts: u32,
    /// Wait before the first attempt; doubled for each further one, up to `max_delay`.
    /// Every wait is spread over 0.5 to 1.5 times its length, so that the clients of a
    /// gateway that restarted do not all return in the same instant.
    pub base_delay: Duration,
    pub max_delay: Duration,
}

impl Reconnect {
    pub fn attempts(max_attempts: u32) -> Self {
        Self {
            max_attempts,
            base_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(30),
        }
    }

    /// The wait before attempt `attempt` (1 for the first), for a `roll` in 0..=1.
    fn delay(&self, attempt: u32, roll: f64) -> Duration {
        let doubled = self
            .base_delay
            .saturating_mul(1u32 << attempt.saturating_sub(1).min(16));
        doubled
            .min(self.max_delay)
            .mul_f64(0.5 + roll.clamp(0.0, 1.0))
    }
}

/// Builds the scheduler's job set on the SDK thread.
pub type JobFactory = Box<dyn FnOnce() -> Vec<Box<dyn carthago_sched::Job>> + Send + Sync>;

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Idle = 0,
    Connecting = 1,
    Active = 2,
    Kicked = 3,
    Failed = 4,
    Disconnected = 5,
    /// The gateway refused the session because the account or this device's key is
    /// banned; [`Runtime::ban`] has the refusal. Asking again gives the same answer until
    /// the studio lifts the ban.
    Banned = 6,
    /// The connection of an established session was lost and the SDK is opening a new
    /// session by itself ([`Config::reconnect`]). The last token is still handed out; it
    /// names a session the gateway is about to end.
    Reconnecting = 7,
}

/// What happened to the session after it was first established. Delivered on the SDK
/// thread to [`Runtime::set_session_callback`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    /// The connection was lost; attempt `attempt` to open a new session is about to start.
    Reconnecting { attempt: u32 },
    /// A new session replaced the lost one. [`Runtime::token`] and
    /// [`Runtime::session_id`] are the new ones: the game sends the token to its server.
    Restored { trust_level: u32, attest_flags: u64 },
    /// The session is over and the SDK stopped trying: every attempt failed, or the
    /// gateway now refuses the player as banned ([`Runtime::ban`]).
    Lost,
    /// The gateway changed the session's trust level or flags (an attestation that was
    /// not renewed in time, or was renewed again). The token was replaced with it.
    TrustChanged { trust_level: u32, attest_flags: u64 },
}

pub type SessionEventFn = Arc<dyn Fn(&SessionEvent) + Send + Sync>;

#[derive(Debug, Clone)]
pub struct SessionReady {
    pub trust_level: u32,
    pub attest_flags: u64,
    pub notes: Vec<String>,
    pub player_bound: bool,
}

pub type ReadyFn = Box<dyn FnOnce(Result<SessionReady, String>) + Send>;
pub type KickFn = Arc<dyn Fn(&str) + Send + Sync>;

/// Everything behind these locks stays valid if a thread panicked while holding one, so a
/// poisoned lock is taken over instead of spreading the panic to the game's threads.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `None` only while another thread holds the lock.
fn try_lock<T>(m: &Mutex<T>) -> Option<MutexGuard<'_, T>> {
    match m.try_lock() {
        Ok(g) => Some(g),
        Err(TryLockError::Poisoned(e)) => Some(e.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    }
}

/// The session callback, called exactly once: with the outcome, or with an error if the
/// request is dropped unanswered (shutdown, or a panic on the SDK thread), so the game is
/// never left waiting for it.
struct Ready(Option<ReadyFn>);

impl Ready {
    fn call(&mut self, r: Result<SessionReady, String>) {
        if let Some(f) = self.0.take() {
            f(r);
        }
    }
}

impl Drop for Ready {
    fn drop(&mut self) {
        self.call(Err("session request abandoned".into()));
    }
}

pub type NoticeFn = Arc<dyn Fn(&Notice) + Send + Sync>;

/// Notices kept for [`Runtime::poll_notice`]; the gateway sends one per category.
const NOTICE_QUEUE: usize = 8;

enum Cmd {
    Begin {
        player_id_hash: String,
        player_ticket: String,
        on_ready: Ready,
    },
}

struct Inner {
    cfg: Config,
    jobs: Mutex<Option<JobFactory>>,
    device_id: OnceLock<String>,
    session_id: Mutex<String>,
    sched: Mutex<Option<Scheduler>>,
    state: AtomicU32,
    token: Mutex<String>,
    player_bound: AtomicBool,
    pending_ticket: Mutex<Option<String>>,
    trust_level: AtomicU32,
    attest_flags: AtomicU64,
    frames: AtomicU64,
    heartbeats_sent: AtomicU64,
    heartbeats_acked: AtomicU64,
    last_ack: Mutex<Option<Instant>>,
    #[cfg(feature = "dev-hooks")]
    suppress_heartbeats: AtomicBool,
    heartbeat_now: AtomicBool,
    stop: AtomicBool,
    activity: AtomicU8,
    /// Set once the scheduler runs: the game thread sets the activity through it without
    /// taking the scheduler's lock.
    activity_handle: OnceLock<carthago_sched::ActivityHandle>,
    /// The scheduler's counters as of the last heartbeat or status call that could read
    /// them, for a status call that finds the scheduler busy.
    sched_cpu_ns: AtomicU64,
    sched_slices: AtomicU64,
    /// Counts the sessions established so far (the first one and every restored one).
    session_epoch: AtomicU32,
    session_cb: Mutex<Option<SessionEventFn>>,
    kick_cb: Mutex<Option<KickFn>>,
    /// The socket of the session in progress; shutdown closes it to end a blocked read.
    conn: Mutex<Option<TcpStream>>,
    notice_cb: Mutex<Option<NoticeFn>>,
    notices: Mutex<VecDeque<Notice>>,
    /// The refusal of the last session request, if that was refused for a ban.
    ban: Mutex<Option<BanRefusal>>,
    /// Findings produced outside the scheduler (mitigation outcome), sent with the next heartbeat.
    startup_findings: Mutex<Vec<pb::Finding>>,
    /// Heartbeat numbering, the echoed server timestamp and the open scan challenges.
    link: Mutex<carthago_scan::link::Link>,
    /// The scan scheduler could not be started: the gateway is told, so that the session
    /// is not taken for one that was scanned and found clean.
    scanner_unavailable: AtomicBool,
    /// Which SDK build this is (carthago_scan::selfcheck::code_id); empty when the SDK's
    /// file could not be read.
    sdk_code_id: Mutex<Vec<u8>>,
    #[cfg(windows)]
    input: Mutex<Option<carthago_scan::input::InputMonitor>>,
}

impl Inner {
    fn log(&self, level: u8, msg: &str) {
        if let Some(l) = &self.cfg.log {
            l(level, msg);
        }
    }

    fn set_state(&self, s: State) {
        self.state.store(s as u32, Relaxed);
    }

    /// Tells the game what happened to its session. Like the kick callback, it is called
    /// without the lock held, so it may replace or clear itself, or shut the SDK down.
    fn session_event(&self, e: SessionEvent) {
        let cb = lock(&self.session_cb).clone();
        if let Some(cb) = cb {
            cb(&e);
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Status {
    pub state: u32,
    pub trust_level: u32,
    pub attest_flags: u64,
    pub heartbeats_sent: u64,
    pub heartbeats_acked: u64,
    /// Milliseconds since the last heartbeat ack (`u64::MAX` if none yet).
    pub last_ack_age_ms: u64,
    pub sched_worker_cpu_ns: u64,
    pub sched_slices: u64,
    pub frames: u64,
    /// Sessions established so far: it changes when a restored session brings a new token.
    pub session_epoch: u32,
}

pub struct Runtime {
    inner: Arc<Inner>,
    cmd: Mutex<Option<Sender<Cmd>>>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl Runtime {
    /// Returns immediately; the scheduler, TPM identity and keys are set up on the SDK thread.
    pub fn start(mut cfg: Config) -> std::io::Result<Self> {
        let jobs = cfg.jobs.take();
        let inner = Arc::new(Inner {
            cfg,
            jobs: Mutex::new(jobs),
            device_id: OnceLock::new(),
            session_id: Mutex::new(String::new()),
            sched: Mutex::new(None),
            state: AtomicU32::new(State::Idle as u32),
            token: Mutex::new(String::new()),
            player_bound: AtomicBool::new(false),
            pending_ticket: Mutex::new(None),
            trust_level: AtomicU32::new(0),
            attest_flags: AtomicU64::new(0),
            frames: AtomicU64::new(0),
            heartbeats_sent: AtomicU64::new(0),
            heartbeats_acked: AtomicU64::new(0),
            last_ack: Mutex::new(None),
            #[cfg(feature = "dev-hooks")]
            suppress_heartbeats: AtomicBool::new(false),
            heartbeat_now: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            activity: AtomicU8::new(Activity::Menu as u8),
            activity_handle: OnceLock::new(),
            sched_cpu_ns: AtomicU64::new(0),
            sched_slices: AtomicU64::new(0),
            session_epoch: AtomicU32::new(0),
            session_cb: Mutex::new(None),
            kick_cb: Mutex::new(None),
            conn: Mutex::new(None),
            notice_cb: Mutex::new(None),
            notices: Mutex::new(VecDeque::new()),
            ban: Mutex::new(None),
            startup_findings: Mutex::new(Vec::new()),
            link: Mutex::new(Default::default()),
            scanner_unavailable: AtomicBool::new(false),
            sdk_code_id: Mutex::new(Vec::new()),
            #[cfg(windows)]
            input: Mutex::new(None),
        });
        let (tx, rx) = channel();
        let i = inner.clone();
        let thread = std::thread::Builder::new()
            .name("carthago-sdk".into())
            .spawn(move || sdk_thread(i, rx))?;
        Ok(Self {
            inner,
            cmd: Mutex::new(Some(tx)),
            thread: Mutex::new(Some(thread)),
        })
    }

    pub fn begin_session(&self, player_id_hash: String, on_ready: ReadyFn) -> bool {
        self.begin_session_with_ticket(player_id_hash, String::new(), on_ready)
    }

    /// Starts a session using a studio-issued single-use player ticket. Required by
    /// gateways with the default ticket policy; see `carthago_server::TicketIssuer`.
    pub fn begin_session_with_ticket(
        &self,
        player_id_hash: String,
        player_ticket: String,
        on_ready: ReadyFn,
    ) -> bool {
        match lock(&self.cmd).as_ref() {
            Some(tx) => match tx.send(Cmd::Begin {
                player_id_hash,
                player_ticket,
                on_ready: Ready(Some(on_ready)),
            }) {
                Ok(()) => true,
                // Not accepted: the caller learns it from the return value, not the callback.
                Err(e) => {
                    let Cmd::Begin { mut on_ready, .. } = e.0;
                    on_ready.0.take();
                    false
                }
            },
            None => false,
        }
    }

    /// Supplies a fresh studio-issued player ticket for the next automatic reconnect
    /// attempt (or clears a pending one when empty), useful when a connection was lost
    /// longer than the previous session token's lifetime.
    pub fn set_player_ticket(&self, player_ticket: String) {
        *lock(&self.inner.pending_ticket) = (!player_ticket.is_empty()).then_some(player_ticket);
    }

    /// Hex id of this device's key (32 lowercase hex chars), available once the SDK thread
    /// has opened the device identity. Send this to the studio's login backend when
    /// requesting a device-bound player ticket.
    pub fn device_id(&self) -> Option<String> {
        self.inner.device_id.get().cloned()
    }

    /// Per-frame call: a counter and a non-blocking scheduler tick (skipped, never waited
    /// for, if the SDK thread is collecting heartbeat data at that instant).
    #[inline]
    pub fn tick(&self) {
        self.inner.frames.fetch_add(1, Relaxed);
        if let Some(mut g) = try_lock(&self.inner.sched) {
            if let Some(s) = g.as_mut() {
                s.tick();
            }
        }
    }

    /// Safe on the game thread: two atomic stores and a wake-up of the scan worker. It
    /// does not take the scheduler's lock, which the SDK thread holds while it puts a
    /// heartbeat together.
    #[inline]
    pub fn set_activity(&self, a: Activity) {
        self.inner.activity.store(a as u8, Relaxed);
        if let Some(h) = self.inner.activity_handle.get() {
            h.set(a);
        }
    }

    pub fn token(&self) -> Option<String> {
        let t = lock(&self.inner.token);
        (!t.is_empty()).then(|| t.clone())
    }

    /// Hex id of the established session, as a game server names it when it binds a match
    /// slot to this client.
    pub fn session_id(&self) -> Option<String> {
        let t = lock(&self.inner.session_id);
        (!t.is_empty()).then(|| t.clone())
    }

    /// Per scan job: passes completed, steps that went over their time, and whether the
    /// scheduler has stopped the job. For a companion's log.
    pub fn job_stats(&self) -> Vec<carthago_sched::JobStats> {
        try_lock(&self.inner.sched)
            .and_then(|g| g.as_ref().map(|s| s.stats().jobs))
            .unwrap_or_default()
    }

    pub fn status(&self) -> Status {
        let i = &self.inner;
        // The scheduler is busy while a heartbeat is put together: the counters of the
        // last reading are reported then, not zeros.
        if let Some(s) = try_lock(&i.sched)
            .as_ref()
            .and_then(|g| g.as_ref().map(|s| s.stats()))
        {
            i.sched_cpu_ns.store(s.worker_cpu_ns, Relaxed);
            i.sched_slices.store(s.slices, Relaxed);
        }
        let (cpu, slices) = (i.sched_cpu_ns.load(Relaxed), i.sched_slices.load(Relaxed));
        Status {
            state: i.state.load(Relaxed),
            trust_level: i.trust_level.load(Relaxed),
            attest_flags: i.attest_flags.load(Relaxed),
            heartbeats_sent: i.heartbeats_sent.load(Relaxed),
            heartbeats_acked: i.heartbeats_acked.load(Relaxed),
            last_ack_age_ms: lock(&i.last_ack).map_or(u64::MAX, |t| t.elapsed().as_millis() as u64),
            sched_worker_cpu_ns: cpu,
            sched_slices: slices,
            frames: i.frames.load(Relaxed),
            session_epoch: i.session_epoch.load(Relaxed),
        }
    }

    pub fn heartbeat_now(&self) {
        self.inner.heartbeat_now.store(true, Relaxed);
    }

    /// Test hook: stop sending heartbeats while staying connected (simulates a client whose
    /// anti-cheat traffic is blocked), so the gateway's deadline fires. It exists only in a
    /// build with the feature `dev-hooks`, which is never shipped.
    #[cfg(feature = "dev-hooks")]
    pub fn suppress_heartbeats(&self, on: bool) {
        self.inner.suppress_heartbeats.store(on, Relaxed);
    }

    pub fn set_kick_callback(&self, cb: Option<KickFn>) {
        *lock(&self.inner.kick_cb) = cb;
    }

    /// Called on the SDK thread when the session reconnects, is restored with a new token,
    /// is given up, or changes its trust level.
    pub fn set_session_callback(&self, cb: Option<SessionEventFn>) {
        *lock(&self.inner.session_cb) = cb;
    }

    /// Called on the SDK thread when the gateway reports that this session was flagged. The
    /// notice has been verified against the pinned server identity key and is about this
    /// session. It is information for the game's own screen; nothing else changes.
    pub fn set_notice_callback(&self, cb: Option<NoticeFn>) {
        *lock(&self.inner.notice_cb) = cb;
    }

    /// The oldest notice not yet taken, for a game that polls from its own thread instead
    /// of using the callback. Notices are queued whether or not a callback is set.
    pub fn poll_notice(&self) -> Option<Notice> {
        lock(&self.inner.notices).pop_front()
    }

    /// The gateway's refusal when the last session request was refused because the account
    /// or this device's key is banned (state [`State::Banned`]). It is verified against the
    /// pinned server identity key and carries a reference for the player to quote, never a
    /// reason. `None` once a later request gets a session.
    pub fn ban(&self) -> Option<BanRefusal> {
        lock(&self.inner.ban).clone()
    }

    /// Safe to call from any thread, including from a session or kick callback (which run
    /// on the SDK thread), and more than once.
    pub fn shutdown(&self) {
        self.inner.stop.store(true, Relaxed);
        lock(&self.cmd).take();
        // An established session sees `stop` within one read timeout and closes the
        // WebSocket itself, so the gateway gets a closing handshake. Give it that long
        // before the socket is cut underneath it.
        let deadline = Instant::now() + Duration::from_millis(300);
        while Instant::now() < deadline
            && lock(&self.thread)
                .as_ref()
                .is_some_and(|t| t.thread().id() != std::thread::current().id() && !t.is_finished())
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        // A handshake waiting on a silent gateway would otherwise hold the join below for
        // the socket timeout (30 s per read).
        if let Some(c) = lock(&self.inner.conn).take() {
            let _ = c.shutdown(Shutdown::Both);
        }
        if let Some(t) = lock(&self.thread).take() {
            // Called from a callback: the SDK thread cannot wait for itself. It ends on its
            // own once the callback returns, because `stop` is set.
            if t.thread().id() != std::thread::current().id() {
                let _ = t.join();
            }
        }
        let sched = lock(&self.inner.sched).take();
        if let Some(s) = sched {
            let _ = s.stop();
        }
        #[cfg(windows)]
        {
            let input = lock(&self.inner.input).take();
            if let Some(mut m) = input {
                m.stop();
            }
        }
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn sched_config() -> carthago_sched::Config {
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    carthago_sched::Config {
        // Scheduler spike: 2 ms slices cost up to one slice of frame time on 1-2 core
        // machines; 0.5 ms slices cut that at the same CPU.
        slice_target: if cores <= 2 {
            Duration::from_micros(500)
        } else {
            Duration::from_millis(2)
        },
        // Room for a first heartbeat's module inventory; findings are ~90 bytes each.
        findings_capacity: 256,
        ..Default::default()
    }
}

fn harden(inner: &Inner) {
    let profile = inner.cfg.mitigations;
    if profile == MitigationProfile::Off {
        return;
    }
    let o = carthago_harden::apply(profile);
    if o.failed != 0 {
        inner.log(
            LOG_WARN,
            &format!(
                "mitigation profile {profile:?}: applied {:#x}, refused {:#x}",
                o.applied, o.failed
            ),
        );
    }
    lock(&inner.startup_findings).push(pb::Finding {
        job: "mitigations".into(),
        code: pb::FindingCode::Mitigations as u32,
        a: o.applied,
        b: o.failed,
        detail: String::new(),
        file_sha256: Vec::new(),
        target: String::new(),
    });
}

#[cfg(windows)]
fn start_input_monitor(inner: &Inner) {
    if !inner.cfg.input_monitor {
        return;
    }
    match carthago_scan::input::InputMonitor::start() {
        Ok(m) => *lock(&inner.input) = Some(m),
        Err(e) => inner.log(LOG_WARN, &format!("input monitor not started: {e}")),
    }
}

fn sdk_thread(inner: Arc<Inner>, rx: Receiver<Cmd>) {
    let t0 = Instant::now();
    harden(&inner);
    let yara_rules = inner.cfg.yara_rules.as_deref().and_then(|src| {
        if src.trim().is_empty() {
            return None;
        }
        match carthago_scan::yara::RuleSet::compile(src) {
            Ok(rs) => {
                let fp = rs.source_sha256();
                inner.log(
                    LOG_INFO,
                    &format!(
                        "YARA rules compiled: {} rule(s), sha256={:02x}{:02x}{:02x}{:02x}..",
                        rs.rule_count(),
                        fp[0],
                        fp[1],
                        fp[2],
                        fp[3]
                    ),
                );
                Some(Arc::new(rs))
            }
            Err(e) => {
                inner.log(LOG_WARN, &format!("YARA rules rejected: {e}"));
                None
            }
        }
    });
    let jobs = match lock(&inner.jobs).take() {
        Some(custom) => custom(),
        None => {
            carthago_scan::phase1_jobs_with_yara(Arc::new(carthago_scan::detect_dirs()), yara_rules)
        }
    };
    // The worker itself answers the gateway's checks of the SDK's code, so a worker that
    // does not run cannot answer them.
    #[cfg(windows)]
    let responder: Option<Box<dyn carthago_sched::Responder>> =
        Some(Box::new(carthago_scan::jobs::SelfResponder::new()));
    #[cfg(not(windows))]
    let responder: Option<Box<dyn carthago_sched::Responder>> = None;
    match Scheduler::start_with(sched_config(), jobs, responder) {
        Ok(s) => {
            // The handle first, the game's latest value second: a call of set_activity
            // that comes in between is then applied by one side or the other.
            let handle = inner.activity_handle.get_or_init(|| s.activity_handle());
            handle.set(Activity::from_u8(inner.activity.load(Relaxed)));
            *lock(&inner.sched) = Some(s);
        }
        Err(e) => {
            inner.scanner_unavailable.store(true, Relaxed);
            inner.log(LOG_ERROR, &format!("scheduler start failed: {e}"));
        }
    }
    #[cfg(windows)]
    match carthago_scan::jobs::own_code_id() {
        Some(id) => *lock(&inner.sdk_code_id) = id.to_vec(),
        None => inner.log(
            LOG_WARN,
            "the SDK's own file could not be read: the gateway cannot check this build's code",
        ),
    }
    #[cfg(windows)]
    start_input_monitor(&inner);
    let t_sched = t0.elapsed();
    let device = match DeviceIdentity::open(&inner.cfg.tenant_id, inner.cfg.allow_tpm) {
        Ok((d, why)) => {
            let _ = inner.device_id.set(d.device_id());
            if let Some(why) = why {
                inner.log(
                    LOG_WARN,
                    &format!("using software device key (lower trust level): {why}"),
                );
            }
            Some(d)
        }
        Err(e) => {
            inner.log(LOG_ERROR, &format!("no device identity: {e}"));
            None
        }
    };
    inner.log(
        LOG_INFO,
        &format!(
            "SDK ready: scheduler {:.2} ms, device identity {} ms ({})",
            t_sched.as_secs_f64() * 1e3,
            (t0.elapsed() - t_sched).as_millis(),
            device
                .as_ref()
                .map_or("none", |d| if d.is_tpm() { "TPM" } else { "software" })
        ),
    );

    while let Ok(cmd) = rx.recv() {
        match cmd {
            Cmd::Begin {
                player_id_hash,
                player_ticket,
                mut on_ready,
            } => match &device {
                Some(d) => {
                    // A panic in one session must not end the SDK thread: later sessions
                    // would then be refused for the rest of the process.
                    if catch_unwind(AssertUnwindSafe(|| {
                        run_session(&inner, d, player_id_hash, player_ticket, &mut on_ready)
                    }))
                    .is_err()
                    {
                        inner.set_state(State::Failed);
                        inner.log(LOG_ERROR, "session ended by an internal error");
                    }
                    lock(&inner.conn).take();
                }
                None => on_ready.call(Err("no device identity".into())),
            },
        }
        if inner.stop.load(Relaxed) {
            break;
        }
    }
}

fn jitter(base: Duration, rng: &mut u64) -> Duration {
    *rng ^= *rng << 13;
    *rng ^= *rng >> 7;
    *rng ^= *rng << 17;
    let f = 0.8 + (*rng % 4001) as f64 / 10_000.0;
    base.mul_f64(f)
}

/// Findings per heartbeat; the rest wait for the next one (network budget, plan G2).
const HEARTBEAT_FINDINGS: usize = 96;

fn heartbeat(inner: &Inner) -> pb::Heartbeat {
    let t = carthago_scan::time::sample();
    let mut hb = pb::Heartbeat {
        activity: inner.activity.load(Relaxed) as u32,
        time: Some(pb::TimeSample {
            qpc_ns: t.qpc_ns,
            tick_count_ms: t.tick_count_ms,
            interrupt_time_100ns: t.interrupt_time_100ns,
        }),
        ..Default::default()
    };
    let mut link = lock(&inner.link);
    (hb.seq, hb.echo_server_ts_ms) = link.next_heartbeat();
    let mut scanner = pb::ScannerStatus {
        state: if inner.scanner_unavailable.load(Relaxed) {
            pb::ScannerState::Unavailable
        } else {
            pb::ScannerState::Running
        } as u32,
        answers_challenges: true,
        sdk_code_id: lock(&inner.sdk_code_id).clone(),
        ..Default::default()
    };
    hb.findings.append(&mut lock(&inner.startup_findings));
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut input_cpu_ns = 0;
    #[cfg(windows)]
    if inner.cfg.input_monitor {
        let c = carthago_scan::input::counters();
        hb.input = Some(pb::InputStats {
            mouse_events: c.mouse_events,
            injected: c.injected,
            lower_il_injected: c.lower_il_injected,
            focused_ms: c.focused_ms,
        });
        input_cpu_ns = carthago_scan::input::thread_cpu_ns();
    }
    if let Some(s) = lock(&inner.sched).as_mut() {
        let room = HEARTBEAT_FINDINGS.saturating_sub(hb.findings.len());
        let mut taken = s.take_findings();
        hb.findings
            .extend(taken.by_ref().take(room).map(|f| pb::Finding {
                job: f.job.into(),
                code: f.code,
                a: f.a,
                b: f.b,
                detail: f.detail.as_str().into(),
                file_sha256: f.file_sha256.map(Vec::from).unwrap_or_default(),
                target: f.target.as_str().into(),
            }));
        let rest: Vec<carthago_sched::Finding> = taken.collect();
        s.requeue_findings(rest);
        let st = s.stats();
        inner.sched_cpu_ns.store(st.worker_cpu_ns, Relaxed);
        inner.sched_slices.store(st.slices, Relaxed);
        hb.sched = Some(pb::SchedSummary {
            worker_cpu_ns: st.worker_cpu_ns,
            slices: st.slices,
            slice_cpu_max_ns: st.slice_cpu.max_ns,
            frames: inner.frames.load(Relaxed),
            jobs_quarantined: st.jobs.iter().filter(|j| j.quarantined).count() as u32,
            findings_dropped: st.findings_dropped,
            slice_overruns: st.slice_wall.count_above(3_000_000),
            input_thread_cpu_ns: input_cpu_ns,
        });
        hb.coverage = st
            .jobs
            .iter()
            .map(|j| pb::JobCoverage {
                job: j.name.into(),
                runs_completed: j.runs_completed,
                overruns: j.overruns,
                quarantined: j.quarantined,
                runs_failed: j.runs_failed,
                last_fail: j.last_fail,
                unavailable: j.unavailable,
                runs_aborted: j.runs_aborted_budget,
                panics: j.panics,
            })
            .collect();
        scanner.worker_ticks = st.worker_ticks;
        scanner.jobs = st.jobs.len() as u32;
        // Read from this thread, not the worker's: a suspended worker cannot say so itself.
        #[cfg(windows)]
        if let Some(h) = s.worker_handle() {
            scanner.worker_suspended = carthago_scan::win::suspend_count(h as _).unwrap_or(0);
        }
        hb.answers = link
            .answers(s.take_answers())
            .into_iter()
            .map(|a| pb::ScanAnswer {
                id: a.id,
                status: a.status,
                digest: a.digest,
                runs_completed: a.runs_completed,
                worker_ticks: a.worker_ticks,
            })
            .collect();
    }
    hb.scanner = Some(scanner);
    hb
}

/// Hands a scan challenge from the gateway to the scan worker. Without a worker nothing
/// answers, and the gateway records the challenge as missed.
fn take_challenge(inner: &Inner, c: pb::ScanChallenge) {
    let wire = carthago_scan::link::WireChallenge {
        id: c.id,
        kind: c.kind,
        nonce: c.nonce,
        job: c.job,
        rva: c.rva,
        length: c.length,
    };
    let Some(c) = lock(&inner.link).challenge(wire) else {
        return;
    };
    if let Some(s) = lock(&inner.sched).as_ref() {
        s.challenge(c);
    }
}

/// Tells the game its session was ended. The callback is called without the lock held, so
/// it may replace or clear itself, or shut the SDK down.
fn notify_kick(inner: &Inner, reason: &str) {
    let cb = lock(&inner.kick_cb).clone();
    if let Some(cb) = cb {
        cb(reason);
    }
}

/// How an established session ended.
enum End {
    /// The game shut the SDK down.
    Stop,
    /// The gateway ended the session. Never followed by a new one.
    Kicked,
    /// The connection was lost, or the gateway closed it without a kick.
    Lost,
}

/// Why a handshake gave no session.
enum OpenError {
    /// The gateway refused the player as banned; the refusal is stored for [`Runtime::ban`].
    Banned(String),
    /// Could not connect to the gateway (no bytes exchanged; an unused ticket is still fresh).
    Connect(String),
    Failed(String),
}

/// One handshake with the gateway. On success the session's token, id, trust level and
/// flags are the runtime's current ones and the state is [`State::Active`].
fn open_session(
    inner: &Inner,
    device: &DeviceIdentity,
    player_id_hash: &str,
    player_ticket: &str,
    resume_token: &str,
) -> Result<session::Established, OpenError> {
    let mut server_identities = Vec::with_capacity(1 + inner.cfg.server_identity_backups.len());
    server_identities.push(inner.cfg.server_identity);
    server_identities.extend(inner.cfg.server_identity_backups.iter().copied());
    let params = session::Params {
        gateway_url: inner.cfg.gateway_url.clone(),
        tenant_id: inner.cfg.tenant_id.clone(),
        build_id: inner.cfg.build_id.clone(),
        player_id_hash: player_id_hash.to_owned(),
        player_ticket: player_ticket.to_owned(),
        resume_token: resume_token.to_owned(),
        server_identities,
        tls_pins: inner.cfg.tls_pins.clone(),
    };
    let log = |l: u8, m: &str| inner.log(l, m);
    let on_tcp = |tcp: &TcpStream| {
        *lock(&inner.conn) = tcp.try_clone().ok();
        if inner.stop.load(Relaxed) {
            let _ = tcp.shutdown(Shutdown::Both);
        }
    };
    let est = match session::handshake(&params, device, &log, &on_tcp) {
        Ok(e) => e,
        Err(session::SessionError::Banned(refusal)) => {
            inner.log(
                LOG_ERROR,
                &format!(
                    "the gateway refused the session: banned (reference {})",
                    refusal.reference
                ),
            );
            let msg = format!("banned (reference {})", refusal.reference);
            *lock(&inner.ban) = Some(refusal);
            return Err(OpenError::Banned(msg));
        }
        Err(session::SessionError::Connect(e)) => return Err(OpenError::Connect(e)),
        Err(e) => return Err(OpenError::Failed(e.to_string())),
    };
    *lock(&inner.ban) = None;
    *lock(&inner.token) = est.session.session_token.clone();
    inner.player_bound.store(est.session.player_bound, Relaxed);
    *lock(&inner.session_id) = est
        .chan
        .session_id()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    inner.trust_level.store(est.session.trust_level, Relaxed);
    inner.attest_flags.store(est.session.attest_flags, Relaxed);
    lock(&inner.link).begin(est.server_ts_ms);
    // Answers the worker made for an earlier session belong to nobody now.
    if let Some(s) = lock(&inner.sched).as_ref() {
        s.take_answers();
    }
    inner.session_epoch.fetch_add(1, Relaxed);
    inner.set_state(State::Active);
    inner.log(LOG_INFO, &format!(
        "session established in {} ms (TPM evidence {} ms): trust_level {} attest_flags {:#x} [{}]; heartbeat every ~{:?}, deadline {:?}",
        est.handshake_ms, est.tpm_ms, est.session.trust_level, est.session.attest_flags,
        carthago_crypto::trust::flag_names(est.session.attest_flags).join(","), est.heartbeat_interval, est.heartbeat_timeout));
    for n in &est.session.notes {
        inner.log(LOG_INFO, &format!("gateway note: {n}"));
    }
    Ok(est)
}

/// The trust level and flags the SDK reports follow the token the gateway renewed: the
/// gateway lowers a session whose attestation was not renewed in time, and raises it
/// again. The token came over the session channel, which is authenticated under the pinned
/// identity key, so its claims are the gateway's; the client has no token keys and needs
/// none here. A token about another session changes nothing.
fn trust_follows_token(inner: &Inner, token: &str) {
    let Some(claims) = carthago_crypto::token::unverified_claims(token) else {
        return;
    };
    if claims.session_id != *lock(&inner.session_id) {
        inner.log(
            LOG_WARN,
            "the renewed token names another session: trust level left as it was",
        );
        return;
    }
    let old = (
        inner.trust_level.swap(claims.trust_level, Relaxed),
        inner.attest_flags.swap(claims.attest_flags, Relaxed),
    );
    if old != (claims.trust_level, claims.attest_flags) {
        inner.log(
            LOG_WARN,
            &format!(
                "the gateway changed this session's trust level: {} -> {}, attest_flags {:#x} [{}]",
                old.0,
                claims.trust_level,
                claims.attest_flags,
                carthago_crypto::trust::flag_names(claims.attest_flags).join(",")
            ),
        );
        inner.session_event(SessionEvent::TrustChanged {
            trust_level: claims.trust_level,
            attest_flags: claims.attest_flags,
        });
    }
}

/// A number in 0..1 from the session loop's generator.
fn roll(rng: &mut u64) -> f64 {
    *rng ^= *rng << 13;
    *rng ^= *rng >> 7;
    *rng ^= *rng << 17;
    (*rng % 10_001) as f64 / 10_000.0
}

/// Opens a new session for the same player after the connection was lost. `None` when
/// the SDK was shut down meanwhile, the player is now banned, or every attempt failed;
/// the state says which, and the game is told with [`SessionEvent::Lost`] unless it is
/// the one that shut the SDK down.
fn reopen(
    inner: &Inner,
    device: &DeviceIdentity,
    player_id_hash: &str,
    policy: Reconnect,
    rng: &mut u64,
) -> Option<session::Established> {
    for attempt in 1..=policy.max_attempts {
        inner.set_state(State::Reconnecting);
        inner.log(
            LOG_WARN,
            &format!(
                "reconnecting to the gateway: attempt {attempt} of {}",
                policy.max_attempts
            ),
        );
        inner.session_event(SessionEvent::Reconnecting { attempt });
        let until = Instant::now() + policy.delay(attempt, roll(rng));
        loop {
            if inner.stop.load(Relaxed) {
                inner.set_state(State::Disconnected);
                return None;
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            std::thread::sleep(left.min(Duration::from_millis(20)));
        }
        let fresh_ticket = lock(&inner.pending_ticket).clone().unwrap_or_default();
        let (ticket, resume) = if !fresh_ticket.is_empty() {
            (fresh_ticket, String::new())
        } else if inner.player_bound.load(Relaxed) {
            (String::new(), lock(&inner.token).clone())
        } else {
            (String::new(), String::new())
        };
        let clear_ticket = |used: &str| {
            if !used.is_empty() {
                let mut g = lock(&inner.pending_ticket);
                if g.as_deref() == Some(used) {
                    *g = None;
                }
            }
        };
        match open_session(inner, device, player_id_hash, &ticket, &resume) {
            Ok(est) => {
                clear_ticket(&ticket);
                return Some(est);
            }
            Err(OpenError::Banned(_)) => {
                clear_ticket(&ticket);
                inner.set_state(State::Banned);
                inner.session_event(SessionEvent::Lost);
                return None;
            }
            Err(OpenError::Connect(e)) => inner.log(
                LOG_WARN,
                &format!("reconnect attempt {attempt} failed: connect: {e}"),
            ),
            Err(OpenError::Failed(e)) => {
                clear_ticket(&ticket);
                inner.log(
                    LOG_WARN,
                    &format!("reconnect attempt {attempt} failed: {e}"),
                );
            }
        }
        lock(&inner.conn).take();
    }
    if inner.stop.load(Relaxed) {
        inner.set_state(State::Disconnected);
        return None;
    }
    inner.log(
        LOG_ERROR,
        &format!(
            "no session after {} reconnect attempts: giving up",
            policy.max_attempts
        ),
    );
    inner.set_state(State::Disconnected);
    inner.session_event(SessionEvent::Lost);
    None
}

fn run_session(
    inner: &Inner,
    device: &DeviceIdentity,
    player_id_hash: String,
    player_ticket: String,
    on_ready: &mut Ready,
) {
    inner.set_state(State::Connecting);
    let mut est = match open_session(inner, device, &player_id_hash, &player_ticket, "") {
        Ok(e) => e,
        Err(OpenError::Banned(msg)) => {
            inner.set_state(State::Banned);
            on_ready.call(Err(msg));
            return;
        }
        Err(OpenError::Connect(e)) => {
            let e = format!("connect: {e}");
            inner.set_state(State::Failed);
            inner.log(LOG_ERROR, &format!("handshake failed: {e}"));
            on_ready.call(Err(e));
            return;
        }
        Err(OpenError::Failed(e)) => {
            inner.set_state(State::Failed);
            inner.log(LOG_ERROR, &format!("handshake failed: {e}"));
            on_ready.call(Err(e));
            return;
        }
    };
    on_ready.call(Ok(SessionReady {
        trust_level: est.session.trust_level,
        attest_flags: est.session.attest_flags,
        notes: est.session.notes.clone(),
        player_bound: est.session.player_bound,
    }));
    let mut rng = (Instant::now().elapsed().as_nanos() as u64)
        ^ 0x9e37_79b9_7f4a_7c15
        ^ std::process::id() as u64;
    loop {
        match serve(inner, device, &mut est, &mut rng) {
            End::Stop => {
                inner.set_state(State::Disconnected);
                return;
            }
            End::Kicked => return,
            End::Lost => {}
        }
        lock(&inner.conn).take();
        let Some(policy) = inner.cfg.reconnect.filter(|p| p.max_attempts > 0) else {
            inner.set_state(State::Disconnected);
            inner.session_event(SessionEvent::Lost);
            return;
        };
        let Some(restored) = reopen(inner, device, &player_id_hash, policy, &mut rng) else {
            return;
        };
        est = restored;
        inner.session_event(SessionEvent::Restored {
            trust_level: est.session.trust_level,
            attest_flags: est.session.attest_flags,
        });
    }
}

/// Runs an established session: heartbeats out, the gateway's messages in, until the game
/// shuts the SDK down, the gateway kicks, or the connection is lost.
fn serve(
    inner: &Inner,
    device: &DeviceIdentity,
    est: &mut session::Established,
    rng: &mut u64,
) -> End {
    est.ws
        .get_ref()
        .set_read_timeout(Some(Duration::from_millis(50)))
        .ok();
    let mut next_hb = Instant::now() + jitter(est.heartbeat_interval, rng);
    #[cfg(feature = "dev-hooks")]
    let mut suppressed_logged = false;
    // The answer to the gateway's latest request for a new device-key signature.
    let mut reattest: Option<pb::ReattestAnswer> = None;
    loop {
        if inner.stop.load(Relaxed) {
            let _ = est.ws.close(None);
            let _ = est.ws.flush();
            return End::Stop;
        }
        let now = Instant::now();
        if now >= next_hb || inner.heartbeat_now.swap(false, Relaxed) {
            next_hb = now + jitter(est.heartbeat_interval, rng);
            #[cfg(feature = "dev-hooks")]
            let suppressed = inner.suppress_heartbeats.load(Relaxed);
            #[cfg(not(feature = "dev-hooks"))]
            let suppressed = false;
            if suppressed {
                #[cfg(feature = "dev-hooks")]
                if !suppressed_logged {
                    inner.log(LOG_WARN, "heartbeats suppressed (test hook)");
                    suppressed_logged = true;
                }
            } else {
                let mut hb = heartbeat(inner);
                hb.reattest = reattest.take();
                if let Err(e) = session::send_heartbeat(&mut est.ws, &mut est.chan, hb) {
                    inner.log(LOG_WARN, &format!("heartbeat send failed: {e}"));
                    return End::Lost;
                }
                inner.heartbeats_sent.fetch_add(1, Relaxed);
            }
        }
        match est.ws.read() {
            Ok(WsMessage::Binary(b)) => match session::open_server_msg(&mut est.chan, &b) {
                Ok(m) => {
                    lock(&inner.link).server_msg(m.server_ts_ms);
                    match m.body {
                        Some(pb::server_msg::Body::HeartbeatAck(ack)) => {
                            inner.heartbeats_acked.fetch_add(1, Relaxed);
                            *lock(&inner.last_ack) = Some(Instant::now());
                            if !ack.renewed_token.is_empty() {
                                *lock(&inner.token) = ack.renewed_token.clone();
                                inner.log(LOG_INFO, "session token renewed");
                                trust_follows_token(inner, &ack.renewed_token);
                            }
                            if let Some(c) = ack.challenge {
                                take_challenge(inner, c);
                            }
                            if let Some(r) = ack.reattest {
                                // The device key signs the gateway's fresh nonce; for a
                                // TPM key that is the TPM. The answer goes out with the
                                // next heartbeat. A failure is reported, not hidden: the
                                // gateway then lowers the session when its limit passes.
                                let digest = carthago_crypto::reattest_digest(
                                    est.chan.session_id(),
                                    &r.nonce,
                                );
                                let mut answer = pb::ReattestAnswer {
                                    nonce: r.nonce,
                                    ..Default::default()
                                };
                                match device.sign_reattest(&digest) {
                                    Ok(sig) => answer.device_sig = sig,
                                    Err(e) => {
                                        inner.log(
                                            LOG_WARN,
                                            &format!("device key could not sign again: {e}"),
                                        );
                                        answer.error =
                                            e.chars().filter(char::is_ascii).take(120).collect();
                                    }
                                }
                                reattest = Some(answer);
                            }
                        }
                        Some(pb::server_msg::Body::Kicked(k)) => {
                            inner.set_state(State::Kicked);
                            inner.log(
                                LOG_WARN,
                                &format!("gateway ended the session: {}", k.reason),
                            );
                            notify_kick(inner, &k.reason);
                            return End::Kicked;
                        }
                        Some(pb::server_msg::Body::EnforcementNotice(n)) => {
                            accept_notice(inner, &est.server_identity, &n, est.chan.session_id())
                        }
                        Some(pb::server_msg::Body::Error(e)) => inner.log(
                            LOG_WARN,
                            &format!("gateway error {}: {}", e.code, e.message),
                        ),
                        _ => {}
                    }
                }
                Err(e) => {
                    inner.log(LOG_ERROR, &format!("bad frame from gateway: {e}"));
                    return End::Lost;
                }
            },
            Ok(WsMessage::Close(f)) => {
                inner.log(
                    LOG_WARN,
                    &format!(
                        "gateway closed the connection: {}",
                        f.map(|f| f.reason.to_string()).unwrap_or_default()
                    ),
                );
                return End::Lost;
            }
            Ok(_) => {}
            Err(e) if session::is_timeout(&e) => {}
            Err(e) => {
                // shutdown() cuts the socket under a read that outlasted its wait; that is
                // the game leaving, not a lost connection.
                if inner.stop.load(Relaxed) {
                    return End::Stop;
                }
                inner.log(LOG_WARN, &format!("connection lost: {e}"));
                return End::Lost;
            }
        }
    }
}

/// Verifies a notice from the gateway, queues it and tells the game. A notice that does not
/// verify, or is about another session, is dropped.
fn accept_notice(
    inner: &Inner,
    server_identity: &VerifyingKey,
    n: &pb::EnforcementNotice,
    session_id: &[u8],
) {
    let notice = match Notice::verify_for_session(server_identity, n, session_id) {
        Ok(notice) => notice,
        Err(e) => {
            inner.log(
                LOG_WARN,
                &format!("ignoring a notice from the gateway: {e}"),
            );
            return;
        }
    };
    inner.log(
        LOG_WARN,
        &format!(
            "gateway notice {}: session flagged, category {} severity {}",
            notice.notice_id_hex(),
            notice.category_name(),
            notice.severity_name()
        ),
    );
    {
        let mut q = lock(&inner.notices);
        if q.len() == NOTICE_QUEUE {
            q.pop_front();
        }
        q.push_back(notice.clone());
    }
    let cb = lock(&inner.notice_cb).clone();
    if let Some(cb) = cb {
        cb(&notice);
    }
}

/// Windows build number (`CurrentBuildNumber`), for the Hello environment report.
#[cfg(not(windows))]
pub fn os_build() -> String {
    String::new()
}

/// Windows build number (`CurrentBuildNumber`), for the Hello environment report.
#[cfg(windows)]
pub fn os_build() -> String {
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};
    let w = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let (key, val) = (
        w(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"),
        w("CurrentBuildNumber"),
    );
    let mut buf = [0u16; 32];
    let mut size = (buf.len() * 2) as u32;
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            val.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if rc != 0 {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..(size as usize / 2).saturating_sub(1)])
}

/// Windows build with its update revision, such as `26100.7705`, for a person to read.
#[cfg(windows)]
pub fn os_build_full() -> String {
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD,
    };
    let w = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let (key, val) = (w(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"), w("UBR"));
    let mut ubr = 0u32;
    let mut size = 4u32;
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            val.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut ubr as *mut u32).cast(),
            &mut size,
        )
    };
    match (os_build(), rc) {
        (b, _) if b.is_empty() => "unknown".into(),
        (b, 0) => format!("{b}.{ubr}"),
        (b, _) => b,
    }
}

/// Asks Windows for its signed driver list once, outside a session, and says in one line
/// whether this PC has it and what came back. Read-only.
#[cfg(windows)]
pub fn driver_list_probe() -> (bool, String) {
    let nonce = carthago_crypto::driver_list_nonce(&[0x5a; 32]);
    let list = carthago_attest::driver_list(&nonce);
    let line = if list.supported() {
        format!(
            "DRIVER LIST: supported on this PC (Windows build {}). {}.",
            os_build_full(),
            capitalised(&list.describe())
        )
    } else {
        format!("DRIVER LIST: not available on this PC (Windows build {}). {}. The session works without it.", os_build_full(), capitalised(&list.describe()))
    };
    (list.supported(), line)
}

#[cfg(windows)]
fn capitalised(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map_or_else(String::new, |f| f.to_uppercase().chain(c).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;
    use std::sync::mpsc::RecvTimeoutError;

    fn runtime(gateway_url: String) -> Arc<Runtime> {
        let key = hex::decode("290184ec194e65f6578796e87f8cd2c3beaa96857a0d883c19ee85b71781a548")
            .unwrap();
        Arc::new(
            Runtime::start(Config {
                tenant_id: "demo".into(),
                build_id: "test".into(),
                gateway_url,
                server_identity: VerifyingKey::from_bytes(&key.try_into().unwrap()).unwrap(),
                server_identity_backups: Vec::new(),
                tls_pins: Vec::new(),
                allow_tpm: false,
                log: None,
                mitigations: MitigationProfile::Off,
                input_monitor: false,
                jobs: None,
                reconnect: None,
                yara_rules: None,
            })
            .unwrap(),
        )
    }

    /// Runs `f` on its own thread and fails the test if it has not returned in time (a
    /// deadlock would otherwise hang the whole test run).
    fn within<T: Send + 'static>(
        limit: Duration,
        what: &str,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        let (tx, rx) = channel();
        std::thread::spawn(move || tx.send(f()));
        match rx.recv_timeout(limit) {
            Ok(v) => v,
            Err(RecvTimeoutError::Timeout) => panic!("{what}: still blocked after {limit:?}"),
            Err(RecvTimeoutError::Disconnected) => panic!("{what}: panicked"),
        }
    }

    /// A runtime for a test gateway, and what its session callback was told.
    fn session_runtime(
        gw: &carthago_testgw::TestGateway,
        reconnect: Option<Reconnect>,
    ) -> (Arc<Runtime>, Receiver<SessionEvent>) {
        let rt = Arc::new(
            Runtime::start(Config {
                tenant_id: "demo".into(),
                build_id: "test".into(),
                gateway_url: gw.url(),
                server_identity: gw.identity(),
                server_identity_backups: Vec::new(),
                tls_pins: Vec::new(),
                allow_tpm: false,
                log: None,
                mitigations: MitigationProfile::Off,
                input_monitor: false,
                jobs: Some(Box::new(Vec::new)),
                reconnect,
                yara_rules: None,
            })
            .unwrap(),
        );
        let (tx, rx) = channel();
        let tx = Mutex::new(tx);
        rt.set_session_callback(Some(Arc::new(move |e: &SessionEvent| {
            let _ = lock(&tx).send(e.clone());
        })));
        (rt, rx)
    }

    fn begin(rt: &Runtime, player: &str) -> SessionReady {
        let (tx, rx) = channel();
        assert!(rt.begin_session(
            player.into(),
            Box::new(move |r| {
                let _ = tx.send(r);
            })
        ));
        rx.recv_timeout(Duration::from_secs(20))
            .expect("on_ready was never called")
            .expect("no session")
    }

    fn wait_for(what: &str, cond: impl Fn() -> bool) {
        let t = Instant::now();
        while !cond() {
            assert!(
                t.elapsed() < Duration::from_secs(20),
                "{what}: not within 20 s"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn next(events: &Receiver<SessionEvent>) -> SessionEvent {
        events
            .recv_timeout(Duration::from_secs(20))
            .expect("no session event within 20 s")
    }

    const FAST: Reconnect = Reconnect {
        max_attempts: 3,
        base_delay: Duration::from_millis(20),
        max_delay: Duration::from_millis(60),
    };

    #[test]
    fn a_session_runs_against_the_test_gateway() {
        let gw = carthago_testgw::TestGateway::start();
        let (rt, events) = session_runtime(&gw, None);
        let ready = begin(&rt, "player-1");
        assert_eq!((ready.trust_level, ready.attest_flags), (0, 0));
        let st = rt.status();
        assert_eq!((st.state, st.session_epoch), (State::Active as u32, 1));
        assert_eq!(rt.session_id().unwrap(), gw.session_ids()[0]);
        let token = rt.token().expect("no token");
        let claims = carthago_crypto::token::unverified_claims(&token).unwrap();
        assert_eq!(claims.player_hash, "player-1");
        assert_eq!(claims.session_id, gw.session_ids()[0]);
        rt.heartbeat_now();
        let rt2 = rt.clone();
        wait_for("a heartbeat ack", move || {
            rt2.status().heartbeats_acked >= 1
        });
        assert!(gw.heartbeats() >= 1);
        assert!(rt.status().last_ack_age_ms < 20_000);
        rt.shutdown();
        assert_eq!(rt.status().state, State::Disconnected as u32);
        assert!(
            events.try_recv().is_err(),
            "a shutdown is not a lost session"
        );
    }

    /// RS-02: with a policy, a connection that drops is followed by a new session for the
    /// same player, with a new id and a new token, and the game is told.
    #[test]
    fn a_lost_connection_is_followed_by_a_new_session() {
        let gw = carthago_testgw::TestGateway::start();
        let (rt, events) = session_runtime(&gw, Some(FAST));
        begin(&rt, "player-1");
        let first = (rt.token().unwrap(), rt.session_id().unwrap());
        gw.set_session_trust(1, carthago_crypto::trust::TPM_DEVICE_KEY);
        gw.drop_connections();
        assert_eq!(next(&events), SessionEvent::Reconnecting { attempt: 1 });
        assert_eq!(
            next(&events),
            SessionEvent::Restored {
                trust_level: 1,
                attest_flags: carthago_crypto::trust::TPM_DEVICE_KEY
            }
        );
        let st = rt.status();
        assert_eq!(
            (st.state, st.session_epoch, st.trust_level),
            (State::Active as u32, 2, 1)
        );
        let second = (rt.token().unwrap(), rt.session_id().unwrap());
        assert_ne!(first.0, second.0, "the token of the lost session was kept");
        assert_ne!(first.1, second.1);
        assert_eq!(gw.players(), ["player-1", "player-1"]);
        assert_eq!(gw.session_ids(), [first.1, second.1.clone()]);
        // The new session works: its heartbeats are acknowledged.
        let acked = rt.status().heartbeats_acked;
        rt.heartbeat_now();
        let rt2 = rt.clone();
        wait_for("a heartbeat ack on the restored session", move || {
            rt2.status().heartbeats_acked > acked
        });
        // And it is restored again after a second loss: the attempts start over.
        gw.drop_connections();
        assert_eq!(next(&events), SessionEvent::Reconnecting { attempt: 1 });
        assert!(matches!(next(&events), SessionEvent::Restored { .. }));
        assert_eq!(rt.status().session_epoch, 3);
        rt.shutdown();
    }

    #[test]
    fn reconnecting_gives_up_after_the_last_attempt() {
        let gw = carthago_testgw::TestGateway::start();
        let (rt, events) = session_runtime(&gw, Some(FAST));
        begin(&rt, "player-1");
        let before = gw.connections();
        gw.refuse(true);
        gw.drop_connections();
        for attempt in 1..=3 {
            assert_eq!(next(&events), SessionEvent::Reconnecting { attempt });
        }
        assert_eq!(next(&events), SessionEvent::Lost);
        assert_eq!(rt.status().state, State::Disconnected as u32);
        assert_eq!(gw.connections() - before, 3, "attempts made");
        assert_eq!(gw.sessions(), 1);
        // The game can still ask for a session itself, as before.
        gw.refuse(false);
        begin(&rt, "player-1");
        assert_eq!(rt.status().state, State::Active as u32);
        rt.shutdown();
    }

    #[test]
    fn without_a_policy_a_lost_connection_ends_the_session() {
        let gw = carthago_testgw::TestGateway::start();
        let (rt, events) = session_runtime(&gw, None);
        begin(&rt, "player-1");
        let before = gw.connections();
        gw.drop_connections();
        assert_eq!(next(&events), SessionEvent::Lost);
        assert_eq!(rt.status().state, State::Disconnected as u32);
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(gw.connections(), before, "the SDK connected again");
        rt.shutdown();
    }

    #[test]
    fn a_kick_is_not_followed_by_a_new_session() {
        let gw = carthago_testgw::TestGateway::start();
        let (rt, events) = session_runtime(&gw, Some(FAST));
        let (kick_tx, kicked) = channel();
        let kick_tx = Mutex::new(kick_tx);
        rt.set_kick_callback(Some(Arc::new(move |reason: &str| {
            let _ = lock(&kick_tx).send(reason.to_owned());
        })));
        begin(&rt, "player-1");
        gw.kick("integrity");
        assert_eq!(
            kicked.recv_timeout(Duration::from_secs(20)).unwrap(),
            "integrity"
        );
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(rt.status().state, State::Kicked as u32);
        assert_eq!(gw.sessions(), 1, "a kicked client opened a new session");
        assert!(events.try_recv().is_err());
        rt.shutdown();
    }

    #[test]
    fn a_ban_met_while_reconnecting_ends_it() {
        let gw = carthago_testgw::TestGateway::start();
        let (rt, events) = session_runtime(&gw, Some(FAST));
        begin(&rt, "player-1");
        gw.ban(true);
        gw.drop_connections();
        assert_eq!(next(&events), SessionEvent::Reconnecting { attempt: 1 });
        assert_eq!(next(&events), SessionEvent::Lost);
        assert_eq!(rt.status().state, State::Banned as u32);
        assert_eq!(rt.ban().expect("no refusal").reference, "CW-TEST-0001");
        std::thread::sleep(Duration::from_millis(200));
        assert!(events.try_recv().is_err(), "it went on after the ban");
        rt.shutdown();
    }

    #[test]
    fn shutdown_while_reconnecting_returns_at_once() {
        let gw = carthago_testgw::TestGateway::start();
        let slow = Reconnect {
            max_attempts: 5,
            base_delay: Duration::from_secs(30),
            max_delay: Duration::from_secs(30),
        };
        let (rt, events) = session_runtime(&gw, Some(slow));
        begin(&rt, "player-1");
        gw.refuse(true);
        gw.drop_connections();
        assert_eq!(next(&events), SessionEvent::Reconnecting { attempt: 1 });
        assert_eq!(rt.status().state, State::Reconnecting as u32);
        assert!(
            rt.token().is_some(),
            "the last token is kept while reconnecting"
        );
        let t = Instant::now();
        let rt2 = rt.clone();
        within(
            Duration::from_secs(10),
            "shutdown while reconnecting",
            move || rt2.shutdown(),
        );
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        assert_eq!(rt.status().state, State::Disconnected as u32);
        assert!(events.try_recv().is_err());
    }

    /// ATT-10: the level and flags the SDK reports are those of the session now, not
    /// those of the handshake.
    #[test]
    fn the_trust_level_follows_the_renewed_token() {
        use carthago_crypto::trust::{ATTESTATION_EXPIRED, QUOTE_VERIFIED, TPM_DEVICE_KEY};
        let gw = carthago_testgw::TestGateway::start();
        gw.set_session_trust(2, TPM_DEVICE_KEY | QUOTE_VERIFIED);
        let (rt, events) = session_runtime(&gw, None);
        let ready = begin(&rt, "player-1");
        assert_eq!(ready.trust_level, 2);
        let first = rt.token().unwrap();

        let lowered = TPM_DEVICE_KEY | QUOTE_VERIFIED | ATTESTATION_EXPIRED;
        gw.renew_token(1, lowered);
        rt.heartbeat_now();
        assert_eq!(
            next(&events),
            SessionEvent::TrustChanged {
                trust_level: 1,
                attest_flags: lowered
            }
        );
        let st = rt.status();
        assert_eq!((st.trust_level, st.attest_flags), (1, lowered));
        assert_eq!(st.session_epoch, 1, "the session is the same one");
        let second = rt.token().unwrap();
        assert_ne!(first, second);
        assert_eq!(
            carthago_crypto::token::unverified_claims(&second)
                .unwrap()
                .trust_level,
            1
        );

        // A renewal that changes nothing is not an event.
        let acked = rt.status().heartbeats_acked;
        gw.renew_token(1, lowered);
        rt.heartbeat_now();
        let rt2 = rt.clone();
        wait_for("the second renewal", move || {
            rt2.status().heartbeats_acked > acked
        });
        assert!(events.try_recv().is_err());

        // A token about another session is not this session's trust level.
        let other = carthago_crypto::token::sign_token(
            &carthago_crypto::SigningKey::from_bytes(&[9; 32]),
            &carthago_crypto::token::Claims {
                iss: "carthago-gateway".into(),
                tenant: "demo".into(),
                player_hash: "player-1".into(),
                device_id: "d".into(),
                session_id: "00".repeat(16),
                iat: String::new(),
                exp: String::new(),
                trust_level: 3,
                attest_flags: 0xfff,
                attested_at: String::new(),
                player_bound: true,
            },
        );
        trust_follows_token(&rt.inner, &other);
        trust_follows_token(&rt.inner, "v4.public.not-a-token");
        assert_eq!(rt.status().trust_level, 1);
        rt.shutdown();
    }

    /// RS-01: the calls a game makes on its own thread do not wait for the scheduler's
    /// lock, which the SDK thread holds while it puts a heartbeat together.
    #[test]
    fn game_thread_calls_do_not_wait_for_the_scheduler_lock() {
        let rt = runtime("ws://127.0.0.1:1/v1/client".into());
        let rt2 = rt.clone();
        wait_for("the scheduler", move || {
            rt2.inner.activity_handle.get().is_some()
        });
        let (held_tx, held) = channel();
        let (release_tx, release) = channel::<()>();
        let rt2 = rt.clone();
        let holder = std::thread::spawn(move || {
            let _sched = lock(&rt2.inner.sched);
            held_tx.send(()).unwrap();
            let _ = release.recv_timeout(Duration::from_secs(30));
        });
        held.recv().unwrap();
        let rt2 = rt.clone();
        let longest = within(
            Duration::from_secs(10),
            "game-thread calls under a held scheduler lock",
            move || {
                let mut longest = Duration::ZERO;
                for i in 0..2000u32 {
                    let t = Instant::now();
                    rt2.tick();
                    rt2.set_activity(if i % 2 == 0 {
                        Activity::Gameplay
                    } else {
                        Activity::Menu
                    });
                    let _ = rt2.status();
                    longest = longest.max(t.elapsed());
                }
                rt2.set_activity(Activity::Loading);
                longest
            },
        );
        // The lock was held the whole time, and the activity still arrived.
        assert_eq!(
            rt.inner.activity_handle.get().unwrap().get(),
            Activity::Loading
        );
        release_tx.send(()).unwrap();
        holder.join().unwrap();
        assert!(
            longest < Duration::from_millis(250),
            "a call took {longest:?}"
        );
        rt.shutdown();
    }

    #[test]
    fn reconnect_waits_double_and_stay_within_their_spread() {
        let p = Reconnect::attempts(8);
        assert_eq!(p.delay(1, 0.5), Duration::from_secs(1));
        assert_eq!(p.delay(2, 0.5), Duration::from_secs(2));
        assert_eq!(p.delay(5, 0.5), Duration::from_secs(16));
        assert_eq!(p.delay(6, 0.5), Duration::from_secs(30), "capped");
        assert_eq!(p.delay(4000, 0.5), Duration::from_secs(30));
        assert_eq!(p.delay(1, 0.0), Duration::from_millis(500));
        assert_eq!(p.delay(1, 1.0), Duration::from_millis(1500));
        assert_eq!(p.delay(1, 7.0), Duration::from_millis(1500));
        let mut rng = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..10_000 {
            let r = roll(&mut rng);
            assert!((0.0..=1.0).contains(&r), "{r}");
        }
    }

    #[test]
    fn shutdown_does_not_wait_for_a_silent_gateway() {
        // Accepts the connection and never answers the WebSocket upgrade.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (accepted_tx, accepted) = channel();
        std::thread::spawn(move || {
            let (mut c, _) = listener.accept().unwrap();
            accepted_tx.send(()).unwrap();
            let mut buf = [0u8; 4096];
            while c.read(&mut buf).is_ok_and(|n| n > 0) {}
        });
        let rt = runtime(format!("ws://127.0.0.1:{port}/v1/client"));
        let (ready_tx, ready) = channel();
        assert!(rt.begin_session(
            "player".into(),
            Box::new(move |r| ready_tx.send(r.map(|_| ())).unwrap())
        ));
        accepted
            .recv_timeout(Duration::from_secs(20))
            .expect("the client never connected");
        std::thread::sleep(Duration::from_millis(200));

        let t = Instant::now();
        let rt2 = rt.clone();
        within(
            Duration::from_secs(10),
            "shutdown during a handshake",
            move || rt2.shutdown(),
        );
        assert!(
            t.elapsed() < Duration::from_secs(5),
            "shutdown took {:?}",
            t.elapsed()
        );
        assert!(ready
            .recv_timeout(Duration::from_secs(1))
            .expect("on_ready was never called")
            .is_err());
        assert_eq!(rt.status().state, State::Failed as u32);
    }

    #[test]
    fn a_session_callback_may_shut_the_sdk_down() {
        // Nothing listens on this port: the handshake fails and on_ready runs on the SDK thread.
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let rt = runtime(format!("ws://127.0.0.1:{port}/v1/client"));
        let (done_tx, done) = channel();
        let rt2 = rt.clone();
        assert!(rt.begin_session(
            "player".into(),
            Box::new(move |r| {
                assert!(r.is_err());
                rt2.shutdown();
                done_tx.send(()).unwrap();
            }),
        ));
        done.recv_timeout(Duration::from_secs(30))
            .expect("shutdown from the session callback did not return");
        assert!(
            !rt.begin_session("player".into(), Box::new(|_| {})),
            "a session was accepted after shutdown"
        );
        within(Duration::from_secs(10), "second shutdown", move || {
            rt.shutdown()
        });
    }

    #[test]
    fn the_kick_callback_runs_without_the_lock() {
        let rt = runtime("ws://127.0.0.1:1/v1/client".into());
        let (tx, rx) = channel();
        let rt2 = rt.clone();
        rt.set_kick_callback(Some(Arc::new(move |reason: &str| {
            rt2.set_kick_callback(None);
            tx.send(reason.to_owned()).unwrap();
        })));
        let rt2 = rt.clone();
        within(
            Duration::from_secs(10),
            "kick callback that clears itself",
            move || notify_kick(&rt2.inner, "integrity"),
        );
        assert_eq!(rx.try_recv().unwrap(), "integrity");
        notify_kick(&rt.inner, "again");
        assert!(
            rx.try_recv().is_err(),
            "the cleared callback was called again"
        );
        rt.shutdown();
    }

    #[test]
    fn the_notice_callback_runs_without_the_lock() {
        use ed25519_dalek::Signer;
        use prost::Message;

        let gw = carthago_testgw::TestGateway::start();
        let rt = Arc::new(
            Runtime::start(Config {
                tenant_id: "demo".into(),
                build_id: "test".into(),
                gateway_url: gw.url(),
                server_identity: gw.identity(),
                server_identity_backups: Vec::new(),
                tls_pins: Vec::new(),
                allow_tpm: false,
                log: None,
                mitigations: MitigationProfile::Off,
                input_monitor: false,
                jobs: Some(Box::new(Vec::new)),
                reconnect: None,
                yara_rules: None,
            })
            .unwrap(),
        );
        let sk = carthago_crypto::SigningKey::from_bytes(&[0x42; 32]);
        let session_id = [0x11u8; 16];
        let body = pb::EnforcementNoticeBody {
            notice_id: [0x22u8; 16].to_vec(),
            session_id: session_id.to_vec(),
            tenant_id: "demo".into(),
            player_id_hash: "p".into(),
            issued_at_ms: 1_800_000_000_000,
            category: crate::notice::CATEGORY_TEST,
            severity: crate::notice::SEVERITY_NOTICE,
        }
        .encode_to_vec();
        let wire = pb::EnforcementNotice {
            server_sig: sk
                .sign(&carthago_crypto::notice_sig_input(&body))
                .to_bytes()
                .to_vec(),
            server_key_id: carthago_crypto::key_id(&sk.verifying_key()),
            body,
        };
        let (tx, rx) = channel();
        let tx = Mutex::new(tx);
        let rt2 = rt.clone();
        rt.set_notice_callback(Some(Arc::new(move |n: &Notice| {
            // Re-entering set_notice_callback while inside the callback would deadlock
            // if notice_cb's mutex were still held.
            rt2.set_notice_callback(None);
            tx.lock().unwrap().send(n.category).unwrap();
        })));
        let rt2 = rt.clone();
        let wire2 = wire.clone();
        let vk = sk.verifying_key();
        within(
            Duration::from_secs(10),
            "notice callback that clears itself",
            move || accept_notice(&rt2.inner, &vk, &wire2, &session_id),
        );
        assert_eq!(rx.try_recv().unwrap(), crate::notice::CATEGORY_TEST);
        accept_notice(&rt.inner, &sk.verifying_key(), &wire, &session_id);
        assert!(
            rx.try_recv().is_err(),
            "the cleared notice callback was called again"
        );
        rt.shutdown();
    }

    #[test]
    fn a_dropped_session_request_reports_an_error() {
        let (tx, rx) = channel();
        drop(Ready(Some(Box::new(move |r| {
            tx.send(r.map(|_| ())).unwrap()
        }))));
        assert!(rx.try_recv().unwrap().is_err());

        let (tx, rx) = channel();
        let mut r = Ready(Some(Box::new(move |r| tx.send(r.map(|_| ())).unwrap())));
        r.call(Ok(SessionReady {
            trust_level: 1,
            attest_flags: 0,
            notes: Vec::new(),
            player_bound: true,
        }));
        drop(r);
        assert!(rx.try_recv().unwrap().is_ok());
        assert!(rx.try_recv().is_err(), "the callback ran twice");
    }

    #[test]
    fn a_poisoned_lock_does_not_panic_the_game_thread() {
        let rt = runtime("ws://127.0.0.1:1/v1/client".into());
        let rt2 = rt.clone();
        let _ = std::thread::spawn(move || {
            let _sched = rt2.inner.sched.lock().unwrap();
            let _token = rt2.inner.token.lock().unwrap();
            let _ack = rt2.inner.last_ack.lock().unwrap();
            let _cb = rt2.inner.kick_cb.lock().unwrap();
            panic!("synthetic panic while holding the runtime's locks");
        })
        .join();
        assert!(rt.inner.sched.is_poisoned() && rt.inner.token.is_poisoned());
        rt.tick();
        rt.set_activity(Activity::Gameplay);
        assert_eq!(rt.token(), None);
        assert_eq!(rt.status().last_ack_age_ms, u64::MAX);
        rt.set_kick_callback(None);
        let _ = heartbeat(&rt.inner);
        rt.shutdown();
    }

    #[test]
    fn begin_session_sends_ticket_and_reconnect_sends_resume_or_fresh_ticket() {
        let gw = carthago_testgw::TestGateway::start();
        let rt = Runtime::start(Config {
            tenant_id: "demo".into(),
            build_id: "test".into(),
            gateway_url: gw.url(),
            server_identity: gw.identity(),
            server_identity_backups: Vec::new(),
            tls_pins: Vec::new(),
            allow_tpm: false,
            log: None,
            mitigations: MitigationProfile::Off,
            input_monitor: false,
            jobs: Some(Box::new(Vec::new)),
            reconnect: Some(Reconnect {
                max_attempts: 4,
                base_delay: Duration::from_millis(20),
                max_delay: Duration::from_millis(50),
            }),
            yara_rules: None,
        })
        .unwrap();
        let (ev_tx, ev_rx) = channel();
        rt.set_session_callback(Some(Arc::new(move |e: &SessionEvent| {
            let _ = ev_tx.send(e.clone());
        })));
        let (ready_tx, ready_rx) = channel();
        assert!(rt.begin_session_with_ticket(
            "alice".into(),
            "ct1.initial-ticket".into(),
            Box::new(move |r| {
                let _ = ready_tx.send(r);
            }),
        ));
        let ready = ready_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("ready")
            .expect("session ok");
        assert!(ready.player_bound);
        assert_eq!(rt.device_id().map(|d| d.len()), Some(32));
        let first_token = rt.token().expect("token");
        assert_eq!(gw.tickets(), vec!["ct1.initial-ticket"]);
        assert_eq!(gw.resumes(), vec![""]);

        // Drop connection without a fresh ticket: reconnect must carry the previous
        // bound session's token as resume_token.
        gw.drop_connections();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match ev_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(SessionEvent::Restored { .. }) => break,
                Ok(_) => {}
                Err(e) => panic!("no Restored event: {e}"),
            }
        }
        assert_eq!(gw.tickets(), vec!["ct1.initial-ticket", ""]);
        assert_eq!(gw.resumes(), vec!["", first_token.as_str()]);

        // Provide a fresh ticket before the next drop: reconnect prefers it over resume_token.
        rt.set_player_ticket("ct1.fresh-ticket".into());
        gw.drop_connections();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match ev_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(SessionEvent::Restored { .. }) => break,
                Ok(_) => {}
                Err(e) => panic!("no second Restored event: {e}"),
            }
        }
        assert_eq!(
            gw.tickets(),
            vec!["ct1.initial-ticket", "", "ct1.fresh-ticket"]
        );
        assert_eq!(gw.resumes(), vec!["", first_token.as_str(), ""]);
        rt.shutdown();
    }

    #[test]
    fn backup_server_identity_key_allows_rotation() {
        let gw = carthago_testgw::TestGateway::start();
        let old_key = carthago_crypto::SigningKey::from_bytes(&[0x99; 32]).verifying_key();
        // Client pins old_key as primary and gw.identity() as backup -> connects seamlessly.
        let rt = Runtime::start(Config {
            tenant_id: "demo".into(),
            build_id: "test".into(),
            gateway_url: gw.url(),
            server_identity: old_key,
            server_identity_backups: vec![gw.identity()],
            tls_pins: Vec::new(),
            allow_tpm: false,
            log: None,
            mitigations: MitigationProfile::Off,
            input_monitor: false,
            jobs: Some(Box::new(Vec::new)),
            reconnect: None,
            yara_rules: None,
        })
        .unwrap();
        let (tx, rx) = channel();
        assert!(rt.begin_session(
            "alice".into(),
            Box::new(move |r| {
                let _ = tx.send(r);
            }),
        ));
        let _ready = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("ready")
            .expect("session should verify against backup identity key");
        assert!(rt.token().is_some());
        rt.shutdown();

        // Client pinned only to old_key (no backup) fails verification against gw.identity().
        let rt_old = Runtime::start(Config {
            tenant_id: "demo".into(),
            build_id: "test".into(),
            gateway_url: gw.url(),
            server_identity: old_key,
            server_identity_backups: Vec::new(),
            tls_pins: Vec::new(),
            allow_tpm: false,
            log: None,
            mitigations: MitigationProfile::Off,
            input_monitor: false,
            jobs: Some(Box::new(Vec::new)),
            reconnect: None,
            yara_rules: None,
        })
        .unwrap();
        let (tx2, rx2) = channel();
        assert!(rt_old.begin_session(
            "alice".into(),
            Box::new(move |r| {
                let _ = tx2.send(r);
            }),
        ));
        let err = rx2
            .recv_timeout(Duration::from_secs(10))
            .expect("ready")
            .expect_err("old single-pin client must fail against rotated gateway key");
        assert!(
            err.contains("unpinned"),
            "unexpected error for unpinned key: {err}"
        );
        rt_old.shutdown();
    }
}

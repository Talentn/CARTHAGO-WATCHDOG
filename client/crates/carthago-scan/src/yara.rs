//! Pure-Rust YARA rule engine and bounded incremental scanner for the game process.
//!
//! Powered by `yara-x` with the Pulley bytecode interpreter (`pulley` feature), so evaluating
//! YARA rule conditions allocates no JIT-compiled executable pages inside the game process
//! and requires zero C / libyara dependencies on Windows or Linux.
//!
//! Scope privacy rule (non-negotiable): this scanner only ever inspects the game process
//! itself (its loader-listed modules and committed, readable, executable memory regions).
//! It never scans unrelated processes, browser profiles, or user document directories.

use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::time::{Duration, Instant};

use carthago_proto::v1::{FindingCode, YaraTargetKind};
use carthago_sched::{Ctx, Detail, FailReason, Job, JobBudget, Step};
use sha2::{Digest, Sha256};

use crate::paths::base_name;
use crate::seen::{fnv1a, Seen};

/// Maximum UTF-8 byte length of studio-supplied YARA rule source.
pub const DEFAULT_MAX_SOURCE_BYTES: usize = 256 * 1024;
/// Maximum number of compiled rules accepted in one rule set.
pub const DEFAULT_MAX_RULES: usize = 128;
/// Maximum bytes scanned in a single scheduler `step()` (keeps slices sub-millisecond).
pub const DEFAULT_MAX_STEP_BYTES: usize = 64 * 1024;
/// Maximum bytes scanned per individual loaded module or memory region.
pub const DEFAULT_MAX_TARGET_BYTES: usize = 4 * 1024 * 1024;
/// Maximum cumulative bytes scanned across one full scheduler pass.
pub const DEFAULT_MAX_PASS_BYTES: usize = 16 * 1024 * 1024;
/// Per-step wall-clock budget guard before yielding back to the scheduler.
pub const DEFAULT_MAX_STEP_TIME: Duration = Duration::from_micros(350);
/// Per-pass wall-clock budget cap.
pub const DEFAULT_MAX_PASS_TIME: Duration = Duration::from_millis(200);
/// Hard engine timeout passed to `yara_x::Scanner::set_timeout`.
pub const DEFAULT_SCAN_TIMEOUT: Duration = Duration::from_secs(1);
/// Maximum matches tracked per individual pattern inside `yara-x`.
pub const DEFAULT_MAX_MATCHES_PER_PATTERN: usize = 16;
/// Maximum rule hits returned from a single scanned buffer.
pub const DEFAULT_MAX_MATCHES_PER_TARGET: usize = 16;
/// Maximum YARA findings emitted across one full pass.
pub const DEFAULT_MAX_MATCHES_PER_PASS: usize = 64;
/// Overlap between consecutive chunks of the same target so patterns straddling a chunk
/// boundary still match.
pub const CHUNK_OVERLAP_BYTES: usize = 256;

/// Resource and safety bounds enforced on YARA rule compilation and scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct YaraLimits {
    pub max_source_bytes: usize,
    pub max_rules: usize,
    pub max_step_bytes: usize,
    pub max_target_bytes: usize,
    pub max_pass_bytes: usize,
    pub max_step_time: Duration,
    pub max_pass_time: Duration,
    pub scan_timeout: Duration,
    pub max_matches_per_pattern: usize,
    pub max_matches_per_target: usize,
    pub max_matches_per_pass: usize,
    pub chunk_overlap_bytes: usize,
}

impl Default for YaraLimits {
    fn default() -> Self {
        Self {
            max_source_bytes: DEFAULT_MAX_SOURCE_BYTES,
            max_rules: DEFAULT_MAX_RULES,
            max_step_bytes: DEFAULT_MAX_STEP_BYTES,
            max_target_bytes: DEFAULT_MAX_TARGET_BYTES,
            max_pass_bytes: DEFAULT_MAX_PASS_BYTES,
            max_step_time: DEFAULT_MAX_STEP_TIME,
            max_pass_time: DEFAULT_MAX_PASS_TIME,
            scan_timeout: DEFAULT_SCAN_TIMEOUT,
            max_matches_per_pattern: DEFAULT_MAX_MATCHES_PER_PATTERN,
            max_matches_per_target: DEFAULT_MAX_MATCHES_PER_TARGET,
            max_matches_per_pass: DEFAULT_MAX_MATCHES_PER_PASS,
            chunk_overlap_bytes: CHUNK_OVERLAP_BYTES,
        }
    }
}

/// Errors returned when validating, compiling, or running YARA rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum YaraError {
    EmptySource,
    SourceTooLarge { len: usize, max: usize },
    InvalidSource(&'static str),
    Compile(String),
    NoRules,
    TooManyRules { count: usize, max: usize },
    Timeout,
    BudgetExceeded,
    Scan(String),
    ScopeViolation(ScopeError),
    Panicked,
}

impl fmt::Display for YaraError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySource => write!(f, "YARA rule source is empty"),
            Self::SourceTooLarge { len, max } => {
                write!(f, "YARA rule source is {len} bytes (limit {max})")
            }
            Self::InvalidSource(why) => write!(f, "invalid YARA rule source: {why}"),
            Self::Compile(msg) => write!(f, "YARA compile error: {msg}"),
            Self::NoRules => write!(f, "YARA rule source defines no rules"),
            Self::TooManyRules { count, max } => {
                write!(f, "YARA rule source defines {count} rules (limit {max})")
            }
            Self::Timeout => write!(f, "YARA scan timed out"),
            Self::BudgetExceeded => write!(f, "YARA scan budget exceeded"),
            Self::Scan(msg) => write!(f, "YARA scan error: {msg}"),
            Self::ScopeViolation(e) => write!(f, "YARA scope violation: {e}"),
            Self::Panicked => write!(f, "YARA engine panicked"),
        }
    }
}

impl std::error::Error for YaraError {}

/// Rejection reasons from [`ScopePolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeError {
    ForeignProcess { expected_pid: u32, got_pid: u32 },
    ModuleNotLoaded { base: usize },
    ForbiddenPath,
    MemoryNotAllowed,
}

impl fmt::Display for ScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ForeignProcess {
                expected_pid,
                got_pid,
            } => write!(
                f,
                "target pid {got_pid} is outside the game process ({expected_pid})"
            ),
            Self::ModuleNotLoaded { base } => {
                write!(f, "module at {base:#x} is not in the game loader list")
            }
            Self::ForbiddenPath => write!(f, "path is outside the allowed game-module scope"),
            Self::MemoryNotAllowed => {
                write!(
                    f,
                    "memory region is outside the allowed committed executable scope"
                )
            }
        }
    }
}

impl std::error::Error for ScopeError {}

/// Enforces the non-negotiable scope privacy boundary: only the single game process, its
/// loaded modules, and its committed readable executable memory regions may be scanned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopePolicy {
    allowed_pid: u32,
}

impl ScopePolicy {
    /// Scope restricted strictly to the running process (`std::process::id()`).
    pub fn for_current_process() -> Self {
        Self {
            allowed_pid: std::process::id(),
        }
    }

    /// Scope restricted strictly to one specific game PID.
    pub fn for_pid(pid: u32) -> Self {
        Self { allowed_pid: pid }
    }

    pub fn allowed_pid(&self) -> u32 {
        self.allowed_pid
    }

    /// Refuses any PID other than the game process.
    pub fn validate_process(&self, target_pid: u32) -> Result<(), ScopeError> {
        if target_pid != self.allowed_pid {
            return Err(ScopeError::ForeignProcess {
                expected_pid: self.allowed_pid,
                got_pid: target_pid,
            });
        }
        Ok(())
    }

    /// Verifies that a module belongs to the game process, appears in its sorted loader
    /// module list, and is not a forbidden user-data or browser path. Returns only the
    /// sanitized base file name (never a directory path).
    pub fn validate_module(
        &self,
        target_pid: u32,
        module_base: usize,
        sorted_loaded_bases: &[usize],
        module_path: &str,
    ) -> Result<String, ScopeError> {
        self.validate_process(target_pid)?;
        if module_base == 0 || sorted_loaded_bases.binary_search(&module_base).is_err() {
            return Err(ScopeError::ModuleNotLoaded { base: module_base });
        }
        if module_path.is_empty() || is_forbidden_user_data_path(module_path) {
            return Err(ScopeError::ForbiddenPath);
        }
        let name = sanitize_token(base_name(module_path));
        if name.is_empty() {
            return Err(ScopeError::ForbiddenPath);
        }
        Ok(name)
    }

    /// Verifies that a memory region belongs to the game process and is a committed,
    /// readable, executable region. Returns the clamped byte length to scan.
    pub fn validate_memory_region(
        &self,
        target_pid: u32,
        committed: bool,
        readable: bool,
        executable: bool,
        size: usize,
        max_target_bytes: usize,
    ) -> Result<usize, ScopeError> {
        self.validate_process(target_pid)?;
        if !committed || !readable || !executable || size == 0 || max_target_bytes == 0 {
            return Err(ScopeError::MemoryNotAllowed);
        }
        Ok(size.min(max_target_bytes))
    }
}

/// Defense-in-depth path blocklist for user documents and browser data directories.
/// Even if a caller mistakenly passed such a path, the YARA scanner refuses it.
fn is_forbidden_user_data_path(path: &str) -> bool {
    let norm = path.replace('\\', "/").to_ascii_lowercase();
    const FORBIDDEN_SEGMENTS: [&str; 15] = [
        "/appdata/local/google/chrome/",
        "/appdata/local/microsoft/edge/",
        "/appdata/local/bravesoftware/",
        "/appdata/roaming/mozilla/firefox/",
        "/appdata/roaming/opera software/",
        "/appdata/local/chromium/",
        "/google/chrome/user data/",
        "/microsoft/edge/user data/",
        "/mozilla/firefox/profiles/",
        "/.config/google-chrome/",
        "/.config/chromium/",
        "/.mozilla/",
        "/documents/",
        "/desktop/",
        "/downloads/",
    ];
    FORBIDDEN_SEGMENTS.iter().any(|seg| norm.contains(seg))
}

fn sanitize_token(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(Detail::CAP));
    for c in s.chars() {
        if c.is_ascii_graphic() && c != '/' && c != '\\' {
            if out.len() + c.len_utf8() > Detail::CAP {
                break;
            }
            out.push(c);
        }
    }
    out
}

fn format_rule_name(namespace: &str, identifier: &str) -> String {
    if namespace.is_empty() || namespace == "default" {
        sanitize_token(identifier)
    } else {
        sanitize_token(&format!("{namespace}:{identifier}"))
    }
}

/// Metadata identifying the game-process buffer currently being scanned.
#[derive(Debug, Clone)]
pub struct ScanMeta {
    pub kind: YaraTargetKind,
    pub base: u64,
    pub chunk_offset: u64,
    pub target_name: String,
    pub file_sha256: Option<[u8; 32]>,
}

/// A structured YARA rule match ready to emit through the client evidence pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YaraMatch {
    pub rule: String,
    pub target_kind: YaraTargetKind,
    pub base: u64,
    pub offset: u64,
    pub match_count: u8,
    pub target_name: String,
    pub file_sha256: Option<[u8; 32]>,
}

impl YaraMatch {
    /// Encodes `(offset, target_kind, match_count)` into the `Finding.b` wire field.
    pub fn encoded_b(&self) -> u64 {
        encode_finding_b(self.offset, self.target_kind, self.match_count)
    }
}

/// Packs `(offset_48bit, YaraTargetKind_8bit, match_count_8bit)` into `Finding.b`.
pub fn encode_finding_b(offset: u64, kind: YaraTargetKind, match_count: u8) -> u64 {
    let off = offset & ((1u64 << 48) - 1);
    let k = (kind as u64) & 0xff;
    let c = match_count as u64;
    off | (k << 48) | (c << 56)
}

/// Unpacks `(offset, YaraTargetKind, match_count)` from `Finding.b`.
pub fn decode_finding_b(b: u64) -> (u64, YaraTargetKind, u8) {
    let offset = b & ((1u64 << 48) - 1);
    let kind = match (b >> 48) & 0xff {
        1 => YaraTargetKind::Module,
        2 => YaraTargetKind::MemoryRegion,
        _ => YaraTargetKind::Unspecified,
    };
    let count = (b >> 56) as u8;
    (offset, kind, count)
}

/// Compiled, immutable, thread-safe YARA rule set with enforced resource limits.
pub struct RuleSet {
    rules: Arc<yara_x::Rules>,
    limits: YaraLimits,
    rule_count: usize,
    source_sha256: [u8; 32],
}

impl fmt::Debug for RuleSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuleSet")
            .field("rule_count", &self.rule_count)
            .field("limits", &self.limits)
            .finish()
    }
}

impl RuleSet {
    /// Validates and compiles studio-supplied YARA rules under [`YaraLimits::default`].
    pub fn compile(source: &str) -> Result<Self, YaraError> {
        Self::compile_with_limits(source, YaraLimits::default())
    }

    /// Validates and compiles studio-supplied YARA rules under explicit [`YaraLimits`].
    pub fn compile_with_limits(source: &str, limits: YaraLimits) -> Result<Self, YaraError> {
        if source.trim().is_empty() {
            return Err(YaraError::EmptySource);
        }
        if source.len() > limits.max_source_bytes {
            return Err(YaraError::SourceTooLarge {
                len: source.len(),
                max: limits.max_source_bytes,
            });
        }
        if source.as_bytes().contains(&0) {
            return Err(YaraError::InvalidSource("source contains NUL byte"));
        }

        let compiled = catch_unwind(AssertUnwindSafe(|| {
            let mut compiler = yara_x::Compiler::new();
            compiler
                .add_source(source)
                .map_err(|e| YaraError::Compile(e.to_string()))?;
            let rules = compiler.build();
            let count = rules.iter().count();
            Ok::<_, YaraError>((rules, count))
        }))
        .map_err(|_| YaraError::Panicked)??;

        let (rules, rule_count) = compiled;
        if rule_count == 0 {
            return Err(YaraError::NoRules);
        }
        if rule_count > limits.max_rules {
            return Err(YaraError::TooManyRules {
                count: rule_count,
                max: limits.max_rules,
            });
        }

        let digest: [u8; 32] = Sha256::digest(source.as_bytes()).into();
        Ok(Self {
            rules: Arc::new(rules),
            limits,
            rule_count,
            source_sha256: digest,
        })
    }

    pub fn rule_count(&self) -> usize {
        self.rule_count
    }

    pub fn source_sha256(&self) -> [u8; 32] {
        self.source_sha256
    }

    pub fn limits(&self) -> YaraLimits {
        self.limits
    }

    /// Scans one bounded byte slice against the compiled rules.
    ///
    /// Enforces `max_target_bytes`, `max_matches_per_pattern`, `max_matches_per_target`,
    /// `scan_timeout`, and the optional wall-clock `deadline`. Never panics.
    pub fn scan_buffer(
        &self,
        data: &[u8],
        meta: &ScanMeta,
        deadline: Option<Instant>,
    ) -> Result<Vec<YaraMatch>, YaraError> {
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                return Err(YaraError::BudgetExceeded);
            }
        }
        if data.is_empty() {
            return Ok(Vec::new());
        }
        let slice = &data[..data.len().min(self.limits.max_target_bytes)];
        let timeout = self.limits.scan_timeout.max(Duration::from_secs(1));
        let max_per_pattern = self.limits.max_matches_per_pattern.max(1);
        let max_per_target = self.limits.max_matches_per_target;

        let result = catch_unwind(AssertUnwindSafe(|| {
            let mut scanner = yara_x::Scanner::new(&self.rules);
            scanner.fast_scan(true);
            scanner.max_matches_per_pattern(max_per_pattern);
            scanner.set_timeout(timeout);

            let scan_res = match scanner.scan(slice) {
                Ok(r) => r,
                Err(yara_x::ScanError::Timeout) => return Err(YaraError::Timeout),
                Err(e) => return Err(YaraError::Scan(e.to_string())),
            };

            let mut out = Vec::new();
            for rule in scan_res.matching_rules().take(max_per_target) {
                let mut first_offset: Option<u64> = None;
                let mut match_count: usize = 0;
                for pat in rule.patterns() {
                    for m in pat.matches() {
                        let start = m.range().start as u64;
                        first_offset = Some(match first_offset {
                            Some(cur) => cur.min(start),
                            None => start,
                        });
                        match_count = match_count.saturating_add(1);
                    }
                }
                let name = format_rule_name(rule.namespace(), rule.identifier());
                if name.is_empty() {
                    continue;
                }
                out.push(YaraMatch {
                    rule: name,
                    target_kind: meta.kind,
                    base: meta.base,
                    offset: meta.chunk_offset.saturating_add(first_offset.unwrap_or(0)),
                    match_count: match_count.min(u8::MAX as usize) as u8,
                    target_name: sanitize_token(&meta.target_name),
                    file_sha256: meta.file_sha256,
                });
            }
            Ok(out)
        }))
        .map_err(|_| YaraError::Panicked)??;

        Ok(result)
    }
}

/// One loaded module reported by a [`ProcessSource`].
#[derive(Debug, Clone)]
pub struct ModuleEntry {
    pub pid: u32,
    pub base: usize,
    pub size: usize,
    pub path: String,
    pub file_sha256: Option<[u8; 32]>,
}

/// One committed memory region reported by a [`ProcessSource`].
#[derive(Debug, Clone, Copy)]
pub struct RegionEntry {
    pub pid: u32,
    pub base: usize,
    pub size: usize,
    pub committed: bool,
    pub readable: bool,
    pub executable: bool,
}

/// Abstraction over game-process module and memory reads so the incremental YARA scanner
/// job can be unit-tested deterministically on every platform.
pub trait ProcessSource: Send {
    /// Returns the single game PID this source is bound to.
    fn pid(&self) -> u32;
    /// Populates `out` with loaded modules of the game process and `all_loaded_bases` with
    /// every loader-listed module base of the game process (used for scope verification).
    fn list_modules(&mut self, out: &mut Vec<ModuleEntry>, all_loaded_bases: &mut Vec<usize>);
    /// Reads up to `buf.len()` bytes of `module` starting at `offset`.
    fn read_module_chunk(
        &mut self,
        module: &ModuleEntry,
        offset: usize,
        buf: &mut [u8],
    ) -> Option<usize>;
    /// Returns the next candidate non-image memory region starting at or after `after`.
    fn next_exec_region(&mut self, after: usize) -> Option<RegionEntry>;
    /// Reads up to `buf.len()` bytes of game-process memory at `addr`.
    fn read_memory(&mut self, addr: usize, buf: &mut [u8]) -> Option<usize>;
}

enum ScanPhase {
    Modules {
        idx: usize,
        offset: usize,
    },
    Memory {
        next_addr: usize,
        current: Option<RegionEntry>,
        offset: usize,
    },
    Done,
}

/// Incremental, budgeted YARA scanning [`Job`] for the game process.
pub struct YaraScanJob<S: ProcessSource> {
    rules: Arc<RuleSet>,
    source: S,
    scope: ScopePolicy,
    modules: Vec<ModuleEntry>,
    loaded_bases: Vec<usize>,
    phase: ScanPhase,
    buf: Vec<u8>,
    pass_started: Option<Instant>,
    pass_bytes: usize,
    pass_matches: usize,
    observed_any: bool,
    seen: Seen,
}

impl<S: ProcessSource> YaraScanJob<S> {
    pub fn new(rules: Arc<RuleSet>, source: S) -> Self {
        let scope = ScopePolicy::for_pid(source.pid());
        let step_buf = rules.limits().max_step_bytes.max(1024);
        Self {
            rules,
            source,
            scope,
            modules: Vec::new(),
            loaded_bases: Vec::new(),
            phase: ScanPhase::Done,
            buf: vec![0u8; step_buf],
            pass_started: None,
            pass_bytes: 0,
            pass_matches: 0,
            observed_any: false,
            seen: Seen::new(512),
        }
    }

    fn pass_budget_exhausted(&self) -> bool {
        let lim = self.rules.limits();
        if self.pass_bytes >= lim.max_pass_bytes || self.pass_matches >= lim.max_matches_per_pass {
            return true;
        }
        self.pass_started
            .is_some_and(|t0| t0.elapsed() >= lim.max_pass_time)
    }

    fn emit_matches(&mut self, matches: Vec<YaraMatch>, ctx: &Ctx<'_>) {
        let lim = self.rules.limits();
        for m in matches {
            if self.pass_matches >= lim.max_matches_per_pass {
                break;
            }
            let key = fnv1a(&[
                b"yara",
                m.rule.as_bytes(),
                &m.base.to_le_bytes(),
                &m.offset.to_le_bytes(),
            ]);
            if !self.seen.first(key) {
                continue;
            }
            self.pass_matches += 1;
            ctx.report_target(
                FindingCode::YaraMatch as u32,
                m.base,
                m.encoded_b(),
                &m.rule,
                &m.target_name,
                m.file_sha256,
            );
        }
    }

    fn advance_offset(offset: usize, read_len: usize, limit: usize, overlap: usize) -> usize {
        if read_len == 0 {
            return limit;
        }
        let next_end = offset.saturating_add(read_len);
        if next_end >= limit {
            return limit;
        }
        let step = read_len.saturating_sub(overlap).max(1);
        offset.saturating_add(step)
    }
}

impl<S: ProcessSource> Job for YaraScanJob<S> {
    fn name(&self) -> &'static str {
        "yara_scan"
    }

    fn budget(&self) -> JobBudget {
        JobBudget {
            period_gameplay: Some(Duration::from_secs(30)),
            period_idle: Some(Duration::from_secs(10)),
            max_step: Duration::from_micros(450),
            max_cpu_per_run: Duration::from_millis(40),
            share: 0.1,
            priority: 1,
        }
    }

    fn begin(&mut self) {
        self.modules.clear();
        self.loaded_bases.clear();
        self.source
            .list_modules(&mut self.modules, &mut self.loaded_bases);
        self.loaded_bases.sort_unstable();
        self.loaded_bases.dedup();
        self.phase = ScanPhase::Modules { idx: 0, offset: 0 };
        self.pass_started = Some(Instant::now());
        self.pass_bytes = 0;
        self.pass_matches = 0;
        self.observed_any = false;
    }

    fn step(&mut self, ctx: &Ctx<'_>) -> Step {
        if self.pass_budget_exhausted() {
            self.phase = ScanPhase::Done;
            return Step::Done;
        }
        let lim = self.rules.limits();
        let step_deadline = Instant::now() + lim.max_step_time;

        loop {
            match self.phase {
                ScanPhase::Modules { idx, offset } => {
                    let Some(m) = self.modules.get(idx).cloned() else {
                        self.phase = ScanPhase::Memory {
                            next_addr: 0,
                            current: None,
                            offset: 0,
                        };
                        continue;
                    };
                    let Ok(target_name) =
                        self.scope
                            .validate_module(m.pid, m.base, &self.loaded_bases, &m.path)
                    else {
                        self.phase = ScanPhase::Modules {
                            idx: idx + 1,
                            offset: 0,
                        };
                        continue;
                    };
                    let clamped_size = m.size.min(lim.max_target_bytes);
                    if offset >= clamped_size {
                        self.phase = ScanPhase::Modules {
                            idx: idx + 1,
                            offset: 0,
                        };
                        continue;
                    }
                    let remaining_pass = lim.max_pass_bytes.saturating_sub(self.pass_bytes);
                    let want = (clamped_size - offset)
                        .min(lim.max_step_bytes)
                        .min(remaining_pass)
                        .min(self.buf.len());
                    if want == 0 {
                        self.phase = ScanPhase::Done;
                        return Step::Done;
                    }
                    let Some(n) = self
                        .source
                        .read_module_chunk(&m, offset, &mut self.buf[..want])
                    else {
                        self.phase = ScanPhase::Modules {
                            idx: idx + 1,
                            offset: 0,
                        };
                        continue;
                    };
                    if n == 0 {
                        self.phase = ScanPhase::Modules {
                            idx: idx + 1,
                            offset: 0,
                        };
                        continue;
                    }
                    self.observed_any = true;
                    self.pass_bytes = self.pass_bytes.saturating_add(n);
                    let meta = ScanMeta {
                        kind: YaraTargetKind::Module,
                        base: m.base as u64,
                        chunk_offset: offset as u64,
                        target_name,
                        file_sha256: m.file_sha256,
                    };
                    if let Ok(matches) =
                        self.rules
                            .scan_buffer(&self.buf[..n], &meta, Some(step_deadline))
                    {
                        self.emit_matches(matches, ctx);
                    }
                    let next_off =
                        Self::advance_offset(offset, n, clamped_size, lim.chunk_overlap_bytes);
                    self.phase = if next_off >= clamped_size {
                        ScanPhase::Modules {
                            idx: idx + 1,
                            offset: 0,
                        }
                    } else {
                        ScanPhase::Modules {
                            idx,
                            offset: next_off,
                        }
                    };
                    return Step::Continue;
                }
                ScanPhase::Memory {
                    next_addr,
                    current,
                    offset,
                } => {
                    let reg = match current {
                        Some(r) => r,
                        None => match self.source.next_exec_region(next_addr) {
                            Some(r) => r,
                            None => {
                                if !self.observed_any {
                                    ctx.fail(FailReason::Read);
                                }
                                self.phase = ScanPhase::Done;
                                return Step::Done;
                            }
                        },
                    };
                    let after_reg = reg.base.saturating_add(reg.size.max(1));
                    let Ok(clamped_size) = self.scope.validate_memory_region(
                        reg.pid,
                        reg.committed,
                        reg.readable,
                        reg.executable,
                        reg.size,
                        lim.max_target_bytes,
                    ) else {
                        self.phase = ScanPhase::Memory {
                            next_addr: after_reg,
                            current: None,
                            offset: 0,
                        };
                        continue;
                    };
                    if offset >= clamped_size {
                        self.phase = ScanPhase::Memory {
                            next_addr: after_reg,
                            current: None,
                            offset: 0,
                        };
                        continue;
                    }
                    let remaining_pass = lim.max_pass_bytes.saturating_sub(self.pass_bytes);
                    let want = (clamped_size - offset)
                        .min(lim.max_step_bytes)
                        .min(remaining_pass)
                        .min(self.buf.len());
                    if want == 0 {
                        self.phase = ScanPhase::Done;
                        return Step::Done;
                    }
                    let addr = reg.base.saturating_add(offset);
                    let Some(n) = self.source.read_memory(addr, &mut self.buf[..want]) else {
                        self.phase = ScanPhase::Memory {
                            next_addr: after_reg,
                            current: None,
                            offset: 0,
                        };
                        continue;
                    };
                    if n == 0 {
                        self.phase = ScanPhase::Memory {
                            next_addr: after_reg,
                            current: None,
                            offset: 0,
                        };
                        continue;
                    }
                    self.observed_any = true;
                    self.pass_bytes = self.pass_bytes.saturating_add(n);
                    let meta = ScanMeta {
                        kind: YaraTargetKind::MemoryRegion,
                        base: reg.base as u64,
                        chunk_offset: offset as u64,
                        target_name: String::new(),
                        file_sha256: None,
                    };
                    if let Ok(matches) =
                        self.rules
                            .scan_buffer(&self.buf[..n], &meta, Some(step_deadline))
                    {
                        self.emit_matches(matches, ctx);
                    }
                    let next_off =
                        Self::advance_offset(offset, n, clamped_size, lim.chunk_overlap_bytes);
                    self.phase = if next_off >= clamped_size {
                        ScanPhase::Memory {
                            next_addr: after_reg,
                            current: None,
                            offset: 0,
                        }
                    } else {
                        ScanPhase::Memory {
                            next_addr: after_reg,
                            current: Some(reg),
                            offset: next_off,
                        }
                    };
                    return Step::Continue;
                }
                ScanPhase::Done => return Step::Done,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use carthago_sched::drive_report;

    const SYNTHETIC_RULES: &str = r#"
rule synthetic_marker_alpha {
    meta:
        author = "carthago-test"
    strings:
        $sig = "CARTHAGO_SYNTHETIC_MARKER_ALPHA_01" ascii
    condition:
        $sig
}

rule synthetic_hex_pattern {
    strings:
        $h = { DE AD BE EF 43 41 52 54 48 41 47 4F }
    condition:
        $h
}
"#;

    struct MockSource {
        pid: u32,
        modules: Vec<(ModuleEntry, Vec<u8>)>,
        loaded_bases: Vec<usize>,
        regions: Vec<(RegionEntry, Vec<u8>)>,
    }

    impl ProcessSource for MockSource {
        fn pid(&self) -> u32 {
            self.pid
        }

        fn list_modules(&mut self, out: &mut Vec<ModuleEntry>, all_loaded_bases: &mut Vec<usize>) {
            out.extend(self.modules.iter().map(|(m, _)| m.clone()));
            all_loaded_bases.extend_from_slice(&self.loaded_bases);
        }

        fn read_module_chunk(
            &mut self,
            module: &ModuleEntry,
            offset: usize,
            buf: &mut [u8],
        ) -> Option<usize> {
            let (_, data) = self.modules.iter().find(|(m, _)| m.base == module.base)?;
            let slice = data.get(offset..)?;
            let n = slice.len().min(buf.len());
            buf[..n].copy_from_slice(&slice[..n]);
            Some(n)
        }

        fn next_exec_region(&mut self, after: usize) -> Option<RegionEntry> {
            self.regions
                .iter()
                .map(|(r, _)| *r)
                .filter(|r| r.base >= after)
                .min_by_key(|r| r.base)
        }

        fn read_memory(&mut self, addr: usize, buf: &mut [u8]) -> Option<usize> {
            let (r, data) = self
                .regions
                .iter()
                .find(|(r, _)| addr >= r.base && addr < r.base + r.size)?;
            let off = addr - r.base;
            let slice = data.get(off..)?;
            let n = slice.len().min(buf.len());
            buf[..n].copy_from_slice(&slice[..n]);
            Some(n)
        }
    }

    #[test]
    fn compile_validation_rejects_malformed_and_oversized_rules() {
        assert_eq!(RuleSet::compile("").unwrap_err(), YaraError::EmptySource);
        assert_eq!(
            RuleSet::compile("   \n\t ").unwrap_err(),
            YaraError::EmptySource
        );
        assert!(matches!(
            RuleSet::compile("rule a { condition: true }\0"),
            Err(YaraError::InvalidSource(_))
        ));
        assert!(matches!(
            RuleSet::compile("rule broken { strings: $a = \"unterminated }"),
            Err(YaraError::Compile(_))
        ));
        assert!(matches!(
            RuleSet::compile("import \"pe\"\nrule uses_disabled_module { condition: true }"),
            Err(YaraError::Compile(_))
        ));

        let lim = YaraLimits {
            max_source_bytes: 32,
            ..Default::default()
        };
        assert!(matches!(
            RuleSet::compile_with_limits(SYNTHETIC_RULES, lim),
            Err(YaraError::SourceTooLarge { .. })
        ));

        let lim_rules = YaraLimits {
            max_rules: 1,
            ..Default::default()
        };
        assert!(matches!(
            RuleSet::compile_with_limits(SYNTHETIC_RULES, lim_rules),
            Err(YaraError::TooManyRules { count: 2, max: 1 })
        ));
    }

    #[test]
    fn synthetic_positive_and_negative_matches() {
        let rs = RuleSet::compile(SYNTHETIC_RULES).expect("valid synthetic rules");
        assert_eq!(rs.rule_count(), 2);

        let clean = b"normal game asset bytes with nothing suspicious";
        let meta = ScanMeta {
            kind: YaraTargetKind::Module,
            base: 0x7ff6_0000_0000,
            chunk_offset: 0,
            target_name: "game_renderer.dll".into(),
            file_sha256: Some([0xab; 32]),
        };
        let none = rs.scan_buffer(clean, &meta, None).unwrap();
        assert!(none.is_empty());

        let mut hit_buf = vec![0u8; 128];
        let marker = b"CARTHAGO_SYNTHETIC_MARKER_ALPHA_01";
        hit_buf[40..40 + marker.len()].copy_from_slice(marker);
        let hits = rs.scan_buffer(&hit_buf, &meta, None).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule, "synthetic_marker_alpha");
        assert_eq!(hits[0].offset, 40);
        assert_eq!(hits[0].target_kind, YaraTargetKind::Module);
        assert_eq!(hits[0].target_name, "game_renderer.dll");
        assert_eq!(hits[0].match_count, 1);

        let (off, kind, cnt) = decode_finding_b(hits[0].encoded_b());
        assert_eq!((off, kind, cnt), (40, YaraTargetKind::Module, 1));
    }

    #[test]
    fn scan_buffer_enforces_deadline_and_target_byte_cap() {
        let lim = YaraLimits {
            max_target_bytes: 64,
            ..Default::default()
        };
        let rs = RuleSet::compile_with_limits(SYNTHETIC_RULES, lim).unwrap();
        let meta = ScanMeta {
            kind: YaraTargetKind::MemoryRegion,
            base: 0x1000_0000,
            chunk_offset: 0,
            target_name: String::new(),
            file_sha256: None,
        };

        // Expired deadline fails immediately without scanning.
        let past = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        assert_eq!(
            rs.scan_buffer(b"CARTHAGO_SYNTHETIC_MARKER_ALPHA_01", &meta, Some(past))
                .unwrap_err(),
            YaraError::BudgetExceeded
        );

        // Marker placed past max_target_bytes is never read/matched.
        let mut buf = vec![0u8; 256];
        let marker = b"CARTHAGO_SYNTHETIC_MARKER_ALPHA_01";
        buf[100..100 + marker.len()].copy_from_slice(marker);
        let hits = rs.scan_buffer(&buf, &meta, None).unwrap();
        assert!(hits.is_empty());
    }

    #[test]
    fn scope_guard_blocks_foreign_processes_browser_data_and_user_docs() {
        let scope = ScopePolicy::for_pid(4242);
        let loaded = vec![0x1000_0000usize, 0x2000_0000usize];

        // Unrelated PID is rejected for both modules and memory.
        assert_eq!(
            scope.validate_process(9999),
            Err(ScopeError::ForeignProcess {
                expected_pid: 4242,
                got_pid: 9999
            })
        );
        assert!(matches!(
            scope.validate_module(9999, 0x1000_0000, &loaded, r"C:\Game\mod.dll"),
            Err(ScopeError::ForeignProcess { .. })
        ));
        assert!(matches!(
            scope.validate_memory_region(9999, true, true, true, 4096, 65536),
            Err(ScopeError::ForeignProcess { .. })
        ));

        // Module not in the game's loader list is rejected.
        assert_eq!(
            scope.validate_module(4242, 0x3000_0000, &loaded, r"C:\Game\unloaded.dll"),
            Err(ScopeError::ModuleNotLoaded { base: 0x3000_0000 })
        );

        // Browser data and user document paths are refused even if a caller passes a loaded base.
        for forbidden in [
            r"C:\Users\Alice\AppData\Local\Google\Chrome\User Data\Default\Cookies",
            r"C:\Users\Alice\AppData\Roaming\Mozilla\Firefox\Profiles\abc\places.sqlite",
            r"C:\Users\Alice\AppData\Local\Microsoft\Edge\User Data\Default\Login Data",
            r"C:\Users\Alice\Documents\taxes.docx",
            r"C:\Users\Alice\Desktop\notes.txt",
            r"C:\Users\Alice\Downloads\archive.zip",
            "/home/alice/.config/google-chrome/Default/Cookies",
        ] {
            assert_eq!(
                scope.validate_module(4242, 0x1000_0000, &loaded, forbidden),
                Err(ScopeError::ForbiddenPath),
                "expected {forbidden} to be rejected"
            );
        }

        // Valid game module returns only the base file name, never the full path.
        assert_eq!(
            scope.validate_module(4242, 0x1000_0000, &loaded, r"C:\Games\Title\mod_test.dll"),
            Ok("mod_test.dll".to_string())
        );

        // Non-committed, unreadable, or non-executable memory regions are refused.
        assert_eq!(
            scope.validate_memory_region(4242, false, true, true, 4096, 65536),
            Err(ScopeError::MemoryNotAllowed)
        );
        assert_eq!(
            scope.validate_memory_region(4242, true, false, true, 4096, 65536),
            Err(ScopeError::MemoryNotAllowed)
        );
        assert_eq!(
            scope.validate_memory_region(4242, true, true, false, 4096, 65536),
            Err(ScopeError::MemoryNotAllowed)
        );
    }

    #[test]
    fn incremental_job_matches_across_chunk_boundary_and_respects_scope_and_budget() {
        let lim = YaraLimits {
            max_step_bytes: 512,
            chunk_overlap_bytes: 64,
            max_pass_bytes: 4096,
            max_step_time: Duration::from_millis(50),
            max_pass_time: Duration::from_secs(2),
            ..Default::default()
        };
        let rs = Arc::new(RuleSet::compile_with_limits(SYNTHETIC_RULES, lim).unwrap());

        // Module buffer with a synthetic marker straddling the 512-byte chunk boundary.
        let mut mod_bytes = vec![0u8; 1024];
        let marker = b"CARTHAGO_SYNTHETIC_MARKER_ALPHA_01";
        mod_bytes[500..500 + marker.len()].copy_from_slice(marker);

        // Executable memory region with the synthetic hex signature.
        let mut mem_bytes = vec![0u8; 512];
        let hex_sig = [
            0xDE, 0xAD, 0xBE, 0xEF, 0x43, 0x41, 0x52, 0x54, 0x48, 0x41, 0x47, 0x4F,
        ];
        mem_bytes[64..64 + hex_sig.len()].copy_from_slice(&hex_sig);

        // Out-of-scope entries (foreign PID, browser path, non-exec memory) carry markers
        // that MUST NOT produce findings.
        let mut forbidden_bytes = vec![0u8; 256];
        forbidden_bytes[0..marker.len()].copy_from_slice(marker);

        let src = MockSource {
            pid: 7000,
            loaded_bases: vec![0x1000_0000, 0x2000_0000],
            modules: vec![
                (
                    ModuleEntry {
                        pid: 7000,
                        base: 0x1000_0000,
                        size: mod_bytes.len(),
                        path: r"C:\Games\Demo\synthetic_mod.dll".into(),
                        file_sha256: Some([0x11; 32]),
                    },
                    mod_bytes,
                ),
                (
                    ModuleEntry {
                        pid: 7000,
                        base: 0x2000_0000,
                        size: forbidden_bytes.len(),
                        path: r"C:\Users\Player\Documents\private.dll".into(),
                        file_sha256: None,
                    },
                    forbidden_bytes.clone(),
                ),
                (
                    ModuleEntry {
                        pid: 9999,
                        base: 0x1000_0000,
                        size: forbidden_bytes.len(),
                        path: r"C:\Games\Other\foreign.dll".into(),
                        file_sha256: None,
                    },
                    forbidden_bytes.clone(),
                ),
            ],
            regions: vec![
                (
                    RegionEntry {
                        pid: 7000,
                        base: 0x4000_0000,
                        size: mem_bytes.len(),
                        committed: true,
                        readable: true,
                        executable: true,
                    },
                    mem_bytes,
                ),
                (
                    RegionEntry {
                        pid: 7000,
                        base: 0x5000_0000,
                        size: forbidden_bytes.len(),
                        committed: true,
                        readable: true,
                        executable: false,
                    },
                    forbidden_bytes,
                ),
            ],
        };

        let mut job = YaraScanJob::new(rs, src);
        let (findings, done, fail) = drive_report(&mut job, 100);
        assert!(done);
        assert!(fail.is_none());
        assert_eq!(findings.len(), 2, "got findings: {findings:?}");

        let mod_hit = findings
            .iter()
            .find(|f| f.detail.as_str() == "synthetic_marker_alpha")
            .expect("module boundary match");
        assert_eq!(mod_hit.code, FindingCode::YaraMatch as u32);
        assert_eq!(mod_hit.a, 0x1000_0000);
        assert_eq!(mod_hit.target.as_str(), "synthetic_mod.dll");
        assert_eq!(mod_hit.file_sha256, Some([0x11; 32]));
        let (off, kind, cnt) = decode_finding_b(mod_hit.b);
        assert_eq!((off, kind, cnt), (500, YaraTargetKind::Module, 1));

        let mem_hit = findings
            .iter()
            .find(|f| f.detail.as_str() == "synthetic_hex_pattern")
            .expect("memory region match");
        assert_eq!(mem_hit.code, FindingCode::YaraMatch as u32);
        assert_eq!(mem_hit.a, 0x4000_0000);
        assert!(mem_hit.target.is_empty());
        assert!(mem_hit.file_sha256.is_none());
        let (off, kind, cnt) = decode_finding_b(mem_hit.b);
        assert_eq!((off, kind, cnt), (64, YaraTargetKind::MemoryRegion, 1));

        // Second pass deduplicates previously reported matches.
        let (findings2, done2, fail2) = drive_report(&mut job, 100);
        assert!(done2);
        assert!(fail2.is_none());
        assert!(findings2.is_empty());
    }

    #[test]
    fn pass_byte_budget_stops_scanning_promptly() {
        let lim = YaraLimits {
            max_step_bytes: 256,
            chunk_overlap_bytes: 0,
            max_pass_bytes: 256,
            max_step_time: Duration::from_millis(50),
            max_pass_time: Duration::from_secs(2),
            ..Default::default()
        };
        let rs = Arc::new(RuleSet::compile_with_limits(SYNTHETIC_RULES, lim).unwrap());

        let mut mod_bytes = vec![0u8; 1024];
        let marker = b"CARTHAGO_SYNTHETIC_MARKER_ALPHA_01";
        // Marker lies beyond the 256-byte pass budget.
        mod_bytes[700..700 + marker.len()].copy_from_slice(marker);

        let src = MockSource {
            pid: 7000,
            loaded_bases: vec![0x1000_0000],
            modules: vec![(
                ModuleEntry {
                    pid: 7000,
                    base: 0x1000_0000,
                    size: mod_bytes.len(),
                    path: r"C:\Games\Demo\large.dll".into(),
                    file_sha256: None,
                },
                mod_bytes,
            )],
            regions: Vec::new(),
        };

        let mut job = YaraScanJob::new(rs, src);
        let (findings, done, _) = drive_report(&mut job, 100);
        assert!(done);
        assert!(findings.is_empty());
    }
}

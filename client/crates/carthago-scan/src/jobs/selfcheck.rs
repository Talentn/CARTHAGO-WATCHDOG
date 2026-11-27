use std::time::Duration;

use carthago_proto::v1::{FindingCode, SelfCheckKind};
use carthago_sched::{AnswerStatus, Challenge, Ctx, FailReason, Job, JobBudget, Responder, Step};

use crate::pe::{first_diff, section_pages, Dir, DiskImage, Headers, DIR_EXPORT, DIR_IAT};
use crate::seen::{fnv1a, Seen};
use crate::selfcheck::{self, CHALLENGE_SELF_CODE};
use crate::win::{self, File, Mapped};

const PAGE: u32 = 4096;

/// Base of the module this code is linked into: the SDK's DLL, or the game's own program
/// when the SDK is linked into it.
pub fn own_base() -> Option<usize> {
    let here = own_base as *const () as usize;
    let m = win::query(here)?;
    (!m.AllocationBase.is_null()).then_some(m.AllocationBase as usize)
}

/// The SDK's own module: where it is loaded and its file on disk.
struct Own {
    base: usize,
    disk: DiskImage<File>,
}

fn open_own() -> Option<Own> {
    let base = own_base()?;
    let mut disk = DiskImage::open(win::open_module_file(base)?)?;
    // Trust the section layout on disk, but only if the mapped headers agree.
    let mapped = Headers::parse(&Mapped(base))?;
    if mapped.sections != disk.h.sections || !disk.load_relocs() {
        return None;
    }
    Some(Own { base, disk })
}

/// Which build of the SDK this is ([`selfcheck::code_id`] of its own file). It reads the
/// whole file's code, a few milliseconds: call it once, off the game thread.
pub fn own_code_id() -> Option<[u8; 32]> {
    selfcheck::code_id(&open_own()?.disk)
}

/// The SDK compares its own code and its own export directory in memory with its file on
/// disk. A difference is reported as an observation about the scanner. It is not proof of
/// anything: whoever can change the SDK's code can change this check too, and security
/// software that hooks every process changes code as well. A pass that cannot read the file
/// or the memory says so, and counts as a failed pass instead of a clean one.
pub struct SelfCheck {
    own: Option<Own>,
    /// (rva, length, what it is part of)
    pages: Vec<(u32, u32, SelfCheckKind)>,
    page: usize,
    masks: Vec<Dir>,
    actual: Vec<u8>,
    expected: Vec<u8>,
    seen: Seen,
}

impl SelfCheck {
    pub fn new() -> Self {
        Self {
            own: None,
            pages: Vec::new(),
            page: 0,
            masks: Vec::new(),
            actual: vec![0; PAGE as usize],
            expected: vec![0; PAGE as usize],
            seen: Seen::new(64),
        }
    }

    fn open(&mut self) -> bool {
        let Some(own) = open_own() else {
            return false;
        };
        let h = &own.disk.h;
        let mut code = Vec::new();
        if !h
            .exec_sections()
            .all(|s| section_pages(h, s, PAGE, &mut code))
        {
            return false;
        }
        self.pages = code
            .into_iter()
            .map(|(rva, len)| (rva, len, SelfCheckKind::Code))
            .collect();
        let exports = h.dirs[DIR_EXPORT];
        let mut at = exports.rva;
        let end = exports.rva.saturating_add(exports.size.min(1 << 20));
        while at < end {
            let len = PAGE.min(end - at);
            self.pages.push((at, len, SelfCheckKind::Exports));
            at += len;
        }
        self.masks = vec![h.dirs[DIR_IAT]];
        self.own = Some(own);
        true
    }

    fn compare_page(&mut self, ctx: &Ctx<'_>) {
        let Some(own) = &self.own else { return };
        let (rva, len, kind) = self.pages[self.page];
        let (a, e) = (
            &mut self.actual[..len as usize],
            &mut self.expected[..len as usize],
        );
        if !win::read_self(own.base + rva as usize, a)
            || !own.disk.expected(rva, e, own.base as u64)
        {
            ctx.fail(FailReason::Read);
            return;
        }
        let Some(off) = first_diff(a, e, rva, &self.masks) else {
            return;
        };
        if self.seen.first(fnv1a(&[&[kind as u8], &rva.to_le_bytes()])) {
            ctx.report(
                FindingCode::SelfCheck as u32,
                own.base as u64 + rva as u64 + off as u64,
                kind as u64,
            );
        }
    }
}

impl Default for SelfCheck {
    fn default() -> Self {
        Self::new()
    }
}

impl Job for SelfCheck {
    fn name(&self) -> &'static str {
        "self_check"
    }
    fn budget(&self) -> JobBudget {
        JobBudget {
            period_gameplay: Some(Duration::from_secs(60)),
            period_idle: Some(Duration::from_secs(20)),
            max_step: Duration::from_micros(400),
            max_cpu_per_run: Duration::from_millis(60),
            share: 0.15,
            priority: 2,
        }
    }
    fn begin(&mut self) {
        self.page = 0;
    }
    fn step(&mut self, ctx: &Ctx<'_>) -> Step {
        if self.own.is_none() && !self.open() {
            ctx.fail(FailReason::Read);
            return Step::Done;
        }
        for _ in 0..2 {
            if self.page >= self.pages.len() {
                return Step::Done;
            }
            self.compare_page(ctx);
            self.page += 1;
        }
        Step::Continue
    }
}

/// Answers the gateway's self-code challenges on the scan worker: a keyed digest of a range
/// of the SDK's own code as it is in memory ([`selfcheck::code_answer`]). It reads this
/// process only, and only inside the SDK's own executable sections.
pub struct SelfResponder {
    own: Option<Own>,
    tried: bool,
}

impl SelfResponder {
    pub fn new() -> Self {
        Self {
            own: None,
            tried: false,
        }
    }
}

impl Default for SelfResponder {
    fn default() -> Self {
        Self::new()
    }
}

impl Responder for SelfResponder {
    fn answer(&mut self, c: &Challenge) -> (AnswerStatus, Vec<u8>) {
        if c.kind != CHALLENGE_SELF_CODE {
            return (AnswerStatus::Unsupported, Vec::new());
        }
        if !self.tried {
            self.tried = true;
            self.own = open_own();
        }
        let Some(own) = &self.own else {
            return (AnswerStatus::Failed, Vec::new());
        };
        let (Ok(rva), Ok(len)) = (u32::try_from(c.offset), u32::try_from(c.length)) else {
            return (AnswerStatus::Failed, Vec::new());
        };
        let base = own.base;
        let mem = |rva: u32, buf: &mut [u8]| win::read_self(base + rva as usize, buf);
        match selfcheck::code_answer(&own.disk, &mem, base as u64, &c.nonce, rva, len) {
            Some(d) => (AnswerStatus::Ok, d.to_vec()),
            None => (AnswerStatus::Failed, Vec::new()),
        }
    }
}

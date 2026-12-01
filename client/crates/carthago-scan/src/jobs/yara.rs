use std::sync::Arc;

use carthago_sched::{Ctx, Job, JobBudget, Step};
use windows_sys::Win32::System::Memory::{MEM_COMMIT, MEM_IMAGE};

use crate::paths::Dirs;
use crate::win;
use crate::yara::{ModuleEntry, ProcessSource, RegionEntry, RuleSet, YaraScanJob};

const USER_TOP: usize = 0x7FFF_FFFF_0000;
const MAX_REGION_SCAN_SIZE: usize = 16 * 1024 * 1024;

/// Windows self-process source for [`YaraScanJob`].
///
/// Strictly bounded to `GetCurrentProcess()` (the game process itself): reads only
/// loader-listed non-system modules and committed, readable, executable non-image memory
/// regions via `ReadProcessMemory` on the current process handle.
pub struct WinProcessSource {
    pid: u32,
    dirs: Arc<Dirs>,
}

impl WinProcessSource {
    pub fn new(dirs: Arc<Dirs>) -> Self {
        Self {
            pid: std::process::id(),
            dirs,
        }
    }

    fn module_image_span(base: usize) -> usize {
        let mut total = 0usize;
        let mut addr = base;
        for _ in 0..64 {
            let Some(m) = win::query(addr) else {
                break;
            };
            if m.AllocationBase as usize != base || m.Type != MEM_IMAGE {
                break;
            }
            let next = (m.BaseAddress as usize).saturating_add(m.RegionSize);
            total = next.saturating_sub(base);
            if next <= addr || total >= MAX_REGION_SCAN_SIZE {
                break;
            }
            addr = next;
        }
        total.min(MAX_REGION_SCAN_SIZE)
    }
}

impl ProcessSource for WinProcessSource {
    fn pid(&self) -> u32 {
        self.pid
    }

    fn list_modules(&mut self, out: &mut Vec<ModuleEntry>, all_loaded_bases: &mut Vec<usize>) {
        win::modules(all_loaded_bases);
        for &base in all_loaded_bases.iter() {
            let Some(path) = win::module_path(base) else {
                continue;
            };
            // Focus on non-system modules (game folder, Program Files, other/injected).
            if self.dirs.classify(&path).is_none() {
                continue;
            }
            let size = Self::module_image_span(base);
            if size == 0 {
                continue;
            }
            out.push(ModuleEntry {
                pid: self.pid,
                base,
                size,
                path,
                file_sha256: None,
            });
        }
    }

    fn read_module_chunk(
        &mut self,
        module: &ModuleEntry,
        offset: usize,
        buf: &mut [u8],
    ) -> Option<usize> {
        let addr = module.base.checked_add(offset)?;
        let m = win::query(addr)?;
        if m.AllocationBase as usize != module.base
            || m.State != MEM_COMMIT
            || m.Type != MEM_IMAGE
            || !win::is_readable(m.Protect)
        {
            return None;
        }
        let region_end = (m.BaseAddress as usize).saturating_add(m.RegionSize);
        let avail = region_end.saturating_sub(addr).min(buf.len());
        if avail == 0 {
            return None;
        }
        win::read_self(addr, &mut buf[..avail]).then_some(avail)
    }

    fn next_exec_region(&mut self, after: usize) -> Option<RegionEntry> {
        let mut addr = after;
        for _ in 0..4096 {
            let m = win::query(addr)?;
            let base = m.BaseAddress as usize;
            let next = base.saturating_add(m.RegionSize);
            if m.State == MEM_COMMIT
                && m.Type != MEM_IMAGE
                && win::is_exec(m.Protect)
                && win::is_readable(m.Protect)
            {
                return Some(RegionEntry {
                    pid: self.pid,
                    base,
                    size: m.RegionSize,
                    committed: true,
                    readable: true,
                    executable: true,
                });
            }
            if next <= addr || next >= USER_TOP {
                return None;
            }
            addr = next;
        }
        None
    }

    fn read_memory(&mut self, addr: usize, buf: &mut [u8]) -> Option<usize> {
        let m = win::query(addr)?;
        if m.State != MEM_COMMIT
            || m.Type == MEM_IMAGE
            || !win::is_exec(m.Protect)
            || !win::is_readable(m.Protect)
        {
            return None;
        }
        let region_end = (m.BaseAddress as usize).saturating_add(m.RegionSize);
        let avail = region_end.saturating_sub(addr).min(buf.len());
        if avail == 0 {
            return None;
        }
        win::read_self(addr, &mut buf[..avail]).then_some(avail)
    }
}

/// Incremental Windows YARA scanner job over the game process.
pub struct YaraScan(YaraScanJob<WinProcessSource>);

impl YaraScan {
    pub fn new(dirs: Arc<Dirs>, rules: Arc<RuleSet>) -> Self {
        Self(YaraScanJob::new(rules, WinProcessSource::new(dirs)))
    }
}

impl Job for YaraScan {
    fn name(&self) -> &'static str {
        self.0.name()
    }

    fn budget(&self) -> JobBudget {
        self.0.budget()
    }

    fn begin(&mut self) {
        self.0.begin();
    }

    fn step(&mut self, ctx: &Ctx<'_>) -> Step {
        self.0.step(ctx)
    }
}

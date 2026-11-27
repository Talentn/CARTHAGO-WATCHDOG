//! What the game thread pays for `Scheduler::tick`: no allocation, ever, also while jobs
//! report findings, and a duration within the documented 20 µs.
//!
//! Figures (they are printed; run with `--release -- --nocapture` for the ones to quote):
//! the percentiles of a single `tick()` while a job reports findings on the worker.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::time::Duration;

use carthago_sched::{clock, Config, Ctx, Job, JobBudget, Scheduler, Step};

thread_local! {
    static ALLOCATIONS: Cell<u64> = const { Cell::new(0) };
}

/// Counts the allocations of the calling thread.
struct Counting;

// SAFETY: every call is passed on to the system allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        ALLOCATIONS.with(|c| c.set(c.get() + 1));
        // SAFETY: the caller's contract is the system allocator's.
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: as above.
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        ALLOCATIONS.with(|c| c.set(c.get() + 1));
        // SAFETY: as above.
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn allocations() -> u64 {
    ALLOCATIONS.with(Cell::get)
}

/// Reports one finding per step, so the game thread always has findings to collect.
struct Chatty;

impl Job for Chatty {
    fn name(&self) -> &'static str {
        "chatty"
    }
    fn budget(&self) -> JobBudget {
        JobBudget {
            period_gameplay: Some(Duration::from_millis(1)),
            period_idle: None,
            max_step: Duration::from_millis(5),
            max_cpu_per_run: Duration::from_secs(1),
            share: 1.0,
            priority: 0,
        }
    }
    fn begin(&mut self) {}
    fn step(&mut self, ctx: &Ctx<'_>) -> Step {
        ctx.report_detail(1, 2, 3, "a finding with some detail");
        Step::Done
    }
}

fn percentile(sorted: &[u64], p: f64) -> u64 {
    sorted[((sorted.len() - 1) as f64 * p) as usize]
}

#[test]
fn tick_does_not_allocate_and_stays_within_its_budget() {
    let cfg = Config {
        cpu_fraction_gameplay: 0.2,
        hitch_guard: None,
        eco_qos: false,
        ..Config::default()
    };
    let mut s = Scheduler::start(cfg, vec![Box::new(Chatty)]).unwrap();
    const FRAMES: usize = 20_000;
    let mut ns = vec![0u64; FRAMES];
    let (mut collected, mut allocated) = (0usize, 0u64);
    for (i, slot) in ns.iter_mut().enumerate() {
        let before = allocations();
        let t = clock::now_ns();
        collected += s.tick();
        *slot = clock::now_ns() - t;
        allocated += allocations() - before;
        // What a heartbeat does, off the measured path: empty the collected findings.
        if i % 64 == 0 {
            drop(s.take_findings());
        }
        if i % 16 == 0 {
            std::thread::sleep(Duration::from_micros(200));
        }
    }
    let stats = s.stop();
    ns.sort_unstable();
    let (p50, p99, max) = (percentile(&ns, 0.5), percentile(&ns, 0.99), ns[FRAMES - 1]);
    println!(
        "Scheduler::tick over {FRAMES} frames, {collected} findings collected: \
         p50 {p50} ns, p99 {p99} ns, max {max} ns ({} profile)",
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        }
    );
    assert!(collected > 0, "no finding was collected: {stats:?}");
    assert_eq!(allocated, 0, "tick() allocated on the game thread");
    assert!(
        p99 <= 20_000,
        "tick() p99 is {p99} ns, over the 20 µs budget"
    );
}

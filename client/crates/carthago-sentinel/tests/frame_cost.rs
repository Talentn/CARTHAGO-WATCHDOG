//! What a game's frame pays for the SDK through the C ABI, with a session open and
//! heartbeating: `carthago_tick` and `carthago_set_activity` do not allocate and stay
//! within the documented 20 µs at the 99th percentile; `carthago_get_status` is not a
//! per-frame call but must not wait either.
//!
//! The figures are printed. For the ones to quote:
//!   cargo test --release -p carthago-sentinel --test frame_cost -- --nocapture
//!
//! One test only: the SDK is one instance per process.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::ffi::{c_void, CString};
use std::sync::mpsc::{channel, Sender};
use std::time::{Duration, Instant};

use carthago_sentinel::*;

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

unsafe extern "C" fn on_ready(result: i32, _: u32, _: u64, user: *mut c_void) {
    // SAFETY: `user` is the sender the test passed, alive until the callback has run.
    let tx = unsafe { &*(user as *const Sender<i32>) };
    let _ = tx.send(result);
}

struct Figures {
    p50: u64,
    p99: u64,
    p999: u64,
    max: u64,
    allocations: u64,
}

/// Times `f` once per frame for `frames` frames spread over about `over`, so the SDK
/// thread's heartbeats fall inside the measurement.
fn measure(frames: usize, over: Duration, mut f: impl FnMut(usize)) -> Figures {
    let mut ns = vec![0u64; frames];
    let pause_every = 256;
    let pause = over / (frames / pause_every).max(1) as u32;
    let mut allocated = 0;
    for (i, slot) in ns.iter_mut().enumerate() {
        let before = allocations();
        let t = Instant::now();
        f(i);
        *slot = t.elapsed().as_nanos() as u64;
        allocated += allocations() - before;
        if i % pause_every == 0 {
            std::thread::sleep(pause);
        }
    }
    ns.sort_unstable();
    let at = |p: f64| ns[((frames - 1) as f64 * p) as usize];
    Figures {
        p50: at(0.5),
        p99: at(0.99),
        p999: at(0.999),
        max: ns[frames - 1],
        allocations: allocated,
    }
}

fn report(what: &str, frames: usize, f: &Figures) {
    println!(
        "{what} over {frames} calls: p50 {} ns, p99 {} ns, p99.9 {} ns, max {} ns, {} allocations ({} profile)",
        f.p50,
        f.p99,
        f.p999,
        f.max,
        f.allocations,
        if cfg!(debug_assertions) { "debug" } else { "release" }
    );
}

#[test]
fn the_frame_calls_do_not_allocate_and_stay_within_their_budget() {
    let gw = carthago_testgw::TestGateway::start();
    let (url, key) = (
        CString::new(gw.url()).unwrap(),
        CString::new(gw.identity_hex()).unwrap(),
    );
    let cfg = CarthagoConfig {
        abi_version: CARTHAGO_ABI_VERSION,
        struct_size: size_of::<CarthagoConfig>() as u32,
        tenant_id: c"demo".as_ptr(),
        build_id: c"test".as_ptr(),
        gateway_url: url.as_ptr(),
        server_identity_key_hex: key.as_ptr(),
        log: None,
        log_user: std::ptr::null_mut(),
        flags: CARTHAGO_FLAG_NO_TPM | CARTHAGO_FLAG_NO_MITIGATIONS | CARTHAGO_FLAG_NO_INPUT_MONITOR,
        tls_pins_hex: std::ptr::null(),
        reconnect_max_attempts: 0,
        yara_rules: std::ptr::null(),
    };
    // SAFETY: a valid configuration whose strings outlive the call.
    assert_eq!(unsafe { carthago_init(&cfg) }, CARTHAGO_OK);
    let (ready_tx, ready) = channel::<i32>();
    // SAFETY: the sender outlives the callback, which the test waits for.
    let rc = unsafe {
        carthago_begin_session(
            c"player-1".as_ptr(),
            Some(on_ready),
            (&raw const ready_tx) as *mut c_void,
        )
    };
    assert_eq!(rc, CARTHAGO_OK);
    assert_eq!(
        ready.recv_timeout(Duration::from_secs(30)).unwrap(),
        CARTHAGO_OK
    );

    const FRAMES: usize = 200_000;
    // About 3 s: the test gateway asks for a heartbeat every 500 ms.
    let over = Duration::from_secs(3);
    let acked_before = gw.heartbeats();
    // What the measurement itself costs: two clock reads around nothing.
    let empty = measure(FRAMES / 4, Duration::from_millis(100), |_| {});
    let tick = measure(FRAMES, over, |_| carthago_tick());
    let activity = measure(FRAMES / 4, Duration::from_millis(500), |i| {
        carthago_set_activity(if i % 2 == 0 {
            CARTHAGO_IN_MATCH
        } else {
            CARTHAGO_MENU
        })
    });
    let same_activity = measure(FRAMES / 4, Duration::from_millis(500), |_| {
        carthago_set_activity(CARTHAGO_IN_MATCH)
    });
    let status = measure(FRAMES / 4, Duration::from_millis(500), |_| {
        let mut st = CarthagoStatus {
            struct_size: size_of::<CarthagoStatus>() as u32,
            ..Default::default()
        };
        // SAFETY: a valid out struct with its size set.
        assert_eq!(unsafe { carthago_get_status(&mut st) }, CARTHAGO_OK);
    });
    let heartbeats = gw.heartbeats() - acked_before;
    carthago_shutdown();

    report("(nothing: the timer alone)", FRAMES / 4, &empty);
    report("carthago_tick", FRAMES, &tick);
    report("carthago_set_activity (changing)", FRAMES / 4, &activity);
    report(
        "carthago_set_activity (unchanged)",
        FRAMES / 4,
        &same_activity,
    );
    report("carthago_get_status", FRAMES / 4, &status);
    println!("heartbeats sent by the SDK thread during the measurement: {heartbeats}");

    assert!(heartbeats >= 3, "the session was not heartbeating");
    assert_eq!(tick.allocations, 0, "carthago_tick allocated");
    assert_eq!(
        activity.allocations + same_activity.allocations,
        0,
        "carthago_set_activity allocated"
    );
    assert!(
        same_activity.p99 <= 20_000,
        "carthago_set_activity (unchanged) p99 {} ns",
        same_activity.p99
    );
    assert!(tick.p99 <= 20_000, "carthago_tick p99 {} ns", tick.p99);
    assert!(
        activity.p99 <= 20_000,
        "carthago_set_activity p99 {} ns",
        activity.p99
    );
    // Not a budgeted call; it must only never wait for the SDK thread.
    assert!(
        status.p99 <= 100_000,
        "carthago_get_status p99 {} ns",
        status.p99
    );
}

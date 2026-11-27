//! What a game server's tick pays for the SDK through the C ABI: recording a tick of a
//! ten-player match, flushing a second of it, and admitting a player.
//!
//! The figures are printed. For the ones to quote:
//!   cargo test --release -p carthago-gameserver --test cost -- --nocapture

use std::ffi::CString;
use std::time::Instant;

use carthago_gameserver::*;
use carthago_testgw::{mint_token, public_keys_json, TestGsGateway, SERVER_KEY};

fn figures(what: &str, mut ns: Vec<u64>) -> (u64, u64) {
    ns.sort_unstable();
    let at = |p: f64| ns[((ns.len() - 1) as f64 * p) as usize];
    let (p50, p99, max) = (at(0.5), at(0.99), ns[ns.len() - 1]);
    println!(
        "{what} over {} calls: p50 {p50} ns, p99 {p99} ns, max {max} ns ({} profile)",
        ns.len(),
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        }
    );
    (p50, p99)
}

#[test]
fn recording_a_tick_and_admitting_a_player_are_cheap() {
    const PLAYERS: u32 = 10;
    const TICKS: u32 = 64 * 60;
    let gw = TestGsGateway::start();
    let keys = CString::new(public_keys_json()).unwrap();
    let (gateway, ingest, key) = (
        CString::new(gw.gs_url()).unwrap(),
        CString::new(gw.ingest_url()).unwrap(),
        CString::new(SERVER_KEY).unwrap(),
    );
    let cfg = CarthagoGsConfig {
        struct_size: std::mem::size_of::<CarthagoGsConfig>() as u32,
        min_trust: 0,
        tenant: c"demo".as_ptr(),
        public_keys_json: keys.as_ptr(),
        gateway_url: gateway.as_ptr(),
        ingest_url: ingest.as_ptr(),
        server_key: key.as_ptr(),
        tls_pins: std::ptr::null(),
        fail_closed_after_ms: 0,
        max_attestation_age_secs: 0,
    };
    let mut gs = std::ptr::null_mut();
    // SAFETY: valid config and out pointer.
    assert_eq!(unsafe { carthago_gs_create(&cfg, &mut gs) }, CARTHAGO_GS_OK);

    let mut admit = Vec::new();
    for n in 0..200u32 {
        let player = CString::new(format!("player-{}", n % PLAYERS)).unwrap();
        let token = CString::new(mint_token(
            "demo",
            player.to_str().unwrap(),
            &format!("{n:032x}"),
            0,
            0,
            0,
        ))
        .unwrap();
        let t = Instant::now();
        // SAFETY: live handle, NUL-terminated strings, NULL out is allowed.
        let rc =
            unsafe { carthago_gs_admit(gs, token.as_ptr(), player.as_ptr(), std::ptr::null_mut()) };
        admit.push(t.elapsed().as_nanos() as u64);
        assert_eq!(rc, CARTHAGO_GS_OK);
    }

    let (mut tick_ns, mut flush_ns) = (Vec::new(), Vec::new());
    // SAFETY: live handle and match; structs are valid for each call.
    unsafe {
        let mut m = std::ptr::null_mut();
        assert_eq!(
            carthago_gs_match_begin(gs, c"cost".as_ptr(), 64, &mut m),
            CARTHAGO_GS_OK
        );
        for slot in 0..PLAYERS {
            carthago_gs_match_player(m, slot, std::ptr::null(), c"p".as_ptr(), 0);
        }
        for tick in 1..=TICKS {
            let t = Instant::now();
            carthago_gs_match_tick(m, tick);
            for slot in 0..PLAYERS {
                carthago_gs_match_aim(m, slot, tick, tick as f32 * 0.1, 0.0);
                carthago_gs_match_commands(m, slot, 1);
            }
            if tick % 16 == 0 {
                let shot = CarthagoGsShot {
                    struct_size: std::mem::size_of::<CarthagoGsShot>() as u32,
                    slot: tick % PLAYERS,
                    tick,
                    target_slot: -1,
                    hit: 0,
                    headshot: 0,
                    kill: 0,
                    reserved: 0,
                    distance_m: 0.0,
                    weapon: c"rifle".as_ptr(),
                };
                carthago_gs_match_shot(m, &shot);
            }
            tick_ns.push(t.elapsed().as_nanos() as u64);
            if tick % 64 == 0 {
                let t = Instant::now();
                let rc = carthago_gs_match_flush(m);
                flush_ns.push(t.elapsed().as_nanos() as u64);
                assert_eq!(rc, CARTHAGO_GS_OK);
            }
        }
        assert_eq!(carthago_gs_match_end(m), CARTHAGO_GS_OK);
        carthago_gs_destroy(gs);
    }
    // Destroy waited for delivery: every flushed batch and the final one arrived.
    assert_eq!(gw.batches().len(), (TICKS / 64) as usize + 1);

    let (_, admit_p99) = figures("carthago_gs_admit", admit);
    let (_, tick_p99) = figures("recording one tick of 10 players", tick_ns);
    let (_, flush_p99) = figures("carthago_gs_match_flush (1 s of 10 players)", flush_ns);
    // A 64-tick server has 15.6 ms per tick. These bounds are far above what is measured
    // and far below that: they catch a blocking call or a runaway cost, not noise.
    assert!(tick_p99 <= 500_000, "a tick's recording p99 {tick_p99} ns");
    assert!(flush_p99 <= 5_000_000, "a flush p99 {flush_p99} ns");
    assert!(admit_p99 <= 20_000_000, "an admission p99 {admit_p99} ns");
}

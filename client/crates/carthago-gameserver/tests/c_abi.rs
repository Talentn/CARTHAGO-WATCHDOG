//! The game-server SDK through its C ABI, against the test gateway: admission bound to the
//! account, kick and trust events, the fail-closed option, a reconnecting player, and a
//! match's telemetry.

use std::ffi::{c_char, CStr, CString};
use std::time::{Duration, Instant};

use carthago_gameserver::*;
use carthago_testgw::{mint_token, public_keys_json, TestGsGateway, SERVER_KEY};

fn session(n: u8) -> String {
    format!("{n:02x}").repeat(16)
}

fn text(buf: &[c_char]) -> String {
    // SAFETY: the library NUL-terminates every buffer it fills.
    unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_str()
        .unwrap()
        .to_owned()
}

/// The token with one character of its signed part changed.
fn tampered(token: &str) -> String {
    let at = "v4.public.".len() + 20;
    let other = if &token[at..=at] == "A" { "B" } else { "A" };
    format!("{}{other}{}", &token[..at], &token[at + 1..])
}

fn name(code: i32) -> String {
    // SAFETY: a static NUL-terminated string.
    unsafe { CStr::from_ptr(carthago_gs_result_name(code)) }
        .to_str()
        .unwrap()
        .to_owned()
}

struct Server {
    gs: *mut CarthagoGs,
}

impl Server {
    fn new(gw: Option<&TestGsGateway>, fail_closed_after_ms: u32, min_trust: u32) -> Self {
        let keys = CString::new(public_keys_json()).unwrap();
        let gateway = gw.map(|g| CString::new(g.gs_url()).unwrap());
        let ingest = gw.map(|g| CString::new(g.ingest_url()).unwrap());
        let key = CString::new(SERVER_KEY).unwrap();
        let cfg = CarthagoGsConfig {
            struct_size: std::mem::size_of::<CarthagoGsConfig>() as u32,
            min_trust,
            tenant: c"demo".as_ptr(),
            public_keys_json: keys.as_ptr(),
            gateway_url: gateway.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
            ingest_url: ingest.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
            server_key: key.as_ptr(),
            tls_pins: std::ptr::null(),
            fail_closed_after_ms,
            max_attestation_age_secs: 0,
        };
        let mut gs = std::ptr::null_mut();
        // SAFETY: valid config and out pointer.
        assert_eq!(unsafe { carthago_gs_create(&cfg, &mut gs) }, CARTHAGO_GS_OK);
        assert!(!gs.is_null());
        Self { gs }
    }

    fn admit(&self, token: &str, player: &str) -> (i32, CarthagoGsPlayer) {
        let (token, player) = (CString::new(token).unwrap(), CString::new(player).unwrap());
        // SAFETY: plain data; zero is valid for every field.
        let mut out: CarthagoGsPlayer = unsafe { std::mem::zeroed() };
        out.struct_size = std::mem::size_of::<CarthagoGsPlayer>() as u32;
        // SAFETY: live handle, NUL-terminated strings, valid out.
        let rc = unsafe { carthago_gs_admit(self.gs, token.as_ptr(), player.as_ptr(), &mut out) };
        (rc, out)
    }

    fn poll(&self) -> Option<CarthagoGsEvent> {
        // SAFETY: plain data; zero is valid for every field.
        let mut e: CarthagoGsEvent = unsafe { std::mem::zeroed() };
        e.struct_size = std::mem::size_of::<CarthagoGsEvent>() as u32;
        // SAFETY: live handle, valid out.
        match unsafe { carthago_gs_poll_event(self.gs, &mut e) } {
            1 => Some(e),
            0 => None,
            rc => panic!("poll_event: {rc}"),
        }
    }

    fn wait_event(&self, kind: u32) -> CarthagoGsEvent {
        let t = Instant::now();
        loop {
            match self.poll() {
                Some(e) if e.kind == kind => return e,
                Some(_) => {}
                None => {
                    assert!(
                        t.elapsed() < Duration::from_secs(20),
                        "no event of kind {kind} within 20 s"
                    );
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
    }

    fn link_up(&self) -> bool {
        // SAFETY: live handle.
        unsafe { carthago_gs_link_up(self.gs) == 1 }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        // SAFETY: the handle came from carthago_gs_create and is not used again.
        unsafe { carthago_gs_destroy(self.gs) };
    }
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

#[test]
fn admission_is_bound_to_the_account_and_names_its_refusals() {
    let s = Server::new(None, 0, 0);
    let good = mint_token("demo", "player-1", &session(1), 2, 0x8, 0);
    let (rc, p) = s.admit(&good, "player-1");
    assert_eq!(rc, CARTHAGO_GS_OK);
    assert_eq!(text(&p.session_id), session(1));
    assert_eq!((p.trust_level, p.attest_flags), (2, 0x8));
    assert!(p.expires_unix > 1_700_000_000);

    let cases = [
        (s.admit(&good, "player-2").0, "wrong_player"),
        (
            s.admit(&mint_token("other", "p", &session(2), 0, 0, 0), "p")
                .0,
            "wrong_tenant",
        ),
        (
            s.admit(&mint_token("demo", "p", &session(2), 0, 0, -3600), "p")
                .0,
            "expired",
        ),
        (
            s.admit(&mint_token("demo", "p", &session(2), 0, 0, 3600), "p")
                .0,
            "not_yet_valid",
        ),
        (s.admit("not a token", "p").0, "malformed"),
        (s.admit(&tampered(&good), "player-1").0, "bad_signature"),
    ];
    for (rc, want) in cases {
        assert!(rc <= CARTHAGO_GS_REJECT_MALFORMED, "{want}: {rc}");
        assert_eq!(name(rc), want);
    }
    let strict = Server::new(None, 0, 2);
    assert_eq!(
        name(
            strict
                .admit(&mint_token("demo", "p", &session(3), 1, 0, 0), "p")
                .0
        ),
        "trust_too_low"
    );
    // No kick channel: nothing to poll, the link is reported down, and telemetry is refused.
    assert!(s.poll().is_none());
    assert!(!s.link_up());
    let mut m = std::ptr::null_mut();
    // SAFETY: live handle, valid out.
    let rc = unsafe { carthago_gs_match_begin(s.gs, c"m".as_ptr(), 64, &mut m) };
    assert_eq!(rc, CARTHAGO_GS_ERR_NOT_CONFIGURED);
    assert!(m.is_null());
}

#[test]
fn bad_arguments_are_refused() {
    // SAFETY: each call is given NULL or an undersized struct on purpose; the library
    // must refuse without reading past what it was given.
    unsafe {
        let mut gs = std::ptr::null_mut();
        assert_eq!(
            carthago_gs_create(std::ptr::null(), &mut gs),
            CARTHAGO_GS_ERR_INVALID_ARGUMENT
        );
        let keys = CString::new(public_keys_json()).unwrap();
        let mut cfg = CarthagoGsConfig {
            struct_size: 8,
            min_trust: 0,
            tenant: c"demo".as_ptr(),
            public_keys_json: keys.as_ptr(),
            gateway_url: std::ptr::null(),
            ingest_url: std::ptr::null(),
            server_key: std::ptr::null(),
            tls_pins: std::ptr::null(),
            fail_closed_after_ms: 0,
            max_attestation_age_secs: 0,
        };
        assert_eq!(
            carthago_gs_create(&cfg, &mut gs),
            CARTHAGO_GS_ERR_INVALID_ARGUMENT
        );
        cfg.struct_size = std::mem::size_of::<CarthagoGsConfig>() as u32;
        cfg.public_keys_json = c"{}".as_ptr();
        assert_eq!(carthago_gs_create(&cfg, &mut gs), CARTHAGO_GS_ERR_BAD_KEYS);
        cfg.public_keys_json = keys.as_ptr();
        // A URL without the server key, a wss:// URL without pins, a scheme that is neither.
        cfg.gateway_url = c"ws://127.0.0.1:1/v1/gs".as_ptr();
        assert_eq!(
            carthago_gs_create(&cfg, &mut gs),
            CARTHAGO_GS_ERR_INVALID_ARGUMENT
        );
        cfg.server_key = c"k".as_ptr();
        cfg.gateway_url = c"wss://127.0.0.1:1/v1/gs".as_ptr();
        assert_eq!(
            carthago_gs_create(&cfg, &mut gs),
            CARTHAGO_GS_ERR_INVALID_ARGUMENT
        );
        cfg.gateway_url = c"http://127.0.0.1:1/v1/gs".as_ptr();
        assert_eq!(
            carthago_gs_create(&cfg, &mut gs),
            CARTHAGO_GS_ERR_INVALID_ARGUMENT
        );
        assert!(gs.is_null());

        assert_eq!(
            carthago_gs_admit(
                std::ptr::null(),
                c"t".as_ptr(),
                c"p".as_ptr(),
                std::ptr::null_mut()
            ),
            CARTHAGO_GS_ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            carthago_gs_match_flush(std::ptr::null_mut()),
            CARTHAGO_GS_ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            carthago_gs_match_end(std::ptr::null_mut()),
            CARTHAGO_GS_ERR_INVALID_ARGUMENT
        );
        carthago_gs_destroy(std::ptr::null_mut());
        assert_eq!(carthago_gs_link_up(std::ptr::null()), 0);
    }
    let s = Server::new(None, 0, 0);
    let token = CString::new(mint_token("demo", "p", &session(1), 0, 0, 0)).unwrap();
    // SAFETY: plain data; an undersized out struct must be refused, a NULL one is allowed.
    unsafe {
        let mut small: CarthagoGsPlayer = std::mem::zeroed();
        small.struct_size = 4;
        assert_eq!(
            carthago_gs_admit(s.gs, token.as_ptr(), c"p".as_ptr(), &mut small),
            CARTHAGO_GS_ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            carthago_gs_admit(s.gs, token.as_ptr(), c"p".as_ptr(), std::ptr::null_mut()),
            CARTHAGO_GS_OK
        );
        assert_eq!(
            carthago_gs_admit(s.gs, token.as_ptr(), c"".as_ptr(), std::ptr::null_mut()),
            CARTHAGO_GS_ERR_INVALID_ARGUMENT
        );
    }
    assert_eq!(name(12345), "unknown");
    assert_eq!(carthago_gs_abi_version(), CARTHAGO_GS_ABI_VERSION);
}

/// The compatibility rule of the header: a caller that declares a larger struct than this
/// library knows (it was built against a newer header) is accepted, and what lies past the
/// library's own struct is not read as configuration.
#[test]
fn a_larger_struct_from_a_newer_header_is_accepted() {
    #[repr(C)]
    struct Newer {
        known: CarthagoGsConfig,
        added_later: [u64; 4],
    }
    let keys = CString::new(public_keys_json()).unwrap();
    let cfg = Newer {
        known: CarthagoGsConfig {
            struct_size: std::mem::size_of::<Newer>() as u32,
            min_trust: 0,
            tenant: c"demo".as_ptr(),
            public_keys_json: keys.as_ptr(),
            gateway_url: std::ptr::null(),
            ingest_url: std::ptr::null(),
            server_key: std::ptr::null(),
            tls_pins: std::ptr::null(),
            fail_closed_after_ms: 0,
            max_attestation_age_secs: 0,
        },
        added_later: [u64::MAX; 4],
    };
    let mut gs = std::ptr::null_mut();
    // SAFETY: the struct holds the bytes it declares; valid out pointer; the handle is
    // destroyed once.
    unsafe {
        assert_eq!(carthago_gs_create(&cfg.known, &mut gs), CARTHAGO_GS_OK);
        carthago_gs_destroy(gs);
    }
}

#[test]
fn kicks_trust_changes_and_a_reconnecting_player() {
    let gw = TestGsGateway::start();
    let s = Server::new(Some(&gw), 0, 0);
    s.wait_event(CARTHAGO_GS_EVENT_LINK_UP);
    assert!(s.link_up());

    let (rc, p) = s.admit(
        &mint_token("demo", "player-1", &session(1), 2, 0, 0),
        "player-1",
    );
    assert_eq!(rc, CARTHAGO_GS_OK);
    wait_for("the watch", || gw.watched() == [session(1)]);

    gw.trust(&session(1), "player-1", 0, 1 << 14);
    let e = s.wait_event(CARTHAGO_GS_EVENT_TRUST);
    assert_eq!(text(&e.session_id), text(&p.session_id));
    assert_eq!(text(&e.player_hash), "player-1");
    assert_eq!((e.trust_level, e.attest_flags), (0, 1 << 14));

    // The player's client reconnected to the gateway and sends its new session's token:
    // the new session replaces the old one, so the old one's end is not this player's.
    let (rc, _) = s.admit(
        &mint_token("demo", "player-1", &session(2), 2, 0, 0),
        "player-1",
    );
    assert_eq!(rc, CARTHAGO_GS_OK);
    wait_for("the old session to be unwatched", || {
        gw.unwatched() == [session(1)]
    });
    wait_for("the new session to be watched", || {
        gw.watched() == [session(1), session(2)]
    });

    gw.kick(&session(2), "integrity", "player-1");
    let e = s.wait_event(CARTHAGO_GS_EVENT_KICK);
    assert_eq!(text(&e.session_id), session(2));
    assert_eq!(text(&e.text), "integrity");
    assert_eq!(text(&e.player_hash), "player-1");

    // A session the gateway does not know is reported, not silently watched.
    gw.forget_sessions(true);
    let (rc, _) = s.admit(
        &mint_token("demo", "player-3", &session(3), 0, 0, 0),
        "player-3",
    );
    assert_eq!(rc, CARTHAGO_GS_OK);
    let e = s.wait_event(CARTHAGO_GS_EVENT_SESSION_UNKNOWN);
    assert_eq!(text(&e.session_id), session(3));

    let id = CString::new(session(3)).unwrap();
    // SAFETY: live handle, NUL-terminated string.
    assert_eq!(
        unsafe { carthago_gs_release(s.gs, id.as_ptr()) },
        CARTHAGO_GS_OK
    );
    wait_for("the release", || gw.unwatched().contains(&session(3)));
}

/// CLT-12 through the C ABI.
#[test]
fn new_players_are_refused_while_the_gateway_is_unreachable() {
    let gw = TestGsGateway::start();
    let s = Server::new(Some(&gw), 200, 0);
    s.wait_event(CARTHAGO_GS_EVENT_LINK_UP);
    let token = |n| mint_token("demo", "player-1", &session(n), 0, 0, 0);
    assert_eq!(s.admit(&token(1), "player-1").0, CARTHAGO_GS_OK);

    gw.refuse(true);
    gw.drop_connections();
    s.wait_event(CARTHAGO_GS_EVENT_LINK_DOWN);
    assert!(!s.link_up());
    std::thread::sleep(Duration::from_millis(250));
    let rc = s.admit(&token(2), "player-1").0;
    assert_eq!(rc, CARTHAGO_GS_REJECT_GATEWAY_UNREACHABLE);
    assert_eq!(name(rc), "gateway_unreachable");
    assert_eq!(name(s.admit(&token(2), "player-9").0), "wrong_player");

    gw.refuse(false);
    s.wait_event(CARTHAGO_GS_EVENT_LINK_UP);
    assert_eq!(s.admit(&token(2), "player-1").0, CARTHAGO_GS_OK);
}

#[test]
fn a_match_is_recorded_and_delivered() {
    let gw = TestGsGateway::start();
    let s = Server::new(Some(&gw), 0, 0);
    let sid = CString::new(session(1)).unwrap();
    // SAFETY: live handle and match, NUL-terminated strings, valid structs.
    unsafe {
        let mut m = std::ptr::null_mut();
        assert_eq!(
            carthago_gs_match_begin(s.gs, c"match-1".as_ptr(), 64, &mut m),
            CARTHAGO_GS_OK
        );
        assert_eq!(
            carthago_gs_match_player(m, 0, sid.as_ptr(), c"player-1".as_ptr(), 1500),
            CARTHAGO_GS_OK
        );
        assert_eq!(
            carthago_gs_match_player(m, 1, std::ptr::null(), std::ptr::null(), 0),
            CARTHAGO_GS_OK
        );
        assert_eq!(carthago_gs_match_bot(m, 1, 1), CARTHAGO_GS_OK);
        for tick in 1..=64u32 {
            carthago_gs_match_tick(m, tick);
            if tick == 1 {
                carthago_gs_match_view_reset(m, 0);
            }
            carthago_gs_match_aim(m, 0, tick, tick as f32, 1.0);
            carthago_gs_match_commands(m, 0, 1);
        }
        carthago_gs_match_visibility(m, 0, 1, 10, 1);
        carthago_gs_match_crosshair(m, 0, 1, 20);
        carthago_gs_match_trigger(m, 0, 123_456);
        assert_eq!(
            carthago_gs_match_decoy_interaction(
                m,
                0,
                7,
                25,
                CARTHAGO_GS_DECOY_AIM_SNAP,
                1.25,
                18.0
            ),
            CARTHAGO_GS_OK
        );
        assert_eq!(
            carthago_gs_match_decoy_interaction(m, 0, 0, 25, CARTHAGO_GS_DECOY_AIM_SNAP, 1.0, 10.0),
            CARTHAGO_GS_ERR_INVALID_ARGUMENT
        );
        assert_eq!(
            carthago_gs_match_decoy_interaction(m, 0, 7, 25, 99, 1.0, 10.0),
            CARTHAGO_GS_ERR_INVALID_ARGUMENT
        );
        let shot = CarthagoGsShot {
            struct_size: std::mem::size_of::<CarthagoGsShot>() as u32,
            slot: 0,
            tick: 21,
            target_slot: 1,
            hit: 1,
            headshot: 1,
            kill: 0,
            reserved: 0,
            distance_m: 12.5,
            weapon: c"rifle".as_ptr(),
        };
        assert_eq!(carthago_gs_match_shot(m, &shot), CARTHAGO_GS_OK);
        let small = CarthagoGsShot {
            struct_size: 4,
            ..shot
        };
        assert_eq!(
            carthago_gs_match_shot(m, &small),
            CARTHAGO_GS_ERR_INVALID_ARGUMENT
        );
        assert_eq!(carthago_gs_match_flush(m), CARTHAGO_GS_OK);
        carthago_gs_match_tick(m, 65);
        carthago_gs_match_aim(m, 0, 65, 0.0, 0.0);
        assert_eq!(carthago_gs_match_end(m), CARTHAGO_GS_OK);
    }
    wait_for("both batches", || gw.batches().len() == 2);
    let b = gw.batches();
    assert_eq!((b[0].batch_seq, b[1].batch_seq), (1, 2));
    assert_eq!(b[0].match_id, "match-1");
    assert_eq!(b[0].tick_rate, 64);
    assert!(!b[0].match_over && b[1].match_over);
    assert_eq!(b[0].players.len(), 2);
    assert_eq!(b[0].players[0].session_id, session(1));
    assert_eq!(b[0].players[0].mmr, 1500);
    assert!(b[0].players[1].bot);
    // The first sample follows a view reset and is left out.
    assert_eq!(b[0].aim[0].first_tick, 2);
    assert_eq!(b[0].aim[0].yaw.len(), 63);
    assert_eq!(b[0].shots.len(), 1);
    assert_eq!(b[0].shots[0].weapon, "rifle");
    assert!(b[0].shots[0].headshot && !b[0].shots[0].kill);
    assert_eq!(b[0].visibility.len(), 1);
    assert_eq!(b[0].crosshair.len(), 1);
    assert_eq!(b[0].triggers.len(), 1);
    assert_eq!(b[0].commands[0].commands, 64);
}

#[test]
fn issues_a_player_ticket_via_the_c_abi() {
    let gw = TestGsGateway::start();
    let s = Server::new(Some(&gw), 0, 0);
    let keys = CString::new(public_keys_json()).unwrap();
    let no_key_cfg = CarthagoGsConfig {
        struct_size: std::mem::size_of::<CarthagoGsConfig>() as u32,
        min_trust: 0,
        tenant: c"demo".as_ptr(),
        public_keys_json: keys.as_ptr(),
        gateway_url: std::ptr::null(),
        ingest_url: std::ptr::null(),
        server_key: std::ptr::null(),
        tls_pins: std::ptr::null(),
        fail_closed_after_ms: 0,
        max_attestation_age_secs: 0,
    };
    let mut no_key_gs = std::ptr::null_mut();
    unsafe {
        assert_eq!(
            carthago_gs_create(&no_key_cfg, &mut no_key_gs),
            CARTHAGO_GS_OK
        );
        let mut len = 1025usize;
        let mut buf = vec![0i8; len];
        assert_eq!(
            carthago_gs_issue_ticket(
                no_key_gs,
                c"alice".as_ptr(),
                std::ptr::null(),
                0,
                buf.as_mut_ptr(),
                &mut len
            ),
            CARTHAGO_GS_ERR_NOT_CONFIGURED
        );
        carthago_gs_destroy(no_key_gs);
        let mut small_len = 8usize;
        assert_eq!(
            carthago_gs_issue_ticket(
                s.gs,
                c"alice".as_ptr(),
                c"dev-1".as_ptr(),
                300,
                buf.as_mut_ptr(),
                &mut small_len
            ),
            CARTHAGO_GS_ERR_BUFFER_TOO_SMALL
        );
        assert!(small_len > 8);
        let mut len = buf.len();
        assert_eq!(
            carthago_gs_issue_ticket(
                s.gs,
                c"alice".as_ptr(),
                c"dev-1".as_ptr(),
                300,
                buf.as_mut_ptr(),
                &mut len
            ),
            CARTHAGO_GS_OK
        );
        let ticket = CStr::from_ptr(buf.as_ptr()).to_str().unwrap();
        assert_eq!(ticket.len(), len);
        let now = carthago_crypto::time::now_unix();
        let verified = carthago_crypto::verify_ticket(
            &[carthago_crypto::ticket_key(SERVER_KEY)],
            ticket,
            now,
            carthago_crypto::DEFAULT_LEEWAY_SECS,
        )
        .expect("ticket verifies");
        assert_eq!(verified.tenant, "demo");
        assert_eq!(verified.player_hash, "alice");
        assert_eq!(verified.device_id, "dev-1");
    }
}

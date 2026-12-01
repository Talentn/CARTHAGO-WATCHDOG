//! A whole session through the C ABI, against the test gateway: what a game's C code
//! sees when the connection drops and the SDK restores the session by itself.
//!
//! One test only: the SDK is one instance per process.

use std::ffi::{c_char, c_void, CStr, CString};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::{Duration, Instant};

use carthago_sentinel::*;

unsafe extern "C" fn on_ready(result: i32, trust_level: u32, attest_flags: u64, user: *mut c_void) {
    let tx = unsafe { &*(user as *const Sender<(i32, u32, u64)>) };
    let _ = tx.send((result, trust_level, attest_flags));
}

unsafe extern "C" fn on_event(event: *const CarthagoSessionEvent, user: *mut c_void) {
    let tx = unsafe { &*(user as *const Sender<CarthagoSessionEvent>) };
    let _ = tx.send(unsafe { *event });
}

fn token() -> String {
    let mut buf = [0 as c_char; 2048];
    let mut len = buf.len();
    assert_eq!(
        unsafe { carthago_get_session_token(buf.as_mut_ptr(), &mut len) },
        CARTHAGO_OK
    );
    let s = unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(s.len(), len);
    s
}

fn status() -> CarthagoStatus {
    let mut st = CarthagoStatus {
        struct_size: size_of::<CarthagoStatus>() as u32,
        ..Default::default()
    };
    assert_eq!(unsafe { carthago_get_status(&mut st) }, CARTHAGO_OK);
    st
}

fn next(events: &Receiver<CarthagoSessionEvent>) -> CarthagoSessionEvent {
    events
        .recv_timeout(Duration::from_secs(30))
        .expect("no session event within 30 s")
}

#[test]
fn a_session_is_restored_through_the_c_abi() {
    assert_eq!(carthago_abi_version(), CARTHAGO_ABI_VERSION);
    let version = unsafe { CStr::from_ptr(carthago_sdk_version()) };
    assert_eq!(version.to_str().unwrap(), env!("CARGO_PKG_VERSION"));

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
        reconnect_max_attempts: 3,
        yara_rules: std::ptr::null(),
    };
    assert_eq!(unsafe { carthago_init(&cfg) }, CARTHAGO_OK);
    assert_eq!(status().session_epoch, 0);

    let (event_tx, events) = channel::<CarthagoSessionEvent>();
    carthago_set_session_callback(Some(on_event), (&raw const event_tx) as *mut c_void);
    let (ready_tx, ready) = channel::<(i32, u32, u64)>();
    assert_eq!(
        unsafe {
            carthago_begin_session(
                c"player-1".as_ptr(),
                Some(on_ready),
                (&raw const ready_tx) as *mut c_void,
            )
        },
        CARTHAGO_OK
    );
    assert_eq!(
        ready.recv_timeout(Duration::from_secs(30)).unwrap(),
        (CARTHAGO_OK, 0, 0)
    );
    let st = status();
    assert_eq!(
        (st.state, st.session_epoch),
        (CARTHAGO_STATE_ACTIVE, 1),
        "after the first session"
    );
    let first = token();

    // The game thread goes on calling the SDK the whole time.
    let frames = std::thread::spawn(|| {
        let until = Instant::now() + Duration::from_secs(1);
        while Instant::now() < until {
            carthago_tick();
            carthago_set_activity(2);
            std::thread::sleep(Duration::from_millis(1));
        }
    });

    gw.set_session_trust(1, 1);
    gw.drop_connections();
    let e = next(&events);
    assert_eq!(
        (e.kind, e.attempt, e.struct_size),
        (
            CARTHAGO_SESSION_RECONNECTING,
            1,
            size_of::<CarthagoSessionEvent>() as u32
        )
    );
    let e = next(&events);
    assert_eq!(
        (e.kind, e.trust_level, e.attest_flags),
        (CARTHAGO_SESSION_RESTORED, 1, 1)
    );
    let st = status();
    assert_eq!(
        (st.state, st.session_epoch, st.trust_level, st.attest_flags),
        (CARTHAGO_STATE_ACTIVE, 2, 1, 1)
    );
    assert_ne!(token(), first, "the restored session has its own token");
    assert_eq!(gw.players(), ["player-1", "player-1"]);

    // The gateway lowers the session: the status and the event say so.
    gw.renew_token(0, 1 << 14);
    assert_eq!(carthago_heartbeat_now(), CARTHAGO_OK);
    let e = next(&events);
    assert_eq!(
        (e.kind, e.trust_level, e.attest_flags),
        (CARTHAGO_SESSION_TRUST_CHANGED, 0, 1 << 14)
    );
    assert_eq!(status().trust_level, 0);

    // With the gateway gone, the SDK gives up after its attempts and says so.
    gw.refuse(true);
    gw.drop_connections();
    for attempt in 1..=3 {
        let e = next(&events);
        assert_eq!(
            (e.kind, e.attempt),
            (CARTHAGO_SESSION_RECONNECTING, attempt)
        );
        assert_eq!(status().state, CARTHAGO_STATE_RECONNECTING);
    }
    assert_eq!(next(&events).kind, CARTHAGO_SESSION_LOST);
    assert_eq!(status().state, CARTHAGO_STATE_DISCONNECTED);

    frames.join().unwrap();
    carthago_set_session_callback(None, std::ptr::null_mut());
    carthago_shutdown();
    assert!(status_after_shutdown());
}

fn status_after_shutdown() -> bool {
    let mut st = CarthagoStatus {
        struct_size: size_of::<CarthagoStatus>() as u32,
        ..Default::default()
    };
    unsafe { carthago_get_status(&mut st) == CARTHAGO_ERR_NOT_INITIALIZED }
}

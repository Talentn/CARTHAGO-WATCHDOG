//! Admission against the test gateway's game-server channel: what a server sees of the
//! link, the fail-closed option (CLT-12), and that kicks decided while the channel was
//! down arrive when it is back.

use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use carthago_server::{Admission, GsEvent, KickListener, PublicKeys, Verifier};
use carthago_testgw::{mint_token, public_keys_json, TestGsGateway, SERVER_KEY};

fn verifier() -> Verifier {
    Verifier::new(
        PublicKeys::parse(&public_keys_json()).unwrap().token_keys,
        "demo",
    )
}

fn session(n: u8) -> String {
    format!("{n:02x}").repeat(16)
}

fn wait_event(events: &Receiver<GsEvent>, what: &str, pred: impl Fn(&GsEvent) -> bool) -> GsEvent {
    let until = Instant::now() + Duration::from_secs(20);
    loop {
        let left = until.saturating_duration_since(Instant::now());
        match events.recv_timeout(left) {
            Ok(e) if pred(&e) => return e,
            Ok(_) => {}
            Err(_) => panic!("{what}: not within 20 s"),
        }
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
fn admits_binds_and_watches() {
    let gw = TestGsGateway::start();
    let (kick, events) = KickListener::start(&gw.gs_url(), SERVER_KEY, &[]);
    wait_event(&events, "connected", |e| *e == GsEvent::Connected);
    assert!(kick.connected());
    assert_eq!(kick.down_for(), None);

    let admission = Admission::new(verifier());
    let token = mint_token("demo", "player-1", &session(1), 0, 0, 0);
    let claims = admission.admit(&kick, &token, "player-1").unwrap();
    assert_eq!(claims.session_id, session(1));
    wait_event(&events, "watch ack", |e| {
        *e == GsEvent::WatchAck {
            session_id: session(1),
            known: true,
        }
    });
    assert_eq!(gw.watched(), [session(1)]);

    // Another account's token is refused and nothing is watched for it.
    let err = admission.admit(&kick, &token, "player-2").unwrap_err();
    assert_eq!(err.class(), "wrong_player");
    let err = admission
        .admit(&kick, &mint_token("other", "p", &session(2), 0, 0, 0), "p")
        .unwrap_err();
    assert_eq!(err.class(), "wrong_tenant");
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(gw.watched(), [session(1)]);

    gw.kick(&session(1), "heartbeat_timeout", "player-1");
    let e = wait_event(&events, "kick", |e| matches!(e, GsEvent::Kick { .. }));
    assert_eq!(
        e,
        GsEvent::Kick {
            session_id: session(1),
            reason: "heartbeat_timeout".into(),
            player_hash: "player-1".into()
        }
    );
}

/// CLT-12: by default a server keeps admitting on the token while the gateway is away;
/// with a grace period it refuses new players once the channel has been down that long.
#[test]
fn fail_closed_after_a_grace_period() {
    let gw = TestGsGateway::start();
    let (kick, events) = KickListener::start(&gw.gs_url(), SERVER_KEY, &[]);
    wait_event(&events, "connected", |e| *e == GsEvent::Connected);
    let open = Admission::new(verifier());
    let closed = Admission::new(verifier()).fail_closed_after(Duration::from_millis(300));
    let token = |n| mint_token("demo", "player-1", &session(n), 0, 0, 0);

    assert!(closed.admit(&kick, &token(1), "player-1").is_ok());

    gw.refuse(true);
    gw.drop_connections();
    wait_event(&events, "disconnected", |e| {
        matches!(e, GsEvent::Disconnected(_))
    });
    assert!(!kick.connected());
    // Within the grace period both admit.
    assert!(closed.admit(&kick, &token(2), "player-1").is_ok());
    let k = &kick;
    wait_for("the grace period", || {
        k.down_for().is_some_and(|d| d > Duration::from_millis(300))
    });
    let err = closed.admit(&kick, &token(3), "player-1").unwrap_err();
    assert_eq!(err.class(), "gateway_unreachable");
    // A bad token is still refused as a bad token.
    assert_eq!(
        closed
            .admit(&kick, &token(3), "somebody-else")
            .unwrap_err()
            .class(),
        "wrong_player"
    );
    assert!(
        open.admit(&kick, &token(4), "player-1").is_ok(),
        "the default keeps admitting"
    );

    // The gateway is back: admission opens again, and the sessions admitted before and
    // during the outage are watched again, so a kick decided meanwhile is delivered.
    let before = gw.watched().len();
    gw.refuse(false);
    wait_event(&events, "reconnected", |e| *e == GsEvent::Connected);
    assert!(closed.admit(&kick, &token(5), "player-1").is_ok());
    wait_for("the sessions to be watched again", || {
        gw.watched().len() >= before + 4
    });
    let mut again = gw.watched()[before..].to_vec();
    again.sort();
    assert_eq!(again, [session(1), session(2), session(4), session(5)]);
    gw.kick(&session(2), "integrity", "player-1");
    wait_event(
        &events,
        "the kick after the outage",
        |e| matches!(e, GsEvent::Kick { session_id, .. } if *session_id == session(2)),
    );
}

#[test]
fn a_listener_that_never_connected_counts_as_down_from_its_start() {
    let gw = TestGsGateway::start();
    gw.refuse(true);
    let (kick, _events) = KickListener::start(&gw.gs_url(), SERVER_KEY, &[]);
    let closed = Admission::new(verifier()).fail_closed_after(Duration::from_millis(100));
    let token = mint_token("demo", "player-1", &session(1), 0, 0, 0);
    assert!(closed.check_link(None).is_ok());
    assert!(closed.check_link(Some(Duration::from_millis(100))).is_ok());
    assert!(closed.check_link(Some(Duration::from_millis(101))).is_err());
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(
        closed.admit(&kick, &token, "player-1").unwrap_err().class(),
        "gateway_unreachable"
    );
}

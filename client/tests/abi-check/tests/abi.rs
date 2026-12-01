//! RS-03: the hand-written headers against the Rust source. The C compiler supplies the
//! header's side (`abi_check::header`); this file lists the Rust side by name and reads
//! the exported functions out of the Rust source. A constant, field or function that is on
//! one side only, or differs, fails here.

use std::collections::{BTreeMap, BTreeSet};
use std::mem::{offset_of, size_of};

use carthago_crypto::trust;
use carthago_gameserver as gs;
use carthago_sentinel as cl;

const SENTINEL_RS: &str = include_str!("../../../crates/carthago-sentinel/src/lib.rs");
const GAMESERVER_RS: &str = include_str!("../../../crates/carthago-gameserver/src/lib.rs");

macro_rules! consts {
    ($($m:ident :: $name:ident),* $(,)?) => {
        vec![$((stringify!($name).to_owned(), $m::$name as i128)),*]
    };
}

macro_rules! layout {
    ($out:ident, $m:ident :: $t:ident { $($f:ident),* $(,)? }) => {
        $out.push((concat!("sizeof ", stringify!($t)).to_owned(), size_of::<$m::$t>() as i128));
        $($out.push((
            concat!(stringify!($t), ".", stringify!($f)).to_owned(),
            offset_of!($m::$t, $f) as i128,
        ));)*
    };
}

/// The Rust side: every constant and every struct field the headers may name.
fn rust_side() -> Vec<(String, i128)> {
    let mut v = consts![
        cl::CARTHAGO_ABI_VERSION,
        cl::CARTHAGO_OK,
        cl::CARTHAGO_ERR_INVALID_ARG,
        cl::CARTHAGO_ERR_NOT_INITIALIZED,
        cl::CARTHAGO_ERR_ALREADY_INITIALIZED,
        cl::CARTHAGO_ERR_BUFFER_TOO_SMALL,
        cl::CARTHAGO_ERR_NO_SESSION,
        cl::CARTHAGO_ERR_ABI_MISMATCH,
        cl::CARTHAGO_ERR_SESSION_FAILED,
        cl::CARTHAGO_ERR_NO_NOTICE,
        cl::CARTHAGO_ERR_BANNED,
        cl::CARTHAGO_ERR_NOT_BANNED,
        cl::CARTHAGO_ERR_NOT_READY,
        cl::CARTHAGO_ERR_INTERNAL,
        cl::CARTHAGO_MENU,
        cl::CARTHAGO_LOADING,
        cl::CARTHAGO_IN_MATCH,
        cl::CARTHAGO_IN_COMBAT,
        cl::CARTHAGO_LOG_DEBUG,
        cl::CARTHAGO_LOG_INFO,
        cl::CARTHAGO_LOG_WARN,
        cl::CARTHAGO_LOG_ERROR,
        cl::CARTHAGO_FLAG_NO_TPM,
        cl::CARTHAGO_FLAG_NO_MITIGATIONS,
        cl::CARTHAGO_FLAG_STRICT_MITIGATIONS,
        cl::CARTHAGO_FLAG_NO_INPUT_MONITOR,
        cl::CARTHAGO_STATE_IDLE,
        cl::CARTHAGO_STATE_CONNECTING,
        cl::CARTHAGO_STATE_ACTIVE,
        cl::CARTHAGO_STATE_KICKED,
        cl::CARTHAGO_STATE_FAILED,
        cl::CARTHAGO_STATE_DISCONNECTED,
        cl::CARTHAGO_STATE_BANNED,
        cl::CARTHAGO_STATE_RECONNECTING,
        cl::CARTHAGO_NOTICE_TEST,
        cl::CARTHAGO_NOTICE_GAME_INTEGRITY,
        cl::CARTHAGO_NOTICE_DEBUGGER,
        cl::CARTHAGO_NOTICE_TIME_MANIPULATION,
        cl::CARTHAGO_NOTICE_AIM_ASSISTANCE,
        cl::CARTHAGO_NOTICE_VISIBILITY,
        cl::CARTHAGO_NOTICE_SEVERITY_NOTICE,
        cl::CARTHAGO_NOTICE_SEVERITY_HIGH,
        cl::CARTHAGO_NOTICE_SEVERITY_CRITICAL,
        cl::CARTHAGO_SESSION_RECONNECTING,
        cl::CARTHAGO_SESSION_RESTORED,
        cl::CARTHAGO_SESSION_LOST,
        cl::CARTHAGO_SESSION_TRUST_CHANGED,
        gs::CARTHAGO_GS_ABI_VERSION,
        gs::CARTHAGO_GS_OK,
        gs::CARTHAGO_GS_ERR_INVALID_ARGUMENT,
        gs::CARTHAGO_GS_ERR_BAD_KEYS,
        gs::CARTHAGO_GS_ERR_NOT_CONFIGURED,
        gs::CARTHAGO_GS_ERR_QUEUE_FULL,
        gs::CARTHAGO_GS_ERR_INTERNAL,
        gs::CARTHAGO_GS_ERR_BUFFER_TOO_SMALL,
        gs::CARTHAGO_GS_REJECT_MALFORMED,
        gs::CARTHAGO_GS_REJECT_UNKNOWN_KEY,
        gs::CARTHAGO_GS_REJECT_BAD_SIGNATURE,
        gs::CARTHAGO_GS_REJECT_EXPIRED,
        gs::CARTHAGO_GS_REJECT_NOT_YET_VALID,
        gs::CARTHAGO_GS_REJECT_WRONG_ISSUER,
        gs::CARTHAGO_GS_REJECT_WRONG_TENANT,
        gs::CARTHAGO_GS_REJECT_WRONG_PLAYER,
        gs::CARTHAGO_GS_REJECT_TRUST_TOO_LOW,
        gs::CARTHAGO_GS_REJECT_ATTESTATION_TOO_OLD,
        gs::CARTHAGO_GS_REJECT_ATTESTATION_UNDATED,
        gs::CARTHAGO_GS_REJECT_GATEWAY_UNREACHABLE,
        gs::CARTHAGO_GS_EVENT_KICK,
        gs::CARTHAGO_GS_EVENT_TRUST,
        gs::CARTHAGO_GS_EVENT_LINK_UP,
        gs::CARTHAGO_GS_EVENT_LINK_DOWN,
        gs::CARTHAGO_GS_EVENT_SESSION_UNKNOWN,
        gs::CARTHAGO_GS_EVENT_BATCH_REFUSED,
        gs::CARTHAGO_GS_EVENT_BATCH_WARNING,
        gs::CARTHAGO_GS_SESSION_ID_LEN,
        gs::CARTHAGO_GS_PLAYER_LEN,
        gs::CARTHAGO_GS_TEXT_LEN,
        gs::CARTHAGO_GS_DECOY_AIM_TRACK,
        gs::CARTHAGO_GS_DECOY_AIM_SNAP,
        gs::CARTHAGO_GS_DECOY_FIRE,
    ];
    // The attestation flags are named once, in the crypto crate.
    for (bit, name) in trust::FLAG_NAMES {
        v.push((
            format!("CARTHAGO_ATTEST_{}", name.to_uppercase()),
            bit as i128,
        ));
    }
    layout!(
        v,
        cl::CarthagoConfig {
            abi_version,
            struct_size,
            tenant_id,
            build_id,
            gateway_url,
            server_identity_key_hex,
            log,
            log_user,
            flags,
            tls_pins_hex,
            reconnect_max_attempts,
            yara_rules,
        }
    );
    layout!(
        v,
        cl::CarthagoStatus {
            struct_size,
            state,
            trust_level,
            session_epoch,
            attest_flags,
            heartbeats_sent,
            heartbeats_acked,
            last_ack_age_ms,
            sched_worker_cpu_ns,
            sched_slices,
            frames,
        }
    );
    layout!(
        v,
        cl::CarthagoNotice {
            struct_size,
            category,
            severity,
            reserved,
            issued_at_ms,
            notice_id,
            session_id,
        }
    );
    layout!(
        v,
        cl::CarthagoSessionEvent {
            struct_size,
            kind,
            trust_level,
            attempt,
            attest_flags,
        }
    );
    layout!(
        v,
        gs::CarthagoGsConfig {
            struct_size,
            min_trust,
            tenant,
            public_keys_json,
            gateway_url,
            ingest_url,
            server_key,
            tls_pins,
            fail_closed_after_ms,
            max_attestation_age_secs,
        }
    );
    layout!(
        v,
        gs::CarthagoGsPlayer {
            struct_size,
            trust_level,
            attest_flags,
            expires_unix,
            session_id,
            device_id,
        }
    );
    layout!(
        v,
        gs::CarthagoGsEvent {
            struct_size,
            kind,
            trust_level,
            reserved,
            attest_flags,
            batch_seq,
            session_id,
            player_hash,
            text,
        }
    );
    layout!(
        v,
        gs::CarthagoGsShot {
            struct_size,
            slot,
            tick,
            target_slot,
            hit,
            headshot,
            kill,
            reserved,
            distance_m,
            weapon,
        }
    );
    v
}

/// `#[no_mangle]` functions of a Rust source file with their argument counts.
fn exported_functions(src: &str) -> BTreeMap<String, i128> {
    let mut out = BTreeMap::new();
    let mut rest = src;
    while let Some(i) = rest.find("#[no_mangle]") {
        rest = &rest[i + "#[no_mangle]".len()..];
        let Some(f) = rest.find("fn ") else { break };
        let after = &rest[f + 3..];
        let open = after.find('(').expect("an argument list");
        let name = after[..open].trim().to_owned();
        let (mut depth, mut args, mut any, mut end) = (0i32, 0i128, false, open);
        for (k, c) in after[open..].char_indices() {
            match c {
                '(' | '<' | '[' => depth += 1,
                ')' | '>' | ']' => {
                    depth -= 1;
                    if depth == 0 {
                        end = open + k;
                        break;
                    }
                }
                ',' if depth == 1 => args += 1,
                c if depth == 1 && !c.is_whitespace() => any = true,
                _ => {}
            }
        }
        // A trailing comma after the last argument does not start another one.
        let trailing = after[open + 1..end].trim_end().ends_with(',');
        out.insert(name, if any { args + i128::from(!trailing) } else { 0 });
    }
    out
}

/// `pub const CARTHAGO_...` names of a Rust source file.
fn public_constants(src: &str) -> BTreeSet<String> {
    src.lines()
        .filter_map(|l| l.strip_prefix("pub const CARTHAGO_"))
        .filter_map(|l| l.split(':').next())
        .map(|n| format!("CARTHAGO_{n}"))
        .collect()
}

#[test]
fn the_headers_and_the_rust_source_agree() {
    let header: BTreeMap<String, i128> = abi_check::header().into_iter().collect();
    assert!(header.len() > 150, "the header probe is nearly empty");

    let mut rust: BTreeMap<String, i128> = rust_side().into_iter().collect();
    for (name, args) in exported_functions(SENTINEL_RS)
        .into_iter()
        .chain(exported_functions(GAMESERVER_RS))
    {
        rust.insert(format!("fn {name}"), args);
    }

    let mut wrong = Vec::new();
    for (name, value) in &header {
        match rust.get(name) {
            None => wrong.push(format!("{name}: in the header, not in the Rust source")),
            Some(r) if r != value => wrong.push(format!("{name}: header {value}, Rust source {r}")),
            Some(_) => {}
        }
    }
    for name in rust.keys() {
        if !header.contains_key(name) {
            wrong.push(format!("{name}: in the Rust source, not in the header"));
        }
    }
    // A public constant added to the Rust source alone would not be in the list above.
    for name in public_constants(SENTINEL_RS)
        .into_iter()
        .chain(public_constants(GAMESERVER_RS))
    {
        if !header.contains_key(&name) {
            wrong.push(format!("{name}: a public Rust constant the header lacks"));
        }
    }
    assert!(wrong.is_empty(), "ABI mismatch:\n  {}", wrong.join("\n  "));
}

#[test]
fn the_comparison_notices_a_difference() {
    // The readers this test relies on, on known input.
    let f = exported_functions(
        "#[no_mangle]\npub unsafe extern \"C\" fn a(x: *const u8, cb: Option<fn(u8, u8)>,\n) -> i32 {}\n\
         #[no_mangle]\npub extern \"C\" fn b() {}\nfn not_exported(x: u8) {}",
    );
    assert_eq!(f.get("a"), Some(&2));
    assert_eq!(f.get("b"), Some(&0));
    assert_eq!(f.len(), 2);
    assert_eq!(
        public_constants("pub const CARTHAGO_X: u32 = 1;\nconst CARTHAGO_PRIVATE: u32 = 2;")
            .into_iter()
            .collect::<Vec<_>>(),
        ["CARTHAGO_X"]
    );
    // Every exported function is declared, including the test-only one.
    let header: BTreeMap<String, i128> = abi_check::header().into_iter().collect();
    assert_eq!(header.get("fn carthago_begin_session"), Some(&3));
    assert_eq!(header.get("fn carthago_tick"), Some(&0));
    assert_eq!(header.get("fn carthago_dev_suppress_heartbeats"), Some(&1));
    assert_eq!(header.get("fn carthago_gs_admit"), Some(&4));
    assert!(header.contains_key("CarthagoStatus.session_epoch"));
    assert_eq!(
        header.get("CARTHAGO_ATTEST_ATTESTATION_EXPIRED"),
        Some(&(1 << 14))
    );
}

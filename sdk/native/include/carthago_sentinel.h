/* carthago_sentinel.h: Carthago Sentinel, the Carthago Watchdog client SDK C ABI, version 1. Mirrors client/crates/carthago-sentinel.
 * Hand-written. client/tests/abi-check compiles this header and compares every constant,
 * struct layout and function with the Rust source, so a change to one side alone fails
 * the tests.
 *
 * Compatibility (docs/integration.md has the full contract): within ABI version 1 nothing
 * is removed or changed in meaning. Structs grow at the end only and carry struct_size, so
 * a game built against an older header keeps working with a newer library and reads the
 * fields it knows; new functions, states, events and flags are added, and a value this
 * header does not list is to be ignored or treated as its comment says.
 *
 * Threading: carthago_tick and carthago_set_activity may be called from the game thread
 * every frame; they never block, take no lock that another thread holds for long, and do
 * not allocate. Callbacks run on the SDK's own thread; keep them short and thread-safe. A
 * callback may call any function of this header, including carthago_shutdown and
 * carthago_set_kick_callback. carthago_shutdown waits for the SDK's threads (up to about
 * 300 ms when a session is open): call it when the game exits, not in a frame.
 *
 * Strings are NUL-terminated UTF-8. tenant_id, build_id and player_id_hash are at most 128
 * bytes, gateway_url and tls_pins_hex at most 2048; player_id_hash is printable ASCII
 * without spaces. Anything else is refused with CARTHAGO_ERR_INVALID_ARG. */
#ifndef CARTHAGO_SENTINEL_H
#define CARTHAGO_SENTINEL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CARTHAGO_ABI_VERSION 1u

typedef int32_t CarthagoResult;
#define CARTHAGO_OK 0
#define CARTHAGO_ERR_INVALID_ARG 1
#define CARTHAGO_ERR_NOT_INITIALIZED 2
#define CARTHAGO_ERR_ALREADY_INITIALIZED 3
#define CARTHAGO_ERR_BUFFER_TOO_SMALL 4
#define CARTHAGO_ERR_NO_SESSION 5
#define CARTHAGO_ERR_ABI_MISMATCH 6
#define CARTHAGO_ERR_SESSION_FAILED 7
#define CARTHAGO_ERR_NO_NOTICE 8
/* The session callback's result when the gateway refused the session because the account
 * or this device's key is banned. carthago_get_ban has the reference. */
#define CARTHAGO_ERR_BANNED 9
#define CARTHAGO_ERR_NOT_BANNED 10
#define CARTHAGO_ERR_NOT_READY 11
#define CARTHAGO_ERR_INTERNAL 99

/* CarthagoConfig.flags */
#define CARTHAGO_FLAG_NO_TPM 1u /* force the software device key (trust_level 0) */
/* Process mitigation profile applied at init. Default: basic (no remote or low-integrity
 * image loads). Strict adds System32-first DLL search and disables legacy extension points
 * (AppInit DLLs, LSPs); validate it against the title's IMEs and overlays first. */
#define CARTHAGO_FLAG_NO_MITIGATIONS 2u
#define CARTHAGO_FLAG_STRICT_MITIGATIONS 4u
/* Disable the low-level mouse hook that counts injected input while the game has focus. */
#define CARTHAGO_FLAG_NO_INPUT_MONITOR 8u

/* Log levels */
#define CARTHAGO_LOG_DEBUG 0
#define CARTHAGO_LOG_INFO 1
#define CARTHAGO_LOG_WARN 2
#define CARTHAGO_LOG_ERROR 3

typedef enum CarthagoActivity { CARTHAGO_MENU = 0, CARTHAGO_LOADING = 1, CARTHAGO_IN_MATCH = 2, CARTHAGO_IN_COMBAT = 3 } CarthagoActivity;

/* CarthagoStatus.state */
#define CARTHAGO_STATE_IDLE 0
#define CARTHAGO_STATE_CONNECTING 1
#define CARTHAGO_STATE_ACTIVE 2
#define CARTHAGO_STATE_KICKED 3
#define CARTHAGO_STATE_FAILED 4
#define CARTHAGO_STATE_DISCONNECTED 5
#define CARTHAGO_STATE_BANNED 6 /* the session was refused: banned. Asking again gives the same answer */
/* The connection of an established session was lost and the SDK is opening a new session
 * by itself (CarthagoConfig.reconnect_max_attempts). The last token is still returned; the
 * session it names is ending. */
#define CARTHAGO_STATE_RECONNECTING 7

/* attest_flags bits (proto/README.md) */
#define CARTHAGO_ATTEST_TPM_DEVICE_KEY (1ull << 0)
#define CARTHAGO_ATTEST_DEVICE_KEY_CERTIFIED (1ull << 1)
#define CARTHAGO_ATTEST_AK_BOUND_TO_EK (1ull << 2)
#define CARTHAGO_ATTEST_QUOTE_VERIFIED (1ull << 3)
#define CARTHAGO_ATTEST_SECURE_BOOT (1ull << 4)
#define CARTHAGO_ATTEST_HVCI (1ull << 5)
#define CARTHAGO_ATTEST_TEST_SIGNING_OFF (1ull << 6)
#define CARTHAGO_ATTEST_KERNEL_DEBUG_OFF (1ull << 7)
#define CARTHAGO_ATTEST_BOOT_DEBUG_OFF (1ull << 8)
#define CARTHAGO_ATTEST_CODE_INTEGRITY (1ull << 9)
#define CARTHAGO_ATTEST_EK_CERT_MATCHES (1ull << 10)
#define CARTHAGO_ATTEST_EK_CHAIN_VERIFIED (1ull << 11)
#define CARTHAGO_ATTEST_EK_CHAIN_UNKNOWN_VENDOR (1ull << 12)
#define CARTHAGO_ATTEST_EK_CHAIN_INVALID (1ull << 13)
/* The session's attestation was not renewed in time: the gateway lowered it to level 1. */
#define CARTHAGO_ATTEST_ATTESTATION_EXPIRED (1ull << 14)
/* Kernel DMA Protection (IOMMU / VT-d / AMD-Vi) enabled. */
#define CARTHAGO_ATTEST_DMA_PROTECTION (1ull << 15)

typedef void (*CarthagoLogFn)(int32_t level, const char* msg, void* user);
typedef void (*CarthagoSessionCb)(CarthagoResult result, uint32_t trust_level, uint64_t attest_flags, void* user);
typedef void (*CarthagoKickCb)(const char* reason, void* user);

/* CarthagoNotice.category: why the session was flagged, as a broad category. Which rule
 * fired and its thresholds stay on the server. Treat values not listed here as "flagged". */
#define CARTHAGO_NOTICE_TEST 1u              /* sent on an operator's request; nothing was detected */
#define CARTHAGO_NOTICE_GAME_INTEGRITY 2u    /* the game's code, memory or libraries were tampered with */
#define CARTHAGO_NOTICE_DEBUGGER 3u          /* a debugger is attached to the game */
#define CARTHAGO_NOTICE_TIME_MANIPULATION 4u /* the game's clocks were manipulated */
#define CARTHAGO_NOTICE_AIM_ASSISTANCE 5u    /* aiming in the match was not that of a person */
#define CARTHAGO_NOTICE_VISIBILITY 6u        /* the renderer was replaced or changed, or a program read the game and drew over it */

/* CarthagoNotice.severity */
#define CARTHAGO_NOTICE_SEVERITY_NOTICE 1u /* no detection behind it (a test) */
#define CARTHAGO_NOTICE_SEVERITY_HIGH 2u
#define CARTHAGO_NOTICE_SEVERITY_CRITICAL 3u

/* The gateway's notice that this session was flagged, for the game's own screen. The SDK
 * has checked its signature against the pinned identity key and that it is about this
 * session. It is information only: the session stays up, and kicking stays with the game
 * server. */
typedef struct CarthagoNotice {
    uint32_t struct_size; /* set to sizeof(CarthagoNotice) before carthago_poll_notice */
    uint32_t category;    /* CARTHAGO_NOTICE_* */
    uint32_t severity;    /* CARTHAGO_NOTICE_SEVERITY_* */
    uint32_t reserved;
    uint64_t issued_at_ms; /* gateway clock, Unix milliseconds */
    uint8_t notice_id[16];
    uint8_t session_id[16];
} CarthagoNotice;
typedef void (*CarthagoNoticeCb)(const CarthagoNotice* notice, void* user);

/* CarthagoSessionEvent.kind: what happened to the session after it was established.
 * Ignore values not listed here. */
#define CARTHAGO_SESSION_RECONNECTING 1u  /* the connection was lost; attempt `attempt` is about to start */
#define CARTHAGO_SESSION_RESTORED 2u      /* a new session replaced the lost one: fetch the new token and send it to the game server */
#define CARTHAGO_SESSION_LOST 3u          /* the session is over and the SDK stopped trying; the state says whether the player is now banned */
#define CARTHAGO_SESSION_TRUST_CHANGED 4u /* the gateway changed the trust level or flags; the token was renewed with them */

typedef struct CarthagoSessionEvent {
    uint32_t struct_size;
    uint32_t kind;        /* CARTHAGO_SESSION_* */
    uint32_t trust_level; /* RESTORED, TRUST_CHANGED: the session's level now; otherwise 0 */
    uint32_t attempt;     /* RECONNECTING: 1 for the first attempt; otherwise 0 */
    uint64_t attest_flags;
} CarthagoSessionEvent;
typedef void (*CarthagoSessionEventCb)(const CarthagoSessionEvent* event, void* user);

typedef struct CarthagoConfig {
    uint32_t abi_version;  /* CARTHAGO_ABI_VERSION */
    uint32_t struct_size;  /* sizeof(CarthagoConfig) */
    const char* tenant_id;
    const char* build_id;
    const char* gateway_url;             /* wss://host:port/v1/client, or ws:// on loopback only */
    const char* server_identity_key_hex; /* pinned gateway identity key (64 hex chars), or comma-separated current,backup keys for rotation */
    CarthagoLogFn log;                   /* optional */
    void* log_user;
    uint32_t flags;
    /* Pinned gateway TLS keys: comma-separated hex SHA-256 of the certificate's
     * SubjectPublicKeyInfo (current, then backup). Required for wss://; NULL for ws://. */
    const char* tls_pins_hex;
    /* What the SDK does when an established session loses its connection. 0: the session
     * ends (CARTHAGO_STATE_DISCONNECTED) and the game calls carthago_begin_session again.
     * N > 0: the SDK opens a new session for the same player by itself, up to N times
     * (at most 64), waiting 1 s, 2 s, 4 s ... 30 s between attempts, each wait spread
     * over 0.5 to 1.5 times its length. A kick or a ban is never followed by an attempt. */
    uint32_t reconnect_max_attempts;
    /* Optional NUL-terminated UTF-8 YARA rule source supplied by the studio (at most
     * 256 KiB). NULL or empty (and callers built against an older header) disables YARA
     * scanning. Compiled off the game thread on the SDK thread. */
    const char* yara_rules;
} CarthagoConfig;

typedef struct CarthagoStatus {
    uint32_t struct_size; /* set to sizeof(CarthagoStatus) before calling */
    uint32_t state;       /* CARTHAGO_STATE_* */
    uint32_t trust_level;   /* of the session now: it follows the gateway's renewed token */
    uint32_t session_epoch; /* sessions established so far; it changes when a restored session brings a new token (reserved, 0, in older libraries) */
    uint64_t attest_flags;
    uint64_t heartbeats_sent;
    uint64_t heartbeats_acked;
    uint64_t last_ack_age_ms; /* UINT64_MAX if none yet */
    uint64_t sched_worker_cpu_ns;
    uint64_t sched_slices;
    uint64_t frames;
} CarthagoStatus;

/* The ABI version the loaded library implements: compare it with CARTHAGO_ABI_VERSION
 * before anything else when the library is loaded at run time. */
uint32_t carthago_abi_version(void);
/* The SDK's version, for logs and support; valid for the life of the library. */
const char* carthago_sdk_version(void);
/* Returns immediately; scheduler and device identity start on the SDK thread. */
CarthagoResult carthago_init(const CarthagoConfig* cfg);
/* Handshake with the gateway without a player ticket (accepted only when the gateway
 * allows optional tickets for this tenant); on_ready runs on the SDK thread, exactly once
 * per call that returned CARTHAGO_OK: when the handshake completes or fails, or when the
 * request is abandoned by carthago_shutdown. */
CarthagoResult carthago_begin_session(const char* player_id_hash, CarthagoSessionCb on_ready, void* user);
/* Handshake with the gateway using a studio-issued single-use player ticket (issued by
 * carthago_gs_issue_ticket or the studio's login backend). Required by default. */
CarthagoResult carthago_begin_session_with_ticket(const char* player_id_hash, const char* player_ticket, CarthagoSessionCb on_ready, void* user);
/* Supplies a fresh player ticket for the next automatic reconnect attempt (or clears a
 * pending one when NULL or empty). */
CarthagoResult carthago_set_player_ticket(const char* player_ticket);
/* Copies the hex id of this device's key (32 hex chars + NUL, so 33 bytes are enough)
 * once the SDK thread has opened it; returns CARTHAGO_ERR_NOT_READY before then. Send
 * this to the studio's login backend when requesting a device-bound player ticket. */
CarthagoResult carthago_get_device_id(char* buf, size_t* len);
/* Copies the session token to forward to the game server. *len: in = buffer size,
 * out = token length (or the required size incl. NUL on CARTHAGO_ERR_BUFFER_TOO_SMALL). */
CarthagoResult carthago_get_session_token(char* buf, size_t* len);
/* After on_ready reported CARTHAGO_ERR_BANNED: copies the ban's reference, which is all a
 * player is told and what they quote to the studio; show your own "banned" screen with it
 * and do not start the match. The gateway never says why. *len: in = buffer size, out =
 * length (33 bytes are enough). signed_refusal/signed_len may be NULL; when given, the
 * gateway's signed refusal is copied there so the game can pass it to its server, which
 * verifies it with the gateway identity key (256 bytes are enough). On
 * CARTHAGO_ERR_BUFFER_TOO_SMALL both lengths are the sizes needed. Returns
 * CARTHAGO_ERR_NOT_BANNED when the last session request was not refused for a ban. */
CarthagoResult carthago_get_ban(char* reference, size_t* len, uint8_t* signed_refusal, size_t* signed_len);
void carthago_tick(void);
void carthago_set_activity(CarthagoActivity activity);
/* Heartbeats are automatic (jittered); this requests one immediately. */
CarthagoResult carthago_heartbeat_now(void);
CarthagoResult carthago_get_status(CarthagoStatus* out);
void carthago_set_kick_callback(CarthagoKickCb cb, void* user);
/* cb runs on the SDK thread when the session reconnects, is restored with a new token, is
 * given up, or changes its trust level; event is valid during the call. A game that polls
 * instead compares CarthagoStatus.session_epoch, state and trust_level. */
void carthago_set_session_callback(CarthagoSessionEventCb cb, void* user);
/* cb runs on the SDK thread when the gateway flags this session; notice is valid during
 * the call. */
void carthago_set_notice_callback(CarthagoNoticeCb cb, void* user);
/* For a game that polls instead: takes the oldest notice not yet taken (CARTHAGO_OK), or
 * returns CARTHAGO_ERR_NO_NOTICE. Notices are queued whether or not a callback is set.
 * signed/signed_len may be NULL. When given, the signed notice is copied there so the game
 * can pass it to its server, which verifies it with the gateway identity key
 * (*signed_len: in = buffer size, out = length; 256 bytes are enough). On
 * CARTHAGO_ERR_BUFFER_TOO_SMALL the same notice is returned by the next call. */
CarthagoResult carthago_poll_notice(CarthagoNotice* out, uint8_t* signed_notice, size_t* signed_len);
void carthago_shutdown(void);

#ifdef CARTHAGO_DEV_HOOKS
/* Test-only (carthago_sentinel.dll built with feature dev-hooks): stop heartbeating, stay
 * connected. A library built without the feature, which is every shipped one, does not
 * export it. */
void carthago_dev_suppress_heartbeats(int32_t on);
#endif

#ifdef __cplusplus
}
#endif
#endif /* CARTHAGO_SENTINEL_H */

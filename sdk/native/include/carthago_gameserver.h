/* carthago_gameserver.h: the Carthago Watchdog game-server SDK C ABI, version 1. Mirrors
 * client/crates/carthago-gameserver. Hand-written. client/tests/abi-check compiles this
 * header and compares every constant, struct layout and function with the Rust source, so
 * a change to one side alone fails the tests.
 *
 * What it is for (docs/integration.md has the full contract): a dedicated server admits a
 * player on the session token the player's client got from the gateway, checked offline
 * and bound to the account the server authenticated; it is told when the gateway ends a
 * session (a kick) or lowers its trust; and it reports what it knows authoritatively about
 * the match for the gateway's server-side analysis. The library never touches the game's
 * own traffic and makes no enforcement decision: the server acts on the events.
 *
 * Compatibility: within ABI version 1 nothing is removed or changed in meaning. Structs
 * grow at the end only and carry struct_size; new functions, result codes and event kinds
 * are added. Treat a negative result this header does not list as a refusal, and skip an
 * event kind it does not list.
 *
 * Threading: every call returns at once; the network runs on the library's own threads. A
 * CarthagoGs may be used from any thread. Calls on one CarthagoGsMatch must not overlap.
 * carthago_gs_destroy waits for the library's threads: call it at shutdown, not in a frame.
 *
 * Strings are NUL-terminated UTF-8. Identifiers (tenant, player_hash, match_id, session_id,
 * weapon) are at most 128 bytes, URLs and tls_pins at most 2048, a token at most 8192,
 * public_keys_json at most 65536. */
#ifndef CARTHAGO_GAMESERVER_H
#define CARTHAGO_GAMESERVER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CARTHAGO_GS_ABI_VERSION 1u

typedef int32_t CarthagoGsResult;
#define CARTHAGO_GS_OK 0
#define CARTHAGO_GS_ERR_INVALID_ARGUMENT (-1)
#define CARTHAGO_GS_ERR_BAD_KEYS (-2)       /* public_keys_json is not the gateway's public-keys.json */
#define CARTHAGO_GS_ERR_NOT_CONFIGURED (-3) /* the call needs a URL the configuration did not give */
/* The delivery queue is full (the gateway is slow or away). Nothing is lost yet: the batch
 * is kept and sent with the next flush. Past 32 kept batches the oldest is dropped. */
#define CARTHAGO_GS_ERR_QUEUE_FULL (-4)
#define CARTHAGO_GS_ERR_INTERNAL (-5)
#define CARTHAGO_GS_ERR_BUFFER_TOO_SMALL (-6)
/* carthago_gs_admit refusals. Do not admit the player. */
#define CARTHAGO_GS_REJECT_MALFORMED (-10)
#define CARTHAGO_GS_REJECT_UNKNOWN_KEY (-11) /* signed by a key that is not in public_keys_json: refresh it */
#define CARTHAGO_GS_REJECT_BAD_SIGNATURE (-12)
#define CARTHAGO_GS_REJECT_EXPIRED (-13) /* the client should send its current token */
#define CARTHAGO_GS_REJECT_NOT_YET_VALID (-14) /* this server's clock is behind */
#define CARTHAGO_GS_REJECT_WRONG_ISSUER (-15)
#define CARTHAGO_GS_REJECT_WRONG_TENANT (-16)
#define CARTHAGO_GS_REJECT_WRONG_PLAYER (-17) /* a valid token of another account */
#define CARTHAGO_GS_REJECT_TRUST_TOO_LOW (-18)
#define CARTHAGO_GS_REJECT_ATTESTATION_TOO_OLD (-19)
#define CARTHAGO_GS_REJECT_ATTESTATION_UNDATED (-20)
/* The channel to the gateway has been down for longer than fail_closed_after_ms. The token
 * itself was good; the player can be admitted once the channel is back. */
#define CARTHAGO_GS_REJECT_GATEWAY_UNREACHABLE (-21)

/* CarthagoGsEvent.kind */
/* The gateway ended the session: remove the player. text is the reason. The session is no
 * longer watched; the account can be admitted again with a new session's token. */
#define CARTHAGO_GS_EVENT_KICK 1u
/* The session's trust changed after its token was signed: trust_level and attest_flags
 * are what holds now. Apply the queue's rule (for example move the player out of ranked). */
#define CARTHAGO_GS_EVENT_TRUST 2u
#define CARTHAGO_GS_EVENT_LINK_UP 3u   /* the channel to the gateway is up; sessions are watched again */
#define CARTHAGO_GS_EVENT_LINK_DOWN 4u /* it is down: no kick arrives until LINK_UP. text says why */
/* The gateway does not know the session this server watches (it ended, or the gateway
 * restarted). The token may still verify until it expires. Ask the client for its current
 * token and admit again, or remove the player if none comes. */
#define CARTHAGO_GS_EVENT_SESSION_UNKNOWN 5u
/* A telemetry batch was refused for good (text: the error) or used only in part (text:
 * the warning). session_id holds the match id, batch_seq the batch. Not retried. */
#define CARTHAGO_GS_EVENT_BATCH_REFUSED 6u
#define CARTHAGO_GS_EVENT_BATCH_WARNING 7u

#define CARTHAGO_GS_SESSION_ID_LEN 40
#define CARTHAGO_GS_PLAYER_LEN 136
#define CARTHAGO_GS_TEXT_LEN 128

/* Server-observed phantom decoy interaction kinds (carthago_gs_match_decoy_interaction). */
#define CARTHAGO_GS_DECOY_AIM_TRACK 1u
#define CARTHAGO_GS_DECOY_AIM_SNAP 2u
#define CARTHAGO_GS_DECOY_FIRE 3u

typedef struct CarthagoGs CarthagoGs;
typedef struct CarthagoGsMatch CarthagoGsMatch;

typedef struct CarthagoGsConfig {
  uint32_t struct_size; /* sizeof(CarthagoGsConfig) */
  uint32_t min_trust;   /* refuse tokens below this trust level; 0 = any */
  const char* tenant;
  const char* public_keys_json; /* the contents of the gateway's public-keys.json (GET /v1/keys) */
  const char* gateway_url;      /* wss://host:port/v1/gs; NULL = no kick channel */
  const char* ingest_url;       /* wss://host:port/v1/ingest; NULL = no telemetry */
  const char* server_key;       /* the tenant's server API key; required with either URL. Keep it out of the client */
  const char* tls_pins;         /* comma-separated hex pins of the gateway's TLS key; required for wss:// */
  /* 0: admit on the token alone while the channel to the gateway is down (the default).
   * Otherwise refuse new players once it has been down for longer than this, in
   * milliseconds. Players already admitted are not touched. Needs gateway_url. */
  uint32_t fail_closed_after_ms;
  /* 0: no limit. Otherwise refuse a token whose device key last answered the gateway more
   * than this many seconds ago. Use with min_trust >= 1. */
  uint32_t max_attestation_age_secs;
} CarthagoGsConfig;

typedef struct CarthagoGsPlayer {
  uint32_t struct_size; /* sizeof(CarthagoGsPlayer), set by the caller */
  uint32_t trust_level;
  uint64_t attest_flags; /* CARTHAGO_ATTEST_* of carthago_sentinel.h */
  int64_t expires_unix;  /* when this token expires; the client renews it and holds the current one */
  char session_id[CARTHAGO_GS_SESSION_ID_LEN]; /* hex; the key of every later event about this player */
  char device_id[CARTHAGO_GS_SESSION_ID_LEN];
} CarthagoGsPlayer;

typedef struct CarthagoGsEvent {
  uint32_t struct_size; /* sizeof(CarthagoGsEvent), set by the caller */
  uint32_t kind;        /* CARTHAGO_GS_EVENT_* */
  uint32_t trust_level;
  uint32_t reserved;
  uint64_t attest_flags;
  uint64_t batch_seq;
  char session_id[CARTHAGO_GS_SESSION_ID_LEN];
  char player_hash[CARTHAGO_GS_PLAYER_LEN];
  char text[CARTHAGO_GS_TEXT_LEN];
} CarthagoGsEvent;

typedef struct CarthagoGsShot {
  uint32_t struct_size; /* sizeof(CarthagoGsShot) */
  uint32_t slot;
  uint32_t tick;
  int32_t target_slot; /* -1 = no player hit */
  uint8_t hit;
  uint8_t headshot;
  uint8_t kill;
  uint8_t reserved;
  float distance_m;
  const char* weapon; /* may be NULL */
} CarthagoGsShot;

uint32_t carthago_gs_abi_version(void);

/* A stable lower-case name for a result ("ok", "wrong_player", "gateway_unreachable", ...),
 * for logs and for the reason given to a refused player. Static; never NULL. */
const char* carthago_gs_result_name(CarthagoGsResult code);

/* Opens the channels the configuration names and returns at once; they connect, and
 * reconnect, in the background. The strings are copied. */
CarthagoGsResult carthago_gs_create(const CarthagoGsConfig* config, CarthagoGs** out);
void carthago_gs_destroy(CarthagoGs* gs);

/* Issues a short-lived, single-use player ticket for player_hash (and optional device_id,
 * which may be NULL) using the configured server_key. ttl_secs == 0 uses the 5-minute
 * default (max 900 s). *out_len is the buffer size on entry and the length written
 * (excluding NUL) on CARTHAGO_GS_OK, or the size needed (including NUL) on
 * CARTHAGO_GS_ERR_BUFFER_TOO_SMALL (1025 bytes is always enough). Returns
 * CARTHAGO_GS_ERR_NOT_CONFIGURED when CarthagoGsConfig.server_key was NULL. */
CarthagoGsResult carthago_gs_issue_ticket(const CarthagoGs* gs, const char* player_hash, const char* device_id, uint32_t ttl_secs, char* out_buf, size_t* out_len);

/* Admission. token is what the player's client sent (carthago_get_session_token on the
 * client); player_hash is the account this connection authenticated as by the game's own
 * login, in the form the client gave to carthago_begin_session. The token is accepted only
 * for that account. On CARTHAGO_GS_OK the session is watched for kicks and out (optional)
 * is filled. Admitting an account again with a new session's token (the client
 * reconnected to the gateway) replaces the session watched for it. */
CarthagoGsResult carthago_gs_admit(const CarthagoGs* gs, const char* token, const char* player_hash, CarthagoGsPlayer* out);

/* The player left the server. */
CarthagoGsResult carthago_gs_release(const CarthagoGs* gs, const char* session_id);

/* 1 while the channel to the gateway is up, 0 while it is down or not configured. */
int32_t carthago_gs_link_up(const CarthagoGs* gs);

/* Takes the next event: 1 and *out filled, 0 when there is none, negative on a bad
 * argument. Call it every server frame until it returns 0. Up to 4096 events wait; past
 * that the oldest is dropped. */
int32_t carthago_gs_poll_event(const CarthagoGs* gs, CarthagoGsEvent* out);

/* Match telemetry: what the server already knows authoritatively. Nothing here comes from
 * the client's word. slot is the server's own player index. */
CarthagoGsResult carthago_gs_match_begin(const CarthagoGs* gs, const char* match_id, uint32_t tick_rate, CarthagoGsMatch** out);
/* Declares or updates a slot: the session admitted for it (NULL or "" for none), the
 * account, the studio's skill rating (0 = unknown). */
CarthagoGsResult carthago_gs_match_player(CarthagoGsMatch* m, uint32_t slot, const char* session_id, const char* player_hash, int32_t mmr);
CarthagoGsResult carthago_gs_match_bot(CarthagoGsMatch* m, uint32_t slot, int32_t bot);
CarthagoGsResult carthago_gs_match_tick(CarthagoGsMatch* m, uint32_t tick);
/* The view angles a slot's command carried for tick, in degrees; every tick. */
CarthagoGsResult carthago_gs_match_aim(CarthagoGsMatch* m, uint32_t slot, uint32_t tick, float yaw, float pitch);
/* The game itself set the slot's view (spawn, teleport): call before the aim of that tick. */
CarthagoGsResult carthago_gs_match_view_reset(CarthagoGsMatch* m, uint32_t slot);
CarthagoGsResult carthago_gs_match_commands(CarthagoGsMatch* m, uint32_t slot, uint32_t count);
CarthagoGsResult carthago_gs_match_shot(CarthagoGsMatch* m, const CarthagoGsShot* shot);
CarthagoGsResult carthago_gs_match_visibility(CarthagoGsMatch* m, uint32_t observer_slot, uint32_t target_slot, uint32_t tick, int32_t visible);
CarthagoGsResult carthago_gs_match_crosshair(CarthagoGsMatch* m, uint32_t slot, uint32_t target_slot, uint32_t tick);
CarthagoGsResult carthago_gs_match_trigger(CarthagoGsMatch* m, uint32_t slot, uint64_t client_time_us);
/* Server-observed interaction with an invisible phantom decoy entity placed outside
 * legitimate player visibility. kind is one of CARTHAGO_GS_DECOY_*. */
CarthagoGsResult carthago_gs_match_decoy_interaction(CarthagoGsMatch* m, uint32_t slot, uint32_t decoy_id, uint32_t tick, uint32_t kind, float aim_error_deg, float distance_m);
/* Hands what was recorded since the last flush to the delivery thread; about once a
 * second. Delivery is in order and at least once, across reconnects. */
CarthagoGsResult carthago_gs_match_flush(CarthagoGsMatch* m);
/* Flushes the last batch, marked as the end of the match, and frees m. */
CarthagoGsResult carthago_gs_match_end(CarthagoGsMatch* m);

#ifdef __cplusplus
}
#endif

#endif

# Integrating Carthago Watchdog into a game

This is the contract between a game and Carthago: what the game client calls, what the game
server calls, what each side may rely on, and what stays the studio's decision. The headers
say the same per function; where the two disagree, that is a defect.

| You are writing | Use | Example |
| --- | --- | --- |
| a game client in C or C++ | `sdk/native/include/carthago_sentinel.h` | `sdk/native/examples/client.c` |
| a dedicated server in C or C++ | `carthago_gameserver.h`, or `carthago_gameserver.hpp` for C++11 | `sdk/native/examples/gameserver.cpp` |
| a dedicated server in Rust | the `carthago-server` crate | `client/examples/gs-stub` |
| a Unity game or headless server | `sdk/unity/com.carthago.watchdog` | its `README.md` |
| an Unreal game or dedicated server | `sdk/unreal/CarthagoWatchdog` | its `README.md` |

The client SDK is `carthago_sentinel` (`.dll`), built from `client/crates/carthago-sentinel`.
The game-server SDK is `carthago_gameserver` (`.dll`, `.so`), built from
`client/crates/carthago-gameserver`. Both are loaded by the game through their C ABI. Neither
injects into anything, patches the game or needs a driver.

What was run where is at the end, under [What has been verified](#what-has-been-verified).

## The parts and who trusts what

```
game client ── carthago_sentinel ──(pinned TLS, signed handshake)──► gateway
     │ session token                                                    ▲  │ kick, trust change
     ▼ (the game's own connection)                                      │  ▼
game server ── carthago_gameserver ──(server API key, pinned TLS)───────┘
```

- The **client is not trusted**. It proves a device key to the gateway and reports what its
  scans see; the gateway decides what that is worth. Nothing the client says about itself is
  taken as true by the game server: the server reads the gateway's signed token.
- The **game server is trusted by the studio** and holds the tenant's server API key. That key
  must never be in a client build.
- The **gateway** signs session tokens with its token key and everything else with its
  identity key. The client pins the identity key and the TLS key; the server gets the token
  keys from `public-keys.json`.

## 1. Session initialisation (client)

1. `carthago_init(&cfg)` once at startup. It returns at once; the device key and the scan
   scheduler start on the SDK's own thread. `cfg.server_identity_key_hex` and
   `cfg.tls_pins_hex` come from the gateway's `public-keys.json` and are compiled into the
   build, not downloaded at run time.
2. Once the player signs in to the game's own backend (or game server), issue a short-lived,
   single-use **player ticket** for that authenticated `player_id_hash` (optionally bound to
   `carthago_get_device_id`) and call
   `carthago_begin_session_with_ticket(player_id_hash, player_ticket, on_ready, user)`.
   `on_ready` may be `NULL`: a game that polls reads `carthago_get_status` instead.
   `carthago_begin_session` (without a ticket) is accepted only when the gateway has been
   explicitly configured with `-player-tickets <studio>=optional`, and produces an unbound
   session that game servers refuse.
3. `carthago_tick()` every frame on the game thread, and `carthago_set_activity(...)` when
   the game changes between menu, loading and match.
4. When a session is established, `carthago_get_session_token` and send the token to the
   game server over the game's own connection.
5. `carthago_shutdown()` when the game exits. It waits for the SDK's threads (up to about
   300 ms with a session open): not in a frame.

`carthago_tick`, `carthago_set_activity` and `carthago_get_status` never block and do not
allocate. They do not take a lock another thread holds for long: while the SDK thread puts a
heartbeat together, `tick` skips its scheduler step and `get_status` returns the counters it
had. Tests hold both to this (`client/crates/carthago-sentinel/tests/frame_cost.rs`).

Callbacks run on the SDK's thread. Keep them short; do not call engine functions that need
the game thread from them. A game can do without callbacks entirely, except for the reason
text of a kick: session state, trust level and a new session are all visible in
`CarthagoStatus`, and notices through `carthago_poll_notice`.

## 2. Player identity binding

`player_id_hash` names the account: a stable value derived from the account id (a keyed hash
is a good choice), printable ASCII without spaces, at most 128 bytes. It is what the gateway
keys bans and evidence on.

The gateway never trusts the `player_id_hash` a client claims in `Hello`. A session is bound
to an account only when the studio vouches for it:

1. **At sign-in (player ticket):** after authenticating the player, the studio's login
   backend or game server issues a short-lived (default 5 min, max 15 min), single-use
   ticket signed with `HMAC-SHA256(server_key, "carthago/v1/player-ticket")` and returns it
   to the client:
   - C / C++: `carthago_gs_issue_ticket(gs, player_hash, device_id_or_null, 0, buf, &len)`
     / `server.issue_ticket(...)`
   - Rust: `TicketIssuer::from_server_key(tenant, server_key).issue(player_hash, device_id, 0)`
     (or `TicketIssuer::from_ticket_key` so a login service holds only the derived 32-byte key)
   - Unity / C#: `server.IssueTicket(playerHash, deviceId)`
   The client passes the ticket to `carthago_begin_session_with_ticket`
   (`Runtime::begin_session_with_ticket`, `CarthagoClient.BeginSessionWithTicket`). When the
   client has already initialised the SDK, it can send `carthago_get_device_id` to login so
   the ticket also binds the device key (required when `-player-tickets <studio>=device`).
2. **On reconnect:** when an established bound session drops, the SDK automatically presents
   the previous session's signed token as `Hello.resume_token`. The gateway accepts it for
   the same device key and account without asking the login backend again, unless the token
   expired or the session was kicked for cause. If the player was offline longer than the
   token's 15-minute lifetime, supply a fresh ticket with `carthago_set_player_ticket`.

By default (`-player-tickets <studio>=required`), the gateway refuses handshakes without a
valid ticket or resume token. Opting out (`-player-tickets <studio>=optional`) yields an
unbound session (`player_hash = "unbound:<device_id>"`, `player_bound = false`) that cannot
accrue evidence, ban proposals or bans against any claimed account and is always refused by
game servers.

The token the gateway signs carries that bound `player_hash`. The game server must still
check it against the account the connection authenticated as **by the game's own login**:

- C: `carthago_gs_admit(gs, token, player_hash, &out)`
- Rust: `Admission::admit(&kick, token, player_hash)` or `Verifier::verify_for_player`

A valid token of another account (or any `unbound:` token) is refused as `wrong_player`.
Without this check a token copied from one client admits another. `Verifier::verify` (no
account) exists for tools; a game server must never use it for admission.

The server must take `player_hash` from its own authentication, never from the same message
that carries the token.

## 3. Admission and what the token means

A token says: the gateway opened a session for this account on this device at this trust
level, and signed that at `iat`. It is verified offline; no call to the gateway is made.

It does **not** say the session still exists. That is what the kick channel is for: an
admitted session is watched, and the gateway tells the server when it ends it (`KICK`) or
lowers its trust (`TRUST`). A token is valid for 15 minutes by default; the client's token
is renewed during the session, so a client always holds a current one.

Admission results a server will meet (`carthago_gs_result_name` gives the name):

| Result | Meaning | What to do |
| --- | --- | --- |
| `ok` | admitted; `session_id` names the player in every later event | let the player in |
| `wrong_player` | a valid token of another account | refuse; worth logging |
| `expired` | the token is past its lifetime | the client sends its current token |
| `not_yet_valid` | this server's clock is behind the gateway's | fix the clock; 30 s of skew is tolerated |
| `unknown_key` | signed by a key not in `public-keys.json` | refresh the file (keys rotate) |
| `bad_signature`, `malformed`, `wrong_issuer`, `wrong_tenant` | not a token of this gateway for this tenant | refuse |
| `trust_too_low`, `attestation_too_old`, `attestation_undated` | below the server's own `min_trust` / attestation age | refuse, or route to an unranked queue |
| `gateway_unreachable` | see below | refuse for now; the token itself was good |

### When the gateway is unreachable

Because tokens verify offline, a server can go on admitting players while its channel to the
gateway is down. During that time no kick reaches it, and a session the gateway ended still
has a token that verifies until it expires. Which risk to take is the studio's choice:

- **Default: admit on the token.** An outage of the gateway does not stop matches.
- **Fail closed after a grace period** (`fail_closed_after_ms`, `Admission::fail_closed_after`,
  `gs-stub --fail-closed-after`): new players are refused as `gateway_unreachable` once the
  channel has been down for longer than the grace period. A grace period of a few seconds
  rides out a gateway restart.

Either way, players already in the match are not touched, and when the channel comes back
every admitted session is watched again, which delivers the kicks decided meanwhile.

A server learns the state of the channel from `LINK_UP` / `LINK_DOWN` events and
`carthago_gs_link_up`.

## 4. Kick and enforcement delivery

The SDKs deliver; the game enforces. Nothing in either SDK disconnects a player.

Server side, by polling `carthago_gs_poll_event` every server frame (Rust: the `GsEvent`
receiver):

| Event | Meaning | The server's part |
| --- | --- | --- |
| `KICK` | the gateway ended the session; `text` is the reason | remove the player |
| `TRUST` | trust level or flags changed after the token was signed | apply the queue's rule |
| `SESSION_UNKNOWN` | the gateway does not know a watched session | ask the client for its current token and admit again; remove the player if none comes |
| `LINK_DOWN` / `LINK_UP` | the channel to the gateway | see above |
| `BATCH_REFUSED` / `BATCH_WARNING` | a telemetry batch was refused or partly used | log; it is not retried |

Client side: `carthago_set_kick_callback` gives the reason; the state becomes
`CARTHAGO_STATE_KICKED`. A ban refused at the handshake gives `CARTHAGO_STATE_BANNED` and
`carthago_get_ban` returns the reference to show the player. A notice
(`carthago_poll_notice`) informs the game that the session was flagged; it does not end it.

The gateway kicks by itself only on the policies its operator switched on (`-auto-kick`,
`-ban-policy=enforce`); both are off by default. Signals that are advisory never kick or
ban on their own (`docs/enforcement.md`).

Delivery is at least once per watched session and survives a reconnect of the channel. It
is not guaranteed while the channel is down: that gap is what the fail-closed option and
the token lifetime bound.

## 5. Reconnect

A session is one connection. When it is lost:

- With `reconnect_max_attempts = 0` (the default, and the behaviour of earlier libraries) the
  state becomes `CARTHAGO_STATE_DISCONNECTED` and the game calls `carthago_begin_session`
  again.
- With `reconnect_max_attempts = N` the SDK opens a **new session** for the same player by
  itself, up to N times (at most 64), waiting 1 s, 2 s, 4 s … 30 s between attempts, each
  wait spread over 0.5 to 1.5 times its length. The state is `CARTHAGO_STATE_RECONNECTING`
  meanwhile.

A restored session is a new session with a **new session id and a new token**:

1. the client sees `CarthagoStatus.session_epoch` change (or `CARTHAGO_SESSION_RESTORED`);
2. it fetches the new token and sends it to the game server;
3. the server admits again with it. Admitting an account that is already admitted replaces
   the session watched for it, so the end of the old session (the gateway times it out and
   reports a `KICK` for the old id) is not taken for this player's. In Rust, with
   `carthago-server` directly, the server does this itself: `unwatch` the old id, `watch`
   the new one.

A game that does not send the new token leaves its server watching a session that is
ending: the server will be told to kick the player.

A kick or a ban is never followed by an attempt. If a ban is met while reconnecting, the
state becomes `CARTHAGO_STATE_BANNED`. After the last attempt the state is
`CARTHAGO_STATE_DISCONNECTED` and `CARTHAGO_SESSION_LOST` is raised.

The game-server SDK's two channels (kick and telemetry) reconnect by themselves, always.
Watched sessions are watched again and queued telemetry is resent in order.

`CarthagoStatus.trust_level` and `attest_flags` are the session's **current** values: they
follow the token the gateway renews, so a session whose attestation was not renewed in time
shows the lowered level on the client too (`CARTHAGO_SESSION_TRUST_CHANGED`).

## 6. Match lifecycle and server-authoritative telemetry

The behavioural rules run on the gateway, on what the **server** knows: nothing in this
stream comes from the client's word.

```
match begin ─► player(slot, session_id, player_hash)   for every slot, again when it changes
            ─► per tick: tick, aim, commands; as they happen: shot, visibility, crosshair, trigger
            ─► flush about once a second
match end   ─► the last batch, marked as the end
```

- `slot` is the server's own player index. Bind it to the admitted `session_id`; that is how
  evidence from a match reaches the session the client runs. A slot without a session (a
  bot, a player without the SDK) is analysed and shown but never counts against a session;
  mark bots with `carthago_gs_match_bot`.
- After a reconnect, call `player` again for the slot with the new session id.
- `flush` never blocks. `CARTHAGO_GS_ERR_QUEUE_FULL` means the gateway is slow or away: the
  batch is kept and sent with the next flush; past 32 kept batches the oldest is dropped.
- Delivery is in order and at least once, across reconnects; the gateway ignores a batch it
  already has.
- `view_reset` before the aim of a tick in which the game itself set the view (spawn,
  teleport), so the jump is not measured as the player's aim.

The C ABI carries the core of the telemetry: players, bots, ticks, view angles, command
counts, shots, visibility changes, crosshair arrivals, trigger timestamps. Positions, sounds,
team information, items, map geometry and decoys (telemetry v2) are in the Rust crate's
`MatchRecorder` only; a C or C# server does not get the rules that need them
(`information_leak`, `decoy_reaction`) until they are added to the C ABI.

## 7. Version compatibility

Three things are versioned, separately.

**The C ABIs** (`CARTHAGO_ABI_VERSION`, `CARTHAGO_GS_ABI_VERSION`, both 1). Within one
version:

- nothing is removed and nothing changes its meaning;
- structs grow at the end only and carry `struct_size`. A game built against an older header
  works with a newer library: the library reads the fields the game's struct has and uses
  the default for the rest. A game built against a newer header works with an older library
  of the same ABI version as long as it does not need the newer functions;
- new functions, states, event kinds, result codes and flags are added. Code must ignore an
  event kind or state it does not know, and treat an unknown negative admission result as a
  refusal.

A change that cannot keep these rules raises the ABI version; `carthago_init` then refuses a
config with the old number (`CARTHAGO_ERR_ABI_MISMATCH`). Check `carthago_abi_version()`
against the header's constant when the library is loaded at run time.

`client/tests/abi-check` holds the headers to the Rust source: the target's C compiler
evaluates every constant, struct size, field offset and function, and the test fails on any
difference in either direction.

**The wire protocol** (`proto/`, package `carthago.v1`). Additive within `v1`: fields are
added with new numbers, never renumbered or reused; a peer ignores fields it does not know.
A client and a game-server SDK of one release work with a gateway of the same or a later
release. The golden vectors in `proto/testvectors/` are checked by both the Go and the Rust
side.

**Test-only exports.** `carthago_dev_*` functions exist only in a library built with the
`dev-hooks` feature. A release build does not export them, and
`tools/carthago-sdk-check.sh` fails if one does. A game must not depend on them.

## 8. What the SDK costs

Measured on one machine, to say what order of magnitude to expect. They are not a benchmark
of a game on a player's PC.

Machine: 4 vCPU Intel Xeon (KVM guest), 15 GB, Linux 6.12, rustc 1.100.0, release profile.
Method: the tests named below, which time every call with a monotonic clock around it (the
clock read pair alone measures p50 24 ns, p99 31 ns, included in the figures) while a
session is open against a test gateway on loopback that asks for a heartbeat every 500 ms.
Three runs; the ranges are over the runs.

| Call | p50 | p99 | Allocations |
| --- | --- | --- | --- |
| `carthago_tick` (200 000 calls) | 91 ns | 124 to 133 ns | 0 |
| `carthago_set_activity`, value unchanged | 50 ns | 70 to 73 ns | 0 |
| `carthago_set_activity`, value changing | 53 ns | 151 to 219 ns | 0 |
| `carthago_get_status` | 149 ns | 190 to 209 ns | 0 |
| `carthago_gs_admit` (one Ed25519 verification) | 30 µs | 41 to 47 µs | not counted |
| recording one server tick of 10 players | 165 to 229 ns | 2.6 to 3.2 µs | not counted |
| `carthago_gs_match_flush`, one second of 10 players | 0.4 to 0.6 µs | 2.6 to 3.8 µs | not counted |

```bash
cd client
cargo test --release -p carthago-sentinel --test frame_cost -- --nocapture
cargo test --release -p carthago-sched --test tick_cost -- --nocapture
cargo test --release -p carthago-gameserver --test cost -- --nocapture
```

The same tests run in CI as regression tests: the frame calls must not allocate on the
calling thread and must stay within 20 µs at the 99th percentile.

Not measured here: the CPU the scan worker uses, the frame time of a real game with and
without the SDK, memory, and anything on Windows hardware. The scans are Windows code and
do not run on Linux; under Wine the thread CPU clock reads zero. The scheduler enforces the
CPU budget at run time and reports it in every heartbeat; that enforcement is tested with
synthetic jobs (`client/crates/carthago-sched/tests/enforcement.rs`).

## What has been verified

| What | How | Where it ran |
| --- | --- | --- |
| Client session, reconnect, trust following the token, non-blocking frame calls | `cargo test -p carthago-core -p carthago-sentinel` against a test gateway that speaks the real handshake | Linux; the same tests under Wine for the Windows target |
| Game-server admission, fail-closed, events, telemetry through the C ABI | `cargo test -p carthago-server -p carthago-gameserver` | Linux; under Wine for the Windows target |
| Headers against the Rust source | `cargo test -p abi-check` (GCC, and MinGW GCC under Wine) | Linux |
| C99 client and C++11 server examples against the real gateway, across a gateway restart | `tools/carthago-sdk-check.sh` | Linux |
| C# bindings (client and server) against the real gateway | the same script, under Mono | Linux |

Not verified, and to be treated as untested until someone runs them:

- **Unity.** The bindings ran under Mono, not in the Unity editor or an IL2CPP build. The
  `CarthagoBehaviour` component was type-checked against stand-ins for the few `UnityEngine`
  names it uses; it has never run. The package has no `.meta` files.
- **Unreal.** The plugin's module has not been compiled: no Unreal Engine was available. The
  C++ wrapper it uses (`carthago_gameserver.hpp`) is compiled and run by the example.
- **MSVC.** The headers and examples were compiled with GCC, and with MinGW GCC for Windows.
  `abi-check` runs on the Windows CI job with MSVC, but that job has not run on this change.
- **Real Windows.** Everything Windows-specific ran under Wine at most: no TPM, no signed
  driver list, no scan findings from a real game, trust level 0 only.

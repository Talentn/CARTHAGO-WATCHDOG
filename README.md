# Carthago Watchdog

**Strong enough for ranked, light enough that players never notice, and no kernel driver in
your store-page disclosure.**

Carthago Watchdog is a user-mode anti-cheat for PC games. A small, fast client SDK acts as a
tamper-resistant sensor inside the game process. A Go backend makes every decision: it
verifies hardware-backed identity, analyses what the client reports and what the game server
saw, and shows the studio exactly why a player was flagged.

There is no ring-0 component and nothing that runs at boot. Instead, the system compensates
for the missing kernel access in four ways:

1. **Server authority.** The client only observes. Thresholds, allowlists and verdicts all
   live on the server, and the game server enforces kicks.
2. **Behavioural and statistical detection** on server-observed gameplay. This doesn't care
   how a cheat is built, so it also catches cheats that never touch the game process.
3. **Platform attestation from user mode.** TPM-bound device keys plus a TPM quote over the
   Windows measured-boot log show how the PC was started: Secure Boot, HVCI, no test signing
   and no kernel debugger at boot. That is a statement about the boot, on PCs that have a
   TPM, and not proof that the running game process is untouched.
4. **Integrity scanning on a strict budget.** Client scans run inside a scheduler that
   guarantees the frame never pays for them.

![Carthago Watchdog studio dashboard](docs/images/dashboard-overview.png)

<sub>The studio dashboard with synthetic demo traffic: live sessions by trust level, flagged
players ranked by risk, and the latest detections with the finding behind each one.</sub>

---

## Key features

| | |
| --- | --- |
| **TPM attestation** | Per-device keys that live in the TPM; the attestation key (AK) is bound to the TPM's endorsement key (EK), whose certificate chain is verified against bundled TPM vendor roots (Intel, AMD, Infineon, STMicro, Nuvoton), validity dates included. For Intel PTT, the On-Die CA chain the TPM keeps in its EK chain NV indices is sent and used as untrusted intermediates; the quote is verified and the boot log replayed server-side. Trust levels go from 0 (software key) to 3 (attested, and the boot state meets the ranked policy). Machines without a usable TPM fall back to lower levels instead of failing. |
| **Signed sessions** | The gateway issues PASETO v4 session tokens that game servers verify **offline** against published keys. If the gateway is unreachable, verified players keep playing. |
| **Pinned transport** | Clients and game servers reach the gateway over rustls TLS 1.3 only, accepting the server only if the SHA-256 of its public key (SPKI) matches a pinned value, with a backup pin for rotation. The handshake is also signed by a gateway identity key pinned in the client, and after it every message rides an AEAD channel whose keys are bound to the handshake transcript, with strict sequence numbers. |
| **Heartbeat deadlines** | A client that stops reporting is kicked by the server. The game server's watch channel delivers the kick even when it starts watching late. |
| **Client integrity scans** | Module inventory; executable memory with no backing image; thread start addresses; timing and loader API integrity; graphics-module `.text` compared with disk; external process handles; overlay windows; debugger signals; known-vulnerable drivers; time-source samples; injected-input counters. Plus a mitigation-policy profile applied at startup. |
| **Server-side detections** | Snap-and-lock aim; headshot rate against an MMR baseline (exact binomial test); time-to-damage against the lobby (robust z-score) and, flag-only until promoted, against the players of the same skill tier in earlier matches; sustained command rate; trigger-interval regularity; time-source divergence; scanner stalls. A rule can run flag-only: recorded, compared, and counted for nothing. What the rules do on synthetic matches with known ground truth, and what that does not show: [`docs/detection-validation.md`](docs/detection-validation.md). Client findings are classified against an allowlist of common overlays and capture tools (Steam, Discord, OBS, RTSS, NVIDIA). |
| **Information-leak scoring** | Telemetry v2 (positions, view, sounds, team pings, input device, versioned map geometry) feeds a per-team knowledge model: line of sight through occluders, audible sounds, and what teammates spotted. A scorer tests whether a player's aim, shots and routes follow enemies the team could not have known about, against a null model of the same enemies at shifted times. Flag-only, with the moments and a top-down replay in the dashboard; per-segment thresholds (game mode × input device) are fitted so that 1 in 1,000 player-matches of the synthetic simulator is flagged. That is a target on made-up players: no false-positive rate has been measured on real ones ([`docs/detection-validation.md`](docs/detection-validation.md)). |
| **Decoys** | The game server can replicate fake enemies to one player at a time, only while that player cannot see or hear them. The server SDK places them, using the gateway's own visibility rules, and reports them. The gateway's `decoy_reaction` rule tests whether a player's aim and shots follow decoys more than the same decoys at shifted times, and needs reactions to several decoys. Flag-only, a separate evidence family with its own dashboard card and replay. Integration rules and limits: [`docs/decoys.md`](docs/decoys.md). |
| **Behaviour** | From the same game-server events, with no chat and no text model: team damage, team kills, standing idle, leaving a match early and feeding, each against limits the studio sets. Kept in a table of its own as advice for the community team, with a 30-day count on the player's page and marks on the replay. It never adds to risk, never bans and never reaches the shadow pool. [`docs/toxicity.md`](docs/toxicity.md). |
| **Player reports** | The game server passes on what one player reports about another: reporter, reported player, match, moment, a reason from a fixed list and an optional short note. One report per reporter, player and match; six an hour per reporter. The dashboard has a queue (open, reviewed, dismissed), a 30-day count with distinct reporters, a link to the replay at the reported moment, and a weight for each reporter from how their earlier reports turned out. Advice only: a report never bans, never reaches the shadow pool and is not something the Oracle learns from. [`docs/player-reports.md`](docs/player-reports.md). |
| **Community review** (prototype) | Players of the game review suspicious matches. The game server asks for a short-lived signed link for a player it finds eligible; the page, separate from the dashboard, plays the match with the suspect named "Suspect" and everyone else numbered, and takes one verdict: cheating (aim, sees through walls, other), toxic behaviour or not enough evidence. The gateway picks the case, never a match the reviewer played or a player they reported. Five verdicts close a case; with 70% weighted agreement it goes to the studio's reviewers to confirm or dismiss. Hidden calibration cases and the studio's decisions give each reviewer an accuracy, a weight, levels and badges, which the game server reads to grant rewards. Off by default, and it never bans, kicks, pools or feeds the Oracle. [`docs/community-review.md`](docs/community-review.md) |
| **Match replay** | When a game server sends positions, the gateway keeps a compact top-down recording of the match (a quarter-second step, capped in size, per studio). The dashboard plays it back with play, pause, scrub and speed, and marks every finding and Oracle flag of the match on the timeline. A studio can register an outline per map (wall lines, or a PNG with the world rectangle it covers) from the dashboard or with `POST /v1/maps`; the replay draws it under the players and, with wall lines, points out shots whose line crosses a wall as an aid for the reviewer. A picture for review; no rule reads it. [`docs/match-replay.md`](docs/match-replay.md). |
| **Studio dashboard** | Sessions and trust levels, flagged players ranked by severity × confidence, a per-player history and the raw evidence for every verdict. Tenant-isolated and served on its own listener. People sign in with their own account (password, optional or required two-factor code), hold a role (admin, reviewer, read-only), and every sign-in and change lands in an append-only audit log. |
| **No false-ban defaults** | The gateway bans nobody by itself unless its operator switches a ban policy on (`-ban-policy`, off by default). Under a policy it proposes a ban to reviewers, or makes a temporary one that a reviewer confirms, extends or lifts; it never bans without an end. Only strong integrity and ledger evidence counts, by default from two independent mechanisms; statistical, behavioural and advisory evidence never does. Reviewer approval, appeals, reversal and an audited admin override: [`docs/enforcement.md`](docs/enforcement.md). Automatic kicks can be enabled only for critical client-integrity evidence, and are off by default. |

---

## Architecture

```
          ┌────────────────────────────── player PC ───────────────────────────────┐
          │  Game process                                                          │
          │  ┌──────────────┐   carthago_sentinel.dll (C ABI)                      │
          │  │  game loop   │──▶ tick() ≤ 20 µs ─┐                                 │
          │  └──────────────┘                    ▼                                 │
          │        carthago-core ── carthago-sched (budgeted worker, ≤ 3 ms/slice) │
          │              │             └─ carthago-scan jobs · carthago-harden     │
          │              │  carthago-attest (TPM device key, AK, quote, boot log)  │
          └──────────────┼─────────────────────────────────────────────────────────┘
                         │  handshake + AEAD heartbeats (findings, telemetry, coverage)
                         ▼
┌──── Carthago Gateway (Go) ───────────────────────────────────────────────────────┐
│  /v1/client   handshake · attestation verify · session tokens · deadlines        │
│  /v1/gs       game-server watch channel ──▶ kicks                                │
│  /v1/ingest   gameplay batches (idempotent on batch_seq)                         │
│        │                                                                         │
│        ▼                                                                         │
│  pipeline (bounded queue) ──▶ analyzer rules ──▶ PostgreSQL + River jobs         │
│         ▲                                               │                        │
│         └──────── optional Valkey (noeviction) ─────────┤  (multi-node hot state │
│                   tickets · limits · ban cache · kicks  │   & kick pub/sub)      │
│  dashboard listener (per-tenant login) ◀────────────────┘                        │
└──────────────────────────────────────────────────────────────────────────────────┘
          ▲  offline token check · watch/kick              ▲  gameplay telemetry
          │                                                │
┌──── game server ─────────────────────────────────────────────────────────────────┐
│  carthago-server: offline Verifier · KickListener · MatchRecorder, GameplayStream│
└──────────────────────────────────────────────────────────────────────────────────┘
```

The client never decides anything about itself: it reports what it observes, and the
gateway turns reports into evidence. The game server is the enforcement point. It admits
players by verifying their token offline and removes them when the gateway sends a kick.

---

## Repository layout

| Path | Component |
| --- | --- |
| `proto/` | Wire protocol (package `carthago.v1`, `carthago/v1/*.proto`), spec in `proto/README.md`, golden vectors in `proto/testvectors/` |
| `client/crates/carthago-sentinel` | Carthago Sentinel: the game-facing `carthago_sentinel.dll` with a C ABI; header `sdk/native/include/carthago_sentinel.h` |
| `client/crates/carthago-core` | SDK runtime: device identity, gateway session, scan scheduling, heartbeats |
| `client/crates/carthago-sched` | Budgeted scan scheduler (token bucket, slice caps, job quarantine) |
| `client/crates/carthago-attest` | TPM device key, AK enrollment, EK chain NV read, quote and boot-log fetch via the Platform Crypto Provider |
| `client/crates/carthago-proto`, `carthago-crypto` | Generated messages; handshake, AEAD and token crypto |
| `client/crates/carthago-net` | rustls TLS 1.3 transport with SPKI pinning |
| `client/crates/carthago-server` | Game-server SDK: offline verification, admission, kick listener, gameplay stream |
| `client/crates/carthago-gameserver` | The game-server SDK behind a C ABI (`carthago_gameserver`); header `sdk/native/include/carthago_gameserver.h`, C++ wrapper `carthago_gameserver.hpp` |
| `client/crates/carthago-testgw` | A gateway for tests: the real handshake, tokens and game-server channels in process, with switches to drop, refuse, ban and kick |
| `client/tests/abi-check` | Compiles the C headers and compares them with the Rust source |
| `client/crates/carthago-scan` | Phase 1 client integrity scans as budgeted jobs |
| `client/crates/carthago-harden` | Mitigation-policy profiles applied at SDK init |
| `client/examples/gs-stub` | Game-server stub: `serve`, `verify`, `simulate` |
| `client/examples/sample-game` | Sample game: a small C program on the SDK's C header, built by cargo, with `sample-marker`, a harmless library it loads to stand in for a known cheat file |
| `client/cs16/` | Test kit for a game without source (Counter-Strike 1.6): `companion` (launcher that watches the game from outside, read-only), `plugin` (AMX Mod X server plugin), `bridge` (plugin stream to gameplay batches), `fakegame` (stand-in process for tests) |
| `client/spikes/` | Phase 0 measurement harnesses (scheduler, attestation) |
| `backend/cmd/carthago-gateway` | Carthago Gateway: the gateway, analysis pipeline and dashboard in one binary |
| `backend/internal/gateway` | Handshake, attestation glue, TLS, sessions, heartbeats, `/v1/gs`, `/v1/ingest` |
| `backend/internal/attest` | Attestation verification on `google/go-attestation`; EK chain verification against the bundled vendor roots in `attest/ekroots` |
| `backend/internal/analyzer` | Pure detection rules (no I/O); every threshold lives here |
| `backend/internal/pipeline` | Bounded queue from gateway to analyzer and evidence store |
| `backend/internal/oracle` | Carthago Oracle: behaviour model, bundle, scoring engine; `analyst` (case file, verdict checks, providers), `runtime` (local model life cycle), `train` (synthetic trainer), `tune` (label export) |
| `backend/cmd/carthago-oracle` | Oracle tool: `train`, `eval`, `curve`, `bench`, `export`, `info`, `set` |
| `backend/internal/store` | Store interface; PostgreSQL (`pgx/v5` + `pgxpool`) and in-memory |
| `backend/internal/hotstate` | Optional shared multi-node hot state on Valkey (`noeviction`): single-use tickets, login limits, handshake rate/concurrency gates, hourly ban caps, standing-ban cache, and cross-node kick Pub/Sub |
| `backend/internal/jobs` | Durable transactional background jobs on PostgreSQL via River (`river` + `riverpgxv5`): Oracle reviews/retries, delayed/shadow ban enforcement, ban webhooks, and periodic retention/hygiene pruning |
| `backend/internal/dashboard` | Studio dashboard (server-rendered; one script, for the match replay) |
| `backend/internal/toxicity` | Behaviour rules on game-server events, advisory only (`docs/toxicity.md`) |
| `backend/internal/reports` | Player reports from the game server: validation, limits, reporter weight (`docs/player-reports.md`) |
| `backend/internal/review` | Community review: cases, signed review links, assignment, weighted verdicts, reviewer standing and badges, and the player-facing review page (`docs/community-review.md`) |
| `backend/internal/outline` | Map outlines for the replay: validation of wall lines and pictures, shots across a wall line (`docs/match-replay.md`) |
| `backend/internal/replay` | Top-down recording of a match from the positions a game server sends (`docs/match-replay.md`) |
| `backend/cmd/carthago-sim` | Simulated clients sending synthetic telemetry (demo, tests) |
| `backend/cmd/carthago-demo` | Buyer demo: one command that plays the whole story against a real gateway, with no game |
| `backend/cmd/carthago-shadow-sim` | Simulated matchmaker over the shadow pool, with a gateway of its own (`docs/shadow-pool.md`) |
| `backend/internal/attest/driverlist.go` | Windows' signed list of loaded kernel drivers: verified per session, review signals, and the unattested pool (`docs/driver-list.md`) |
| `sdk/native/sample` | Minimal C++ game using the SDK (CMake, Windows) |
| `sdk/native/examples` | A game client in C99 and a dedicated server in C++11, portable (CMake) |
| `sdk/unity/com.carthago.watchdog` | Unity package: C# bindings for both SDKs and a client component (run under Mono, not in Unity) |
| `sdk/unreal/CarthagoWatchdog` | Unreal Engine plugin: client and dedicated-server subsystems (not compiled) |
| `tools/` | `carthago-e2e.sh` (Linux), `carthago-e2e.ps1` and `carthago-tpm-spike.ps1` (Windows), `carthago-update-ek-roots.sh`, `carthago-subset-fonts.sh`, `carthago-cs16.ps1` (Windows) and `carthago-cs16-check.sh` (Linux) for the Counter-Strike 1.6 kit |

---

## Quick start

### Prerequisites

- **Go 1.27+**, **Rust stable**, **PostgreSQL 16+**, and **Valkey 8+** (optional for single-node gateways, required for multi-node shared hot state and Valkey integration tests; `docker-compose.yml` provides both PostgreSQL 16 and Valkey 8 with `--maxmemory-policy noeviction`).
- **Windows** client builds: MSVC toolchain, CMake for the C++ sample, and a TPM 2.0 for
  attested trust levels (the SDK falls back to a software key without one).
- **Linux** works for the backend, the game-server SDK, the SDK's session and reconnect code
  (without scans or a TPM) and the e2e checks.

### Build and test

```bash
docker compose up -d                                # starts PostgreSQL 16 (:5432) and Valkey 8 noeviction (:6379)
export CARTHAGO_DATABASE_URL="postgres://carthago:carthago@127.0.0.1:5432/carthago?sslmode=disable"
export CARTHAGO_TEST_VALKEY_URL="valkey://127.0.0.1:6379/0"
cd backend && go test ./... && go build -o bin/carthago-gateway ./cmd/carthago-gateway
cd client  && cargo build --workspace          # on Windows: the full workspace
cd client  && cargo test --workspace --exclude sched-spike --exclude carthago-attest \
                --exclude attest-spike   # on Linux
cd client  && cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu   # type-check the Windows code from Linux
```

### Run the gateway and the dashboard

```bash
docker compose up -d
cd backend
CARTHAGO_DATABASE_URL="postgres://carthago:carthago@127.0.0.1:5432/carthago?sslmode=disable" \
  CARTHAGO_VALKEY_URL="valkey://127.0.0.1:6379/0" \
  go run ./cmd/carthago-gateway -data gateway-data
#   client and game-server endpoints   ws://127.0.0.1:8750   (/v1/client, /v1/gs, /v1/ingest; loopback only)
#   dashboard                           http://127.0.0.1:8751
#   demo login (this PC only)           studio "demo", key "demo-dashboard-key"
# Omit CARTHAGO_VALKEY_URL to run in single-node PostgreSQL-only mode.
```

#### Dashboard accounts

The demo login above is for trying the dashboard on the PC that runs the gateway. It works
only on a loopback listener, only for requests from that PC, and only while the studio has
no user account. Pages show a "Demo login" mark while it is in use.

Create the first admin of a studio from the gateway command line (the gateway can keep
running):

```bash
go run ./cmd/carthago-gateway dashboard-user add-admin -data gateway-data -tenant demo -name ala
```

It prints a one-time link (valid 24 hours). Open it in a browser, choose a password of at
least 12 characters, and sign in. From then on the demo key no longer signs in to that
studio. The admin invites further users under **Users**: each invite is a one-time link
(72 hours) that the admin passes on; there is no email service. Roles are admin (manages
users and sign-in rules, reads the audit log), reviewer and read-only. Under **Account**
every user can change their password, set up two-factor sign-in with an authenticator app
(the QR code is drawn by the dashboard itself), and sign out their other browsers; an admin
can require two-factor sign-in for the whole studio.

Other `dashboard-user` commands: `list -tenant ID`, `reset-password -tenant ID -name NAME`
(prints a one-time link), `reset-two-factor -tenant ID -name NAME` (for a lost phone when no
admin can do it in the dashboard), and `add-admin ... -password-stdin` for scripted
installs. How access is protected, and what is not covered yet:
[`docs/dashboard-security.md`](docs/dashboard-security.md).

To let the gateway check a client's own SDK code, register the SDK file a studio ships:
`carthago-gateway sdk add -tenant ID -file carthago_sentinel.dll -name "1.4.2"` (also `sdk list`
and `sdk remove`). With no build registered the code challenges are not asked and nothing
is flagged.

Useful flags: `-tenant-keys file` (preferred outside a loopback demo: one `id=server-key`
per line, mode `0600`, `#` comments; a studio may appear more than once while replacing a
key), `CARTHAGO_TENANT_KEYS` (`id=server-key` entries separated by commas or whitespace),
`-tenant id=server-key` (kept for a loopback demo; warned about on any other listener because
the key shows in the host's process list), `-dashboard-key id=demo-key` (repeatable; the
dashboard key is the demo login described above),
`-store memory`, `-auto-kick` (critical integrity evidence only),
`-scan-challenge-every 1m` (how often a client is asked to prove its scanner runs; 0 never),
`-reattest-every 5m` and `-attest-max-age 15m` (renewal of a TPM session's attestation; 0
switches each off),
`-client-notices` (tell a
client when its session is flagged, see [Enforcement notice](#enforcement-notice); off by
default), `-client-notices-strict` (also send the notices that are held back because an
honest, modified game build produces the same evidence),
`-test-notice-after 30s` (send every new session a notice labelled as a test),
`-map-pins file` (trusted map geometries as `map_id sha256` lines; other geometry for a listed
map is refused and that match is not scored for information leaks; `-map-pins-required` also
refuses unlisted maps), `-leak-alert` (opt-in: a strong information-leak score in two separate
windows of one match becomes `information_leak_live` evidence during the match and, with
`-client-notices`, a notice),
`-dashboard-listen ""` (disables the dashboard), `-dashboard-tls-cert` / `-dashboard-tls-key`
(the dashboard serves HTTPS itself), `-dashboard-secure-cookie` (behind a TLS-terminating
proxy), `-dashboard-trusted-proxy` (the proxy's address, so sign-in limits and the audit log
see the real client), `-dashboard-session-ttl` / `-dashboard-idle-timeout` (12 h / 30 min),
`-dashboard-reauth-window 15m` (a dashboard user who changes something is asked for the
password again when it was last typed longer ago than this), `-dashboard-max-sessions 5`
(browsers one account can be signed in on; one more sign-in ends the one idle longest),
`-dashboard-audit-journal DIR` (the copy of the dashboard audit log kept outside the
database; `audit-journal` in the data directory by default, `off` keeps none),
`-dashboard-audit-retention 8760h` (remove audit entries older than this from the database
once they are in the journal; 0, the default, keeps them all),
`-hb-interval` / `-hb-timeout`, `-max-handshakes` / `-max-handshakes-per-ip` (raise the
per-address limit behind a proxy or load balancer, where every player shares one address),
and `-dashboard-host` (the host names the dashboard answers to). For `wss://`, pass `-tls-cert` / `-tls-key` or
`-tls-dev-cert` (a self-signed certificate kept in `-data`), plus `-tls-backup-pin` for the next
key. The pins are published in `public-keys.json` as `tls_spki_sha256`; the gateway refuses
plaintext on non-loopback addresses, and it does not start there with the demo keys, with a
`-dashboard-key`, or with a dashboard that is served in plain HTTP (it needs
`-dashboard-tls-cert` and `-dashboard-tls-key`, or `-dashboard-secure-cookie` behind a proxy). `-ek-roots-dir` adds extra EK
root CAs (for example a development swtpm CA); a TPM certified by such a root reaches trust 2
and 3 exactly like one certified by a manufacturer, so keep test roots off production gateways.

Running it as a service has its own flags and commands, described in
[`docs/operations.md`](docs/operations.md): `-ops-listen` and `-ops-token` (metrics and
health on a second listener, off by default), `-log-format json`, `-shutdown-timeout`,
`-restart-grace` (how long a session that was live at a restart has to sign in again),
`-analysis-queue`, `-retention-days` (off by default), `-reports-per-hour`, and the
subcommands `carthago-gateway backup`, `prune` and `dashboard-audit verify`. A rule can run
flag-only with `-trial-rules` and be taken off trial with `-promote-rules`
([`docs/detection-validation.md`](docs/detection-validation.md)). What a deployment still
needs, and what has and has not been tested, is in
[`docs/PRODUCTION-READINESS.md`](docs/PRODUCTION-READINESS.md).

To fill the dashboard with synthetic traffic:

```bash
cd backend && go run ./cmd/carthago-sim -keys gateway-data/public-keys.json -sessions-out /tmp/sessions.txt &
cd client  && cargo run -p gs-stub -- simulate --sessions /tmp/sessions.txt \
                 --anomaly 2=snap+headshot --anomaly 6=fast --anomaly 7=cmdrate
```

### End-to-end checks

**Linux** (synthetic traffic through the gateway, pipeline and dashboard; about 80 s). It also
replays two 30-minute telemetry v2 matches (a shooter and an extraction raid) and checks that
the information-leak rule flags the informed players and stays quiet on legit, pre-firing,
sound-reacting and team-call players. Both matches carry decoys. The script checks that the
decoy rule flags the shooter's informed player, that no honest player gets evidence of any rule,
and that nothing kicks:

```bash
tools/carthago-e2e.sh
```

**Linux, the native SDKs** (the release libraries as a studio gets them; the C and C++
examples and the C# bindings against the gateway; a gateway restart with the client's session
restored and the server refusing new players meanwhile; a kick; about 40 s):

```bash
tools/carthago-sdk-check.sh
```

**Windows** (the real SDK in a C++ sample, the game-server stub, token tampering and expiry,
and a heartbeat-deadline kick):

```powershell
powershell -ExecutionPolicy Bypass -File tools\carthago-e2e.ps1          # TPM path (trust 2/3 on an attestable PC)
powershell -ExecutionPolicy Bypass -File tools\carthago-e2e.ps1 -NoTpm   # software device key (trust 0)
powershell -ExecutionPolicy Bypass -File tools\carthago-e2e.ps1 -Plaintext   # ws:// on loopback instead of pinned TLS
```

### Buyer demo and sample game

**Any PC, no game** (`backend/cmd/carthago-demo`): starts a gateway with a demo studio and
plays one story through the real client protocol, server API, rules, bans and dashboard:
honest players, a match analysed on the server, temporary bans on strong evidence (the demo
switches the ban policy on, which a gateway does not do by itself), a known
cheat file matched by hash, a money exploit caught by the ledger, a player held in the shadow
pool, the Oracle putting the players outside the studio's normal play first, behaviour
findings, player reports, and players reviewing a suspicious match. It prints a short
narration, the dashboard address and login, a review link to open as a player, and one
`RESULT:` line. Everything in it is
synthetic telemetry from simulated clients; `-exit` stops it after the story.

```bash
cd backend && go run ./cmd/carthago-demo
```

**Windows, the real SDK** (`client/examples/sample-game`): a small C program that uses the SDK
through `carthago_sentinel.h` only. The script builds it with cargo, starts a gateway, and
runs it three times: an honest player (trust level from the TPM handshake, Windows' signed
driver list as the gateway read it), the game loading a harmless marker library whose hash
is on the list of known cheat files (a temporary ban, because the script starts the gateway
with `-ban-policy=enforce -ban-min-tier=strong`; banned screen with the reference), and
the banned player again (refused at sign-in). `tools/carthago-sample-check.sh` runs the same
under Wine, where there is no TPM and no driver list.

```powershell
powershell -ExecutionPolicy Bypass -File tools\carthago-sample.ps1
```

### A real game without source: Counter-Strike 1.6

The SDK is meant to be built into a game. For a game that cannot be rebuilt, `client/cs16`
shows the two halves separately, on the owner's own PC and own game server:

```powershell
powershell -ExecutionPolicy Bypass -File tools\carthago-cs16.ps1             # find the game on E:\, build, install the plugin, run
powershell -ExecutionPolicy Bypass -File tools\carthago-cs16.ps1 -NoPlugin   # companion and dashboard only; the game folder is not touched
powershell -ExecutionPolicy Bypass -File tools\carthago-cs16.ps1 -TestAlert  # preview of the alert screen; nothing else is started
powershell -ExecutionPolicy Bypass -File tools\carthago-cs16.ps1 -Uninstall  # restore the game folder
```

- **Companion** (`carthago-cs16.exe`, 64-bit): does the normal handshake (TPM attestation,
  pinned TLS), starts the game program as an ordinary child process, keeps only query, read
  and wait access to it, and heartbeats until it exits. The game program is `hl.exe` or, in
  builds that have none (WaRzOnE), `cstrike.exe`; `-GameExe` names another. If the started
  program is a launcher, the companion finds the process in the same folder that has the
  engine loaded (`hw.dll`, `sw.dll` or `filesystem_stdio.dll`) and watches that one, with
  the same read-only access; `crashpad_handler.exe`, `hltv.exe`, servers and installers are
  never taken for the game. It runs `carthago_scan::external` on the
  usual budgeted scheduler: loader module list with each file's Authenticode state, a summary
  of executable memory with no backing image, debugger attachment, other processes' handles
  to the game, overlay windows, vulnerable drivers. That much is context for a reviewer,
  except a debugger attached to the game process, which is integrity evidence.
- **Changes in the started game**: such a build has no manifest (it ships its own unsigned
  and modified files), so the companion goes by time. It takes a picture once the game has
  finished starting (20 s after the engine is loaded and no new module for 5 s;
  `-BaselineSecs`) and keeps a record of the first start of each game folder in the scratch
  folder (`-ResetStartProfile` records it anew). Against those it reports, still through
  the read-only handle: a module that arrives later or was not there at the first start; a
  library named like a Windows system library that is loaded from elsewhere and is not a
  copy of it (`opengl32.dll` and the other names a GoldSrc game loads by search order); an
  executable allocation that begins with a PE header (an image mapped by hand); code of
  `opengl32.dll`, `hw.dll`, `sw.dll` and `client.dll` that differs from the copy taken at
  the picture, with the module a written jump leads to; and, for each program with a
  handle to the game, where its file lies and whether it is signed. The gateway turns
  these into integrity evidence when they are changes: an unsigned replacement of a
  renderer or system library, an unsigned module from outside the game folder, a mapped
  image, rewritten code, an unsigned program from outside the game folder with a handle
  that can write, a memory editor, and an unsigned program that reads the game and draws a
  transparent window over it. A valid signature always excuses a file; a name never does.
- **Alert**: when the gateway flags the session (an [enforcement notice](#enforcement-notice)),
  the companion shows a full-screen, topmost, red "CHEATER DETECTED" screen with the player,
  a one-line reason and the session id. It is a window of the companion process; nothing is
  drawn in or sent to the game. Esc, a click or a timer closes it. By default that is all:
  the game keeps running. With `-EndMatchOnDetect` the companion also asks the game it
  started to close (as the window's close button does) and, if it has not closed after five
  seconds, ends that process; it never ends a process it did not start, and the server never
  kicks. `-TestAlert` shows the screen as a preview, and `-TestAlertAfter 60` has the gateway
  send a notice labelled as a test over the running game. In the kit a real alert is
  raised by a debugger attached to the game; by the changes listed above, under the
  category "game integrity" or, for the renderer and for a reading overlay, "visibility";
  and, with the plugin, by the local player's own aim tripping `angle_snap` together with
  `headshot_rate` or `time_to_damage`, or, with `-AlertOnWallhackScore` only, by a strong
  and repeated information-leak score. What the build has shown since its first recorded
  start, changed or new files of the game folder, read-only handles, engine code rewritten
  while server add-ons are loaded, and jumps into files of the game folder do not raise
  it: the result names each as "no alert by default", and `-AlertOnIntegrity` raises the
  alert for them too.
- **What a companion cannot see**: thread start addresses, function pointers in the game's
  data (engine and client function tables, which many GoldSrc cheats hook instead of code),
  the mitigation profile and the game's own clocks. Code that was already rewritten when
  the picture was taken is part of the picture. Executable private memory without a PE
  header cannot be judged per region, because script JITs and graphics drivers look the
  same as foreign code. A file inside the game folder looks like the game's own unless it
  shadows a system library. Programs that run elevated, or in the kernel, cannot be seen
  holding the game open by a companion that is not elevated.
- **Match data**: `carthago_cs16.amxx` (AMX Mod X 1.8+, fakemeta and sockets only, read-only
  hooks) reports view angles, positions, user commands, shots, hits and engine line-of-sight
  traces for every player and bot over loopback UDP; `carthago-cs16-bridge` turns that into
  `GameplayBatch` v1 and v2, marks bots (`MatchPlayer.bot`: analysed and shown, never counted
  toward risk) and binds the local human's slot to the companion's verified session.
- **Unknown game builds**: the plugin hooks nothing while it loads, switches its parts on one
  per second after the map is up, writes a line before and after each (`addons\amxmodx\logs\
  carthago_cs16.log`) and stays off with a log line when a module or native is missing. It is
  built in four stages (loaded only; positions; user commands and line of sight; shots and
  hits). `tools\carthago-cs16.ps1 -Diagnose` runs them one after the other on a map, each
  closing the game by itself, names the step a failing stage stopped at, copies the plugin,
  AMX Mod X, console and crash-dump information into the run's log folder, and leaves the
  highest working stage installed. Where the game ships `amxxpc.exe`, the script builds the
  plugin with it, so the build matches the AMX Mod X that loads it.
- **Information-leak scoring**: the bridge reads the map being played from the game's maps
  folders (`--maps`; GoldSrc BSP version 30) and sends the world's solid space with the
  first batch: the planes and the solid/empty tree of the point hull, nothing else. The
  gateway traces sight through that tree, from the eyes to the other player's head, chest
  and knees, in the middle and at both sides of the body, so a part showing round a corner
  counts as seen.
  Doors, breakable walls, water and glass are see-through, which errs towards "the player
  could see it". Sounds go by the distances the game plays them to (footsteps of a runner
  and a hit player to 1,250 units, rifles to 2,500, AWP-class to 3,600; walking and
  crouching are silent), and the engine's own line-of-sight traces from the plugin count as
  well. A team with a dead human player is credited with every living enemy's position,
  because the dead watch and talk; so a person among bots is scored fully, and a team of
  people mostly while all of it is alive. The match runs as `GAME_MODE_ROUND_SHOOTER`,
  where routes are shown but not scored: rounds start from known spawns, so walking towards hidden enemies
  is what honest players do. The gateway does not take the geometry on trust: the script
  records each map's geometry hash the first time it sees the file (`-map-pins`, kept in
  the scratch folder, `-ResetMapPins` records anew), the gateway refuses other geometry
  for a recorded map, and it withholds all scores when more than 2 % of the players'
  positions lie inside the map's walls, which is what a wrong map file looks like. The
  score is evidence for review at the end of a match (`information_leak`) and tells the
  player nothing. `-AlertOnWallhackScore` (gateway `-leak-alert`) is an opt-in for a test on
  one's own server: two four-minute windows of one match, each strong on its own, raise
  `information_leak_live` and the alert. Thresholds come from synthetic Counter-Strike
  matches run through the real bridge (`carthago-sim -cs-calibrate N -bridge
  path/to/carthago-cs16-bridge`), not from real ones.

Nothing is injected into the game and no game binary is replaced or patched. The script
changes only config files and adds the plugin, backs up what it changes under
`<game>\carthago-cs16-backup`, and `-Uninstall` restores it. `tools/carthago-cs16-check.sh`
runs the whole path on Linux against a stand-in process under Wine.

---

## SDK integration

`docs/integration.md` is the contract: session initialisation, binding a token to the
account, admission and what to do while the gateway is unreachable, kick delivery,
reconnect, match telemetry, version compatibility, and what was verified where.

### Game client (C ABI)

Link the import library `carthago_sentinel.dll.lib`, ship `carthago_sentinel.dll` next to the
game, and call four functions. Every C symbol uses the `carthago_` / `CARTHAGO_` prefix.
`sdk/native/examples/client.c` is the whole of it in C99.

```cpp
#include "carthago_sentinel.h"

CarthagoConfig cfg{};
cfg.abi_version = CARTHAGO_ABI_VERSION;
cfg.struct_size = sizeof(CarthagoConfig);
cfg.tenant_id = "your-studio";
cfg.build_id = "1.4.2";
cfg.gateway_url = "wss://gateway.example.com/v1/client";
cfg.server_identity_key_hex = kGatewayIdentityKey;   // from public-keys.json, pinned in the build
cfg.tls_pins_hex = kGatewayTlsPins;                  // tls_spki_sha256 from public-keys.json, comma-separated
cfg.flags = 0;                                       // or CARTHAGO_FLAG_STRICT_MITIGATIONS, ...
cfg.reconnect_max_attempts = 8;                      // restore a lost session by itself; 0 = the game does it
carthago_init(&cfg);                                 // returns at once, work happens off the main thread

carthago_set_kick_callback(on_kick, nullptr);
carthago_set_session_callback(on_session_event, nullptr); // reconnecting, restored, lost, trust changed
carthago_set_notice_callback(on_notice, nullptr);    // the gateway flagged this session: draw your own screen

// after your login backend or game server vouches for the signed-in account and issues a
// single-use player ticket (optionally bound to carthago_get_device_id):
carthago_begin_session_with_ticket(player_id_hmac, player_ticket, on_session_ready, nullptr); // async; you get trust level + flags

// every frame, on the game thread:
carthago_tick();                                     // never blocks, does not allocate
carthago_set_activity(CARTHAGO_IN_MATCH);            // scans slow down in matches, catch up in menus

// when joining a server, and again whenever a session was restored: hand the token to your game server
carthago_get_session_token(buf, &len);
```

If the connection to the gateway is lost, the SDK opens a new session for the same player by
itself when `reconnect_max_attempts` is set (waits of 1 s doubling to 30 s, each spread over
0.5 to 1.5 times its length). The restored session has a new token: the game sends it to the
game server, which admits again. With 0, the state becomes `CARTHAGO_STATE_DISCONNECTED` and
the game calls `carthago_begin_session` again. A kick or a ban is never followed by an
attempt. `CarthagoStatus.trust_level` is the session's level now: it follows the token the
gateway renews. Callbacks run on the SDK's thread and may call any SDK function, including
`carthago_shutdown`; a game can also poll `carthago_get_status` and use none.

### Game server (C ABI, C++, Rust)

A dedicated server in C or C++ uses `carthago_gameserver` (`carthago_gameserver.h`, or the
header-only C++11 wrapper `carthago_gameserver.hpp`); `sdk/native/examples/gameserver.cpp` is
the whole of it:

```cpp
#include "carthago_gameserver.hpp"

CarthagoGsConfig cfg = carthago::GameServer::config();
cfg.tenant = "your-studio";
cfg.public_keys_json = keys_json;                  // the gateway's public-keys.json
cfg.gateway_url = "wss://gateway.example.com/v1/gs";
cfg.ingest_url = "wss://gateway.example.com/v1/ingest";
cfg.server_key = server_key;                       // never in a client build
cfg.tls_pins = kGatewayTlsPins;
cfg.fail_closed_after_ms = 0;                      // or a grace period, see below
carthago::GameServer server;
server.open(cfg);

// when a player authenticates with your backend or server: issue a short-lived, single-use
// player ticket (default 5 min, max 15 min) and return it to the client for its handshake
char ticket[1025];
size_t ticket_len = sizeof ticket;
server.issue_ticket(account_hash, client_device_id_or_null, 0, ticket, &ticket_len);

// when the player joins a match: the token it sent, and the account the connection authenticated as
carthago::Admission a = server.admit(token, account_hash);   // offline; refuses another account's token or an unbound session
if (!a.ok()) refuse(a.reason());                             // "wrong_player", "expired", "gateway_unreachable", ...

// every server frame
CarthagoGsEvent e;
while (server.poll(e))
    if (e.kind == CARTHAGO_GS_EVENT_KICK) disconnect(e.session_id, e.text);
```

The same in Rust with `carthago-server`:

```rust
let issuer = TicketIssuer::from_server_key("your-studio", SERVER_KEY);
let ticket = issuer.issue(&account_hash, client_device_id.as_deref(), 0)?; // hand to client for handshake
let verifier = Verifier::new(PublicKeys::load("public-keys.json")?.token_keys, "your-studio").with_min_trust(2);
let admission = Admission::new(verifier);              // .fail_closed_after(Duration::from_secs(10))
let pins = carthago_net::parse_pins(GATEWAY_TLS_PINS)?;  // tls_spki_sha256 from public-keys.json
let (kicks, events) = KickListener::start("wss://gateway.example.com/v1/gs", SERVER_KEY, &pins);
let claims = admission.admit(&kicks, &token, &account_hash)?; // verifies, binds to the account, watches the session
// events yields GsEvent::Kick { session_id, reason, .. }
```

Tokens are verified offline, so by default a server keeps admitting players while its channel
to the gateway is down, and receives no kicks during that time. A server that would rather
refuse new players then sets a grace period (`fail_closed_after_ms`,
`Admission::fail_closed_after`, `gs-stub --fail-closed-after`): past it, admission answers
`gateway_unreachable`. Players already in the match are not touched either way, and kicks
decided meanwhile arrive when the channel is back.

For the behavioural rules, record what the server knows (view angles, shots, visibility
changes, command counts, trigger timestamps) with `carthago_gs_match_*` or, in Rust,
`MatchRecorder` and `GameplayStream`. Flushing never blocks the tick. Positions, sounds, map
geometry and decoys (telemetry v2) are in the Rust API only so far.

### Unity and Unreal

- **Unity** (`sdk/unity/com.carthago.watchdog`): C# bindings for the client and the
  game-server SDK and a `CarthagoBehaviour` component. The bindings pass
  `tools/carthago-sdk-check.sh` under Mono against a real gateway; they have not been run in
  the Unity editor or an IL2CPP build, and the component has only been type-checked.
- **Unreal Engine** (`sdk/unreal/CarthagoWatchdog`): a plugin with a client subsystem and a
  dedicated-server subsystem (`AdmitPlayer` for `PreLogin`, kick and trust delegates, match
  telemetry). It has not been compiled: no engine was available. The C++ wrapper under it is
  tested.
- A Go server wrapper for the token check and kick channel. *Coming.*

### Enforcement notice

A gateway started with `-client-notices` tells a client when its session is flagged, so the
game can show its own screen. The notice is a small message on the session channel, signed
with the gateway's identity key: session id, time, a category (game integrity, debugger, time
manipulation, aim assistance, visibility, or test) and a severity. It never carries rule names, thresholds
or measurements. The SDK checks the signature and the session id and hands it to
`carthago_set_notice_callback` (or `carthago_poll_notice`; `Runtime::set_notice_callback` and
`poll_notice` in Rust). A notice informs: it does not end the session, and kicking stays a
separate switch (`-auto-kick`).

Only evidence that stands on its own raises one, at most once per session and category:

- patched game code, a hooked API, an image mapped outside the loader list;
- a debugger attached to the game process itself;
- the game's clocks disagreeing with each other;
- `angle_snap` together with `headshot_rate` or `time_to_damage` for the same player in the
  same match, when that slot is bound to a verified session;
- from a companion beside a game without the SDK: a change against the started game or
  against its first recorded start (replaced renderer or system library, unsigned module
  from outside the game folder, image mapped by hand, rewritten renderer, engine or client
  code, unsigned program with a write handle, memory editor, reading overlay). Renderer
  findings and the reading overlay use the visibility category.

Evidence that an honest, modified game build produces too is held back and logged as
`notice withheld`; `-client-notices-strict` sends it.

`information_leak_live` raises one (visibility category) only on a gateway started with
`-leak-alert`, which is meant for a test on one's own server: it is a behaviour score.

Rules that flag a player for review never raise one, alone or together: `information_leak`,
`decoy_reaction`, command rate and input timing, unsigned files as such, overlays as such,
handles of signed programs, vulnerable drivers, a kernel debugger setting, executable memory
without a PE header seen from outside, and scanner health. The lists are in
`backend/internal/pipeline/notice.go` and `backend/internal/analyzer/companion.go`.

---

## Carthago Oracle

Carthago Oracle is the gateway's own AI detection engine. It runs on the gateway host only;
nothing of it is in the client.

- A **behaviour model** scores every session from the pipeline's numbers (aim, reaction and
  input statistics, information-leak and decoy scores, integrity evidence, trust level).
- An **analyst**, a small open-weights language model that the gateway runs locally through
  llama.cpp, reads a pseudonymised case file for each flagged session after it has ended and
  writes a structured opinion that cites stored evidence.
- **Reviewer labels** on the dashboard (confirmed cheat, cleared, unsure) collect the ground
  truth to tune both on.

The Oracle is advisory: it never kicks, bans or talks to a client. The model, thresholds and
prompts live in a bundle on the gateway that the dashboard never serves.

```bash
cd backend && go run ./cmd/carthago-oracle train -seed <your number> -out ../oracle-bundle
tools/carthago-oracle-fetch.sh            # optional: the analyst's runtime and model, outside the repository
cd backend && go run ./cmd/carthago-gateway -oracle-dir ../oracle-bundle
tools/carthago-oracle-check.sh            # end-to-end check with synthetic traffic
```

With the Counter-Strike 1.6 kit the Oracle comes with one command. `-Oracle` trains a bundle
and downloads the analyst's model on first use (about 8 minutes and 1.2 GB, once, to
`%LOCALAPPDATA%\Carthago`); after that the script starts the gateway with the Oracle whenever
the bundle exists, and `-NoOracle` leaves it out:

```powershell
powershell -ExecutionPolicy Bypass -File tools\carthago-cs16.ps1 -NoPlugin -Oracle
```

The alert screen of the kit and the Oracle are separate: the alert is raised by the gateway's
rules, and a score, an opinion or a label never raises it. `tools/carthago-cs16-oracle-check.sh`
checks this path on Linux under Wine.

Design, evaluation on synthetic sessions, the threat model and the limits are in
[`docs/oracle.md`](docs/oracle.md).

---

## Performance budgets

Overhead is a product feature. The CPU and slice budgets are enforced by the scheduler at run
time. The others are design targets: the frame-time budget in particular has not been
demonstrated on real hardware yet. Two of the numbers below are held by automated tests: the
game-thread cost (`carthago_tick` and `carthago_set_activity` must not allocate and must stay
within 20 µs at the 99th percentile, with a session open and heartbeating) and the
scheduler's CPU enforcement with synthetic jobs. `docs/integration.md` has the figures
measured on one Linux machine (`carthago_tick`: p50 91 ns, p99 124 to 133 ns) and how. The
scan worker's CPU, the frame time of a real game and memory have not been measured.

| Budget | Target | How it is held |
| --- | --- | --- |
| Game-thread cost | `tick()` ≤ 20 µs p99 | `tick` only drains a lock-free findings queue and updates counters; it never scans |
| Background CPU | ≤ 1% of one core during play | Token-bucket scheduler with per-activity CPU shares (0.8% in a match; more in menus and loading screens); below-normal priority and EcoQoS |
| Scan slice | ≤ 3 ms wall per slice | Each job declares a per-step cap; steps run in small slices (0.5 ms on 2-core machines). A job that overruns 3 times is quarantined and the server sees the lost coverage |
| Frame time | p99 delta ≤ 1% | Most scanning happens outside matches; after a frame hitch, the worker starts no new slices for 100 ms |
| Memory | ≤ 25 MB | Bounded snapshots (for example, a 1 MB cap on the handle snapshot); no unbounded caches |
| Network | ≤ 2 KB/s average | Heartbeats every 15 s, at most 96 findings each; findings are deduplicated at the source |
| Startup | ≤ 50 ms, off the main thread | One 2 ms clock calibration; the TPM work runs on the SDK thread |

Every heartbeat reports scheduler counters, per-job coverage, slices over 3 ms and the CPU
used by the input thread. The dashboard shows each session's background CPU against the 1%
budget. The published benchmark report (PresentMon frame times with the SDK on and off, on a
mid-range PC and a low-end laptop) ships with the pilot release.

---

## Security model

**Trust boundaries.** The client runs on hardware the cheater controls, so it is treated as an
observer that can be lied to, never as an authority.
- Verdicts, thresholds and allowlists live only on the server.
- Kicks are carried out by the game server, never by the client.
- Losing contact is itself a signal: a missed heartbeat deadline kicks the session.
- The session channel proves which session a heartbeat belongs to and that it arrived once
  and in order. It does not prove that what the heartbeat says is what happened on the PC.
  The trust model is written out in
  [`docs/SECURITY-ARCHITECTURE.md`](docs/SECURITY-ARCHITECTURE.md), and the open findings
  in [`docs/SECURITY-AUDIT.md`](docs/SECURITY-AUDIT.md).

**Scanner coverage.** The client reports whether its scanner runs and what each scan job
could and could not look at, numbers its heartbeats, and echoes the gateway's clock. The
gateway also sends scan challenges: run this scan now, or answer with a keyed digest of
this range of the SDK's own code, each bound to a fresh nonce and a deadline. A session's
page shows the resulting coverage (full, degraded, none, unknown). All of it raises the
cost of switching the scanner off and makes it visible; a cheat running with the game's
privilege can still defeat it. A scanner that cannot run is missing coverage, not proof of
cheating, and none of these signals counts toward a ban.

**Identity.**
- Each install holds a device key: TPM-resident where possible, software otherwise.
- The handshake proves possession of that key over a transcript signed by the pinned
  gateway identity.
- Trust levels 2 and 3 require the EK certificate to match the TPM and to chain to a bundled
  TPM vendor root (or a root the operator added with `-ek-roots-dir`), checked in the same
  handshake; an invalid or expired chain caps the session at trust 1.
- TPM evidence raises the session's trust level. Studios gate ranked queues on the trust
  level carried in the token.
- The attestation is renewed during the session: every five minutes the device key signs a
  fresh nonce from the gateway (`-reattest-every`), and a session whose key has not answered
  for fifteen (`-attest-max-age`) drops to level 1 in a new token, on the dashboard and on
  the game-server channel. The token says when the key last answered (`attested_at`).
- No trust level says that a player is not cheating. Level 3 says how the PC booted and
  that a TPM-held key answered recently, and the answer can be relayed from another PC.
  What each level does and does not establish:
  [`docs/SECURITY-ARCHITECTURE.md`](docs/SECURITY-ARCHITECTURE.md).

**Transport.** rustls TLS 1.3 only, with SPKI pinning in place of hostname and CA checks;
`wss://` requires at least one pin, and plain `ws://` is allowed only to loopback.

**Sessions.**
- Session tokens are PASETO v4 (Ed25519), short-lived and renewed through heartbeats.
- Game servers verify tokens offline against published key IDs, and check that the token
  was issued to the account they authenticated (`verify_for_player`).
- All client↔gateway traffic after the handshake is AEAD-sealed with direction-separated
  keys and strict sequence numbers, so a replayed or reordered frame is a protocol violation
  and kicks the session.

**Tenancy.**
- Game servers authenticate with a per-tenant server key, and their gameplay can only link
  to sessions of the same tenant.
- Dashboard accounts belong to one tenant. A sign-in is a random session id in an
  `HttpOnly`, `SameSite=Strict` cookie (`Secure` and `__Host-` over HTTPS); the session
  itself is kept by the gateway, which stores only a hash of the id, so it can be revoked.
  The tenant and the role are read from the account on every request, and every query is
  scoped to that tenant.
- Passwords are stored as argon2id hashes. Two-factor sign-in is TOTP (RFC 6238) with
  one-time recovery codes; the authenticator secret is stored encrypted with a key kept in
  a file next to the database, the recovery codes as keyed hashes.
- Roles are checked on the server for every route, every form that changes something
  carries a CSRF token, and sign-ins, failures and changes are written to an append-only,
  hash-chained audit log that admins can read.
- The dashboard sends a strict `Content-Security-Policy`; its stylesheet, logo and fonts
  are served from the dashboard itself and nothing is loaded from another host. No page
  runs JavaScript except the match replay, which runs one script file of the dashboard's
  own and nothing inline.
- Failed sign-ins are limited per address and per account, with a lockout that doubles, and
  an unknown user gets the same answer as a wrong password.

**What user mode can't see, and the answer.** Kernel, DMA and hardware cheats can hide from
an in-process scanner, and this product does not detect them directly. What they do may
show in gameplay, where the server-side rules flag it for a reviewer; a cheat that stays
inside what a good player does is not flagged. On PCs with a TPM, attestation reports the
cheap kernel paths at boot (test signing, kernel debugging, HVCI off); it does not see what
is loaded afterwards.

**False bans.** Statistical, behavioural and advisory evidence is flag-for-review only and
is never counted toward a ban. The overlay and capture-tool allowlist keeps common software
from being flagged; it matches file names only, so it is a false-positive filter, not a
security boundary. Automatic bans are off by default. When the operator switches a policy
on, the gateway proposes a ban or makes a temporary one on strong integrity or ledger
evidence, by default only when two independent mechanisms agree, and a reviewer confirms,
extends or lifts it; a ban without an end is a person's decision on strong evidence, or an
admin's override with a written reason. See [`docs/enforcement.md`](docs/enforcement.md).
No false-positive rate has been measured for the strong rules on real players. Automatic
kicks are opt-in too and limited to critical integrity evidence, which today means two
things: a writable executable region that carries a PE header, and a clock that runs at a
different rate from the kernel's in two consecutive measurement windows. Graphics hooks,
injected input, external handles and vulnerable drivers never kick.

**Privacy.**
- The client reports codes, addresses, sizes and module or process *base names*, never
  memory contents, full paths, screenshots or keystrokes.
- Raw boot logs and EK certificates are not stored. What is kept from attestation: the
  device and attestation public keys, a SHA-256 of the TPM's endorsement key (a stable
  hardware identifier, used to bind the device), the EK chain status and the derived
  boot-state flags.
- Player identifiers are studio-side HMACs of platform IDs.

---

## Roadmap

Phases are defined by scope and exit criteria, not dates.

- **Phase 0: Foundations** (done). Wire protocol with shared golden vectors for Rust and Go;
  gateway handshake with TPM attestation; offline-verifiable tokens; client SDK and C++
  sample; game-server SDK; risk spikes for TPM attestation from user mode and for the
  budgeted scheduler.
- **Phase 1: MVP** (this branch).
  - Client integrity scans on the budgeted scheduler, plus the mitigation-policy profile.
  - Gameplay ingest and the server-side behavioural rules.
  - Evidence store and the studio dashboard.
  - Synthetic end-to-end checks.
  - Pinned TLS 1.3 on the client and game-server transport, and EK certificate chain
    verification against TPM vendor roots (including the Intel PTT On-Die CA chain read from
    the TPM's NV indices).
  - Still to come in this phase:
    - code-range challenges against uploaded build ground truth;
    - Unreal and Unity samples;
    - dashboard ban, appeal and webhook workflow;
    - a performance panel;
    - light client hardening.
- **Phase 2: First paying pilot.**
  - Telemetry v2 and knowledge-aware information-leak (wallhack) scoring (first slice, this
    branch): v2 gameplay ingest with versioned map geometry, the per-team knowledge model,
    the flag-only scorer with per-segment thresholds, dashboard explanations, and v2
    scenarios in `carthago-sim` and `gs-stub`. Still synthetic-only: thresholds must be
    re-calibrated on each pilot game's real matches.
  - Decoys (second slice, this branch): `DecoyTrack` in telemetry v2, the server SDK's
    decoy recorder and `DecoyPlanner`, the flag-only `decoy_reaction` rule with per-segment
    thresholds and a dashboard card, and decoys in `carthago-sim`, `gs-stub` and the e2e
    check. Still to come: better recall in extraction modes, a calibration large enough to
    support the 1e-3 target, and engine-side checks of the rendering and audio rules.
  - Launcher and helper.
  - Signed, streamed detection modules with a kill switch.
  - Per-queue attestation policy.
  - A first flag-only ML model.
  - Ban waves and a device graph.
  - Billing, a privacy package, and the published benchmark report.
- **Phase 3: Depth of detection.** Sequence models on aim trajectories, per-game
  calibration, hardware-aim and colorbot classifiers, ESP behavioural models with replay
  evidence, an external security review.
- **Phase 4: Scale.** An opt-in cross-studio intelligence network, in-house obfuscation, and
  regional expansion.

---

## Development notes

- **Protobuf:** regenerate the Go code with `buf generate` in `proto/` (needs
  `protoc-gen-go`). Run `go run ./cmd/gen-testvectors` in `backend/` to check the golden
  vectors; it must be a no-op.
- **TPM attestation spike** (Windows, normal PowerShell, TPM 2.0):
  `.\tools\carthago-tpm-spike.ps1` (options `-Activation pcp`, `-NoFetchEK`). Exit code 0 means
  every cryptographic check passed; evidence lands in `attest-out\` and `attest-reports\`.
- **Windows build output:** builds put cargo output in `$env:CARGO_TARGET_DIR`. The
  PowerShell scripts default it to a scratch directory.
- **Dashboard fonts:** `tools/carthago-subset-fonts.sh` rebuilds the two font files in
  `backend/internal/dashboard/static/fonts` from the pinned upstream releases (needs
  `fonttools` and `brotli`).

---

## Third-party licences

- **Inter** 4.1, © 2016 The Inter Project Authors, and **JetBrains Mono** 2.304, © 2020 The
  JetBrains Mono Project Authors: both under the SIL Open Font License 1.1. The dashboard
  embeds Latin subsets of each as WOFF2 (23.5 KB and 15.1 KB); the licence texts ship beside
  the files in `backend/internal/dashboard/static/fonts`.
- The Carthago Oracle analyst runs on **llama.cpp** (MIT) and **Qwen2.5-1.5B-Instruct**
  (Apache-2.0, Alibaba Cloud). Neither is in this repository or in a Carthago binary; a script
  fetches them to the gateway host. See [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md).

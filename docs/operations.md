# Running the gateway

What an operator needs to run `carthago-gateway` as a service: how it reports its health,
what it measures, how it stops and starts again, how its data is backed up and how long
it is kept. The measurements behind the capacity figures are in
[`load-testing.md`](load-testing.md).

The store is PostgreSQL (`pgx/v5` + `pgxpool`), with durable background jobs managed by
River (`river` + `riverpgxv5`) in the same database. The data directory (`-data`) holds the
gateway's private keys, `public-keys.json`, optional Oracle bundle, and default audit
journal. Configure the database connection via `CARTHAGO_DATABASE_URL` or
`-database-url-file FILE` (mode `0600` enforced on Unix) so credentials stay off the host's
process list (`-database-url` is accepted for local demos and warns off loopback when it
embeds a password). On loopback listeners without a configured URL, the gateway defaults to
the local development PostgreSQL instance from `docker-compose.yml`
(`postgres://carthago:carthago@127.0.0.1:5432/carthago?sslmode=disable`); off loopback, an
explicit URL is required.

On startup, `store.OpenPostgres` applies Carthago's numbered SQL migrations under a
PostgreSQL advisory lock and runs River's schema migrations (`rivermigrate`) in the same
schema. Durable jobs (Oracle analyst reviews and retries, delayed and shadow-pool ban
enforcement, optional `-ban-webhook-url` notifications, and periodic retention and hygiene
pruning) are inserted transactionally via River `InsertTx` and survive gateway restarts.

### Multi-node shared hot state (Valkey)

Single-node deployments run on PostgreSQL + River alone when Valkey is omitted. To run
multiple `carthago-gateway` instances behind a load balancer, configure a shared Valkey
instance via `CARTHAGO_VALKEY_URL`, `CARTHAGO_VALKEY_URL_FILE`, or `-valkey-url-file FILE`
(mode `0600` enforced on Unix so passwords stay off argv; `-valkey-url` is accepted for
local demos and warns off loopback when it embeds a password).

When Valkey is configured, the gateway automatically moves all five hot-state seams onto
Valkey (`backend/internal/hotstate`):

1. **Single-use player tickets (`SET ... NX PX`)**: a studio-vouched handshake ticket
   redeemed on one node is rejected as `ticket_replayed` on every other node until expiry.
2. **Dashboard sign-in rate limits & lockouts**: account and IP lockouts are shared in real
   time across dashboard instances.
3. **Handshake concurrency & per-IP / per-studio rate limits**: lease-backed sorted sets
   and token buckets bound cluster-wide handshakes and auto-reclaim slots if a node crashes.
4. **Cross-node kick Pub/Sub**: kicking a session or banning a player on node A broadcasts
   over Valkey Pub/Sub so peer nodes terminate matching local sessions via
   `ApplyRemoteKick` (with per-node ID loop prevention and automatic reconnect).
5. **Per-studio hourly ban caps & standing-ban read-through cache**: trailing-hour
   automatic-ban and proposal caps are tracked atomically across nodes, and standing-ban
   lookups use a bounded-TTL Valkey cache (split by player and device keys, invalidated
   immediately on ban create/confirm/land/lift, with fail-safe fallback to PostgreSQL).

**`noeviction` requirement:** Valkey backing Carthago **must** run with
`maxmemory-policy noeviction` (as configured in `docker-compose.yml`). Under an eviction
policy such as `allkeys-lru`, Valkey could silently evict a spent handshake ticket key
before expiry and permit replay across nodes. On startup, the gateway inspects
`CONFIG GET maxmemory-policy` and refuses to start if a different policy is active unless
explicitly overridden with `-valkey-allow-eviction` (default `false`). Managed Valkey
services that disable the `CONFIG` command are handled gracefully with a startup warning;
operators on those services must verify `maxmemory-policy=noeviction` in the provider's
parameter group.

## Server keys

A studio's server key authenticates its game servers (`/v1/gs`, `/v1/ingest`, `/v1/economy`,
`/v1/reports`, `/v1/maps`, `/v1/shadow`, `/v1/appeals`, `/v1/review`). Outside a loopback
demo, keep it off the command line — a `-tenant` flag is visible to every user on the host
in `ps` and `/proc/<pid>/cmdline`.

- `-tenant-keys FILE`: one `studio=KEY` per line (`#` comments and blank lines are
  ignored). On Unix the gateway refuses the file unless its permissions are `0600` (no
  group or world access).
- `CARTHAGO_TENANT_KEYS`: `studio=KEY` entries separated by commas or whitespace.
- `-tenant studio=KEY`: kept for local demos; on any non-loopback listener the gateway logs
  a warning on startup.

Every key on a non-loopback listener must be at least 16 random characters and not the demo
key, and no two studios may share a key.

A studio may appear more than once across the file or environment; every listed key is
accepted in constant time. To replace a studio's server key without an outage:

1. Add a second `studio=NEW_KEY` line to the `-tenant-keys` file alongside the old one and
   restart the gateway.
2. Roll `NEW_KEY` out to the studio's game servers and backend.
3. Remove the old `studio=OLD_KEY` line and restart the gateway again.

## Health

| Path | Where | Answer |
| --- | --- | --- |
| `GET /healthz` | `-listen` and `-ops-listen` | `200 ok` while the process serves HTTP. It checks nothing else: use it as a liveness probe. |
| `GET /readyz` | `-listen` and `-ops-listen` | `200 ready` when the store (and Valkey, when configured) answers and the gateway is not stopping; otherwise `503` with the name of the check that failed (`store`, `valkey`, `shutting_down`) and nothing else. Use it to decide whether to send players here. |

`/readyz` turns `503` the moment a shutdown begins, before connections are closed, so a
load balancer can stop sending new players first.

## Metrics

`-ops-listen ADDR` starts a second listener with `/metrics` in the Prometheus text
format, and the two health paths. It is off by default.

- On a loopback address it needs no token.
- On any other address the gateway refuses to start without a bearer token of at least 16
  characters: set `CARTHAGO_OPS_TOKEN` (preferred, it does not show in a process list) or
  `-ops-token`. Scrapers send `Authorization: Bearer <token>`. The numbers say how many
  players are online; keep the listener on a private network either way.

No metric has a label taken from a request: label values come from fixed lists in the
code, and a family holds at most 64 series. The registry is part of the gateway
(`backend/internal/metrics`); no client library was added.

| Metric | Type | Meaning |
| --- | --- | --- |
| `carthago_sessions_active` | gauge | Sessions with a running heartbeat deadline. |
| `carthago_sessions_started_total` | counter | Sessions issued by a completed handshake. |
| `carthago_sessions_recovered_total` | counter | Sessions that were live when the last process stopped and were given a deadline at this start. |
| `carthago_sessions_kicked_total{reason}` | counter | Sessions the gateway ended: `heartbeat_timeout`, `protocol_violation`, `banned`, `integrity_violation`, `other`. |
| `carthago_session_store_errors_total{op}` | counter | Session rows the store refused to write. Anything above zero needs a look at the disk. |
| `carthago_handshakes_total{result}` | counter | `ok`, `rejected` (the client's fault), `banned`, `busy` (the handshake limits), `shutting_down`, `error` (the gateway's fault). |
| `carthago_player_tickets_total{result}` | counter | Player ticket binding at handshake: `ok`, `resumed`, `none`, `ticket_required`, `bad_ticket`, `ticket_expired`, `ticket_wrong_player`, `ticket_wrong_device`, `ticket_replayed`, `resume_expired`, `resume_refused`. |
| `carthago_bans_capped_total` | counter | Automatic bans downgraded to review proposals because the studio hit `-ban-max-per-hour` (also logged at `ERROR` with `alert=ban_cap`). |
| `carthago_ban_proposals_capped_total` | counter | Automatic ban proposals skipped in `-ban-policy=review` because the studio hit `-ban-max-per-hour`. |
| `carthago_handshake_duration_seconds` | histogram | First frame of a successful handshake to its session. |
| `carthago_handshakes_in_progress` | gauge | Handshakes holding a slot of `-max-handshakes`. |
| `carthago_heartbeats_total{result}` | counter | `accepted`, `rate_limited`, `not_analysed` (accepted, but the analysis queue was full), `invalid`. |
| `carthago_client_connections`, `carthago_gameserver_connections`, `carthago_ingest_connections` | gauge | Open WebSockets by kind. |
| `carthago_ingest_batches_total{result}` | counter | Gameplay batches: `accepted`, `duplicate`, `busy` (the game server retries), `invalid`, `error`. |
| `carthago_gameserver_slow_closed_total` | counter | Game-server channels closed because the game server was not reading. |
| `carthago_attestation_changes_total{change}` | counter | Sessions whose trust level changed mid-session: `expired`, `renewed`. |
| `carthago_pipeline_queue_depth`, `_queue_capacity`, `carthago_pipeline_dropped_total` | gauge, gauge, counter | The main analysis queue (ordinary heartbeats and gameplay batches). An ordinary heartbeat that finds it full is acknowledged and not analysed; a gameplay batch is answered busy and sent again. |
| `carthago_pipeline_findings_queue_depth`, `_findings_queue_capacity`, `carthago_pipeline_findings_dropped_total` | gauge, gauge, counter | Separate priority queue for heartbeats carrying security findings (or failed re-attestation / challenge mismatches). Drained ahead of the main queue; waits up to 2 s if full before dropping (logged at `ERROR`). |
| `carthago_oracle_queue_depth`, `_queue_capacity`, `carthago_oracle_dropped_total` | gauge, gauge, counter | The Oracle's scoring queue, when the Oracle is on. |
| `carthago_retention_runs_total{result}`, `carthago_retention_rows_pruned_total`, `carthago_retention_sessions_held` | counter, counter, gauge | Pruning (below), when `-retention-days` is set. |
| `carthago_valkey_ops_total{op,result}`, `carthago_valkey_errors_total{op}` | counter | Valkey hot-state operations and errors by subsystem (`ping`, `ticket`, `login_limit`, `handshake`, `kick`, `cap`, `ban_cache`), when Valkey is configured. |
| `carthago_valkey_ban_cache_total{result}` | counter | Standing-ban Valkey cache outcomes (`hit`, `miss`, `invalidate`, `fallback`). |
| `carthago_valkey_remote_kicks_total{direction}` | counter | Cross-node kick Pub/Sub events (`published`, `received`, `ignored_self`, `error`). |
| `carthago_shutting_down` | gauge | 1 once a shutdown began. |
| `carthago_uptime_seconds`, `go_goroutines`, `go_memstats_heap_alloc_bytes`, `go_memstats_sys_bytes` | gauge | The process. |

What to alert on: `carthago_bans_capped_total` above zero (a studio hit its hourly
automatic-ban cap; review the surge before raising the cap), `carthago_pipeline_findings_dropped_total`
above zero (findings-bearing heartbeats timed out waiting on the priority queue),
`carthago_pipeline_dropped_total` or `carthago_oracle_dropped_total`
rising (analysis is being skipped: raise `-analysis-queue` or add capacity),
`carthago_session_store_errors_total` above zero, `carthago_handshakes_total{result="error"}`
rising, `/readyz` not 200, and `carthago_sessions_kicked_total{reason="heartbeat_timeout"}`
jumping without a restart (players are losing their connection).

A drop is never silent: the counters above count each one and the log carries a warning
(or an error for findings drops) with the total at most once a minute. Ordinary heartbeats
without findings do not block on the main queue on purpose: waiting behind gameplay batches
would push them past their own heartbeat deadline. Heartbeats that carry findings use the
separate priority queue (drained ahead of ordinary traffic) and wait up to 2 s if that
priority queue itself fills, so transient spikes never drop detections.

## Logs

Logs go to standard error. `-log-format json` writes one JSON object per line for a log
collector; the default is text. A line names a session id and a player's hashed id where
it needs to, never a token, a key or a player's chat or report text. Player hashes are
identifiers of people: keep the logs no longer than the data they describe (below), and
restrict who reads them the same way.

## Stopping and starting

On `SIGTERM` or an interrupt the gateway stops in this order, within `-shutdown-timeout`
(20 s by default):

1. `/readyz` answers 503 and new WebSockets are refused with `503` and `Retry-After: 5`.
2. Heartbeat deadlines stop, so no session is kicked for the shutdown itself.
3. Every open WebSocket is closed with code 1001 ("gateway restarting"): clients, game
   servers and gameplay streams. A peer that does not answer the close is cut after 5 s.
4. The HTTP servers finish their requests, then the background loops (including the Valkey
   kick Pub/Sub subscriber when configured) and the ban service's timers stop.
5. The analysis queue is drained, the Oracle is closed, and River jobs finish draining.
6. The Valkey client (when configured) and PostgreSQL store are closed last, and the process exits.

Sessions that were live stay `active` in the store. The next process reads them back at
its start, before it listens:

- A recovered session cannot be continued: the keys of its encrypted channel lived in the
  process that stopped. Its client signs in again, as it does after any lost connection,
  and gets a new session.
- The old session keeps a deadline of `-restart-grace` (default: `-hb-timeout`) from the
  start. Game servers that watch it are told it is known. At the deadline it is kicked
  with `heartbeat_timeout` and its watchers get the Kick, so a player who did not come
  back is removed from the match as after any timeout. A ban ends it at once.
- Deadlines of recovered sessions are a millisecond apart, over at most one more grace
  period, so that thousands of them do not write to the store in the same instant.

A ban that was waiting to take effect when the gateway stopped (a studio's delay for
automatic bans) is armed again at the start, so it ends its player's sessions when its
time comes, also sessions that began after the restart. The shadow pool's bans are swept
every 15 seconds as before.

What a restart costs a player is one reconnect. Measured figures are in
`load-testing.md`. A gateway that is killed (`SIGKILL`) is recovered the same way: its
sessions were written as active when they began.

`-tls-dev-cert` (a self-signed certificate) is refused on an address other than loopback.
The listener for players has HTTP limits: 10 s for request headers, 30 s for a request,
60 s for an answer, 2 minutes idle, 64 KiB of headers; WebSockets have their own limits.

## Network edge and handshake limits

The gateway bounds handshake work itself:

- **Timeouts:** 5 s for `Hello` (`HelloTimeout`), 10 s for `Prove` when no TPM attestation
  was requested (`ProveTimeoutNoAttest`), and 60 s for `Prove` only when a TPM quote or EK
  enrollment challenge was requested (`ProveTimeout`).
- **Slots and per-IP rate:** `-max-handshakes` (default 1024 in flight),
  `-max-handshakes-per-ip` (default 32 in flight per IPv4 or IPv6 `/64`, burst 64, steady
  rate 2/s). Stalled connections release their slot when their timeout fires.
- **Early rejection:** handshakes without a valid studio player ticket (in the default
  `required` mode) are rejected on `Hello` before any store write or TPM work.

What the gateway **cannot** filter on its own and must sit in front of it on a public host:

- **Distributed connection floods (L4/L7 DDoS):** a botnet spread across thousands of source
  IPs bypasses per-IP limits and can still saturate `-max-handshakes` or the kernel accept
  queue for 5 s at a time. Place an edge proxy/DDoS shield (TCP SYN cookies, rate limiting
  per ASN/prefix, connection-rate caps) in front of `-listen`.
- **TLS / TCP exhaustion before WebSocket upgrade:** keep TLS termination or L4 filtering
  ahead of the gateway if exposed directly to the public internet (note: if a reverse proxy
  terminates TLS, clients pin that proxy's SPKI and the proxy must preserve real client
  addresses or raise `-max-handshakes-per-ip` accordingly).

## Key rotation (BE-07 / OPS-04)

Inspect current, staged (`*.next.key`), and retiring (`*.prev.key`) keys at any time
(public keys and key IDs only; private seeds are never printed):

```
carthago-gateway keys status -data /var/lib/carthago
```

### Session-token key (`token.key`) — zero downtime, no game client update

Game servers verify session tokens offline against every key listed in `token_keys` of
`public-keys.json` (also served at `GET /v1/keys`). Rotate `token.key` in three phases:

1. **Stage** the next key before signing with it:
   ```
   carthago-gateway keys rotate-token -data /var/lib/carthago -phase stage
   ```
   Creates `token.next.key` (mode `0600`) and updates `public-keys.json` to list
   `[active, next]`. Restart the gateway and distribute `public-keys.json` to all game
   servers. The gateway still signs tokens with `active`.
2. **Promote** once every game server has loaded the new `public-keys.json`:
   ```
   carthago-gateway keys rotate-token -data /var/lib/carthago -phase promote
   ```
   Moves `token.key` → `token.prev.key` and `token.next.key` → `token.key`;
   `public-keys.json` now lists `[new-active, prev]`. Restart the gateway. New and
   renewed tokens are signed with `new-active` while tokens minted before the restart
   remain valid on game servers until `-token-ttl` expires.
3. **Retire** once at least one `-token-ttl` has elapsed:
   ```
   carthago-gateway keys rotate-token -data /var/lib/carthago -phase retire
   ```
   Removes `token.prev.key` and updates `public-keys.json` to list `[new-active]` only.
   Restart the gateway and refresh `public-keys.json` on game servers.

### Server identity key (`identity.key`) — backup pin overlap

Because clients pin the gateway's Ed25519 identity public key inside the game binary,
**rotating `identity.key` still requires shipping a game client build carrying the new
pin before promoting**. The SDK accepts comma-separated pins in
`CarthagoConfig.server_identity_key_hex` (`"<current_hex>,<backup_hex>"`, up to 4 keys;
Rust `Config.server_identity_backups`), allowing zero-downtime cutover once players are
on a dual-pin build:

1. **Stage** the next identity key:
   ```
   carthago-gateway keys rotate-identity -data /var/lib/carthago -phase stage
   ```
   Creates `identity.next.key` (mode `0600`), publishes `server_identity_backup` in
   `public-keys.json`, and prints the comma-separated `<current>,<backup>` pin pair.
   Restart the gateway and ship a game client update pinned to both keys. Wait until
   players have updated: any client still built with only the old single pin will fail
   the handshake after `promote` until it updates.
2. **Promote** once players are on the dual-pin build:
   ```
   carthago-gateway keys rotate-identity -data /var/lib/carthago -phase promote
   ```
   Moves `identity.key` → `identity.prev.key` (kept on disk for rollback only) and
   `identity.next.key` → `identity.key`. Restart the gateway. Dual-pin clients reconnect
   without downtime; notices and ban refusals verify against whichever pinned key signed
   the session's Challenge.
3. **Retire** once rollback is no longer needed:
   ```
   carthago-gateway keys rotate-identity -data /var/lib/carthago -phase retire
   ```
   Removes `identity.prev.key`. The next game build can drop the old pin.

### Emergency compromise rotation (`-phase force`)

If a private key may have leaked and you cannot wait for an overlap window:

```
carthago-gateway keys rotate-token    -data /var/lib/carthago -phase force -yes
carthago-gateway keys rotate-identity -data /var/lib/carthago -phase force -yes
```

`-phase force` replaces the active key immediately and removes any `*.next.key` /
`*.prev.key` files. Restart the gateway immediately, roll out the new `public-keys.json`
to game servers (for `token.key`), and ship an updated game build with the new
`server_identity` pin (for `identity.key`, which invalidates old single-pin clients).

### Studio server keys (`-tenant-keys` / `CARTHAGO_TENANT_KEYS`)

List two comma-separated keys for the studio (`studio=new_key,old_key`), restart the
gateway so it accepts both keys on game-server APIs and player tickets, roll game servers
onto `new_key`, then remove `old_key` and restart again.

Rehearsals: automated end-to-end tests cover all three phases and `-phase force` for both
`token.key` and `identity.key` (`TestTokenKeyRotationEndToEnd`,
`TestIdentityKeyRotationEndToEnd`, `TestForceKeyRotationRevokesImmediately`, and Rust
`backup_server_identity_key_allows_rotation`).

## Backup and restore

```
CARTHAGO_DATABASE_URL="postgres://..." \
  carthago-gateway backup -data /var/lib/carthago -out /backups/carthago-2026-11-27
```

The command works while the gateway runs. It checks PostgreSQL connectivity and schema
integrity, writes a consistent PostgreSQL custom-format dump (`carthago.pgdump`) via
`pg_dump`, and copies every key and bundle file from `-data` with its permissions. The
target directory must not exist; it is created readable by its owner only (`0700`).

A backup holds the gateway's private keys (`identity.key`, `token.key`, `review.key`, the
dashboard's keys) alongside the database dump: whoever reads it can issue sessions and
notices in the gateway's name. Store it encrypted and with the same access as the keys
themselves.

The audit journal (`audit-journal/` in the data directory, unless `-dashboard-audit-journal`
puts it elsewhere) is copied with the rest when it is inside the data directory. A journal
kept elsewhere is not part of the backup, which is the point of keeping it elsewhere: back
it up where it lives.

What `carthago-gateway dashboard-audit verify -tenant ID -data DIR` says after a restore
depends on where the journal is:

- **Journal inside the data directory** (the default). The backup holds the journal as it
  was, so the restored log and journal agree and the check passes. The entries written
  after the backup are gone from both, and nothing says so.
- **Journal elsewhere.** The journal still has the entries written after the backup. Run
  before the gateway is started again, the check fails with "Entry #N is in the audit
  journal but not in the database", which is the record of what the restore lost. Then
  move that journal aside and give the gateway an empty directory: it copies the restored
  log into the new journal with its next entry, and the check passes again. A gateway
  started on the old journal appends entries whose numbers the journal already has, and
  from then on the check fails with "differs from its copy in the audit journal" and
  cannot tell the restore from tampering (DASH-14).

To restore: stop the gateway, restore `carthago.pgdump` into a clean target database with
`pg_restore --clean --if-exists --no-owner -d "$CARTHAGO_DATABASE_URL" <backup>/carthago.pgdump`,
restore the key files into `-data`, and start the gateway. Sessions that were live at the
time of the backup are treated like sessions after a restart. Everything written after
the backup is gone unless PostgreSQL WAL archiving / PITR is also enabled: take backups at
least daily, and before every upgrade (a newer gateway migrates the database forward; there
is no automatic down migration).

Try a restore before it is needed: `pg_restore -l <backup>/carthago.pgdump` inspects the
dump archive, and restoring into a scratch database lets you verify with
`carthago-gateway bans list -tenant <id>`.

## Retention

PostgreSQL tables fall into three groups for growth and pruning:

| Data | Default (no flags) | With `-retention-days N` (≥ 90) |
|---|---|---|
| Raw gameplay v2 batches (`gameplay_batches`) | Pruned after 72 h (pipeline) | Same |
| Match replays (`match_replays`, `match_replay_players`) | Pruned after 30 days (pipeline) | Same |
| Behaviour findings (`toxicity_findings`) and player reports (`player_reports`) | Pruned after 90 days | Same |
| Dashboard sessions (`dashboard_sessions`) | Pruned when expired or idle | Same |
| Ended sessions with **no telemetry and no evidence** (abandoned handshakes), their attestations/orphaned devices, and expired `spent_tickets` nonces | Pruned after 24 h (`-prune-empty-after`, `0` disables; metric `carthago_hygiene_rows_pruned_total`) | Same |
| Ended sessions with telemetry/evidence, attestations, driver lists, Oracle scores/verdicts/cases, unlinked evidence, unlinked `gameplay_sessions`, finished `matches`, unused `devices` | Kept until `-retention-days` or `carthago-gateway prune` is run | Pruned hourly once older than N days (held if an active ban, open proposal, or label needs them) |
| Dashboard audit log (`dashboard_audit`) | Kept | Pruned when `-dashboard-audit-retention` is set and an external audit journal is configured |
| Bans, proposals, appeals, labels, review cases, economy ledger, dashboard accounts | Kept (record of decisions) | Kept (record of decisions) |

`-retention-days N` (at least 90) makes the gateway remove, a minute after its start and
then every hour:

- ended sessions older than N days, with their attestations, telemetry, evidence, driver
  lists and Oracle scores;
- evidence older than N days that names no session on record;
- unlinked `gameplay_sessions`, finished `matches` with no remaining batches/replays, and
  expired `spent_tickets` older than N days;
- device keys not seen for N days that no remaining session, attestation or ban names.

Held, whatever their age: the sessions and evidence of a player or device with a ban that
is in force or ended less than N days ago, of a player with an open ban proposal, and
sessions a person labelled. That is what an appeal or a review asks for. When the ban is
lifted or has ended for N days, the next run removes them.

Not touched by this: bans, proposals and appeals (the record of a decision), labels,
review cases, the economy ledger, and the dashboard's accounts. The dashboard's audit log
has a period of its own, `-dashboard-audit-retention`, which removes an entry only once it
is in the audit journal ([`dashboard-security.md`](dashboard-security.md), "Audit log").
Gameplay batches, match replays, behaviour findings and player reports have their own shorter
periods and are pruned as before.

90 days is the shortest period accepted because evidence counts toward a ban for up to 90
days; removing it sooner would change what the ban policy sees.

```
CARTHAGO_DATABASE_URL="postgres://..." carthago-gateway prune -older-than-days 180 -dry-run
CARTHAGO_DATABASE_URL="postgres://..." carthago-gateway prune -older-than-days 180
```

do one run by hand; `-dry-run` only counts. Under normal operation with `-retention-days N`,
River schedules the same hourly retention pruning job (and the hourly empty-session/expired-ticket
hygiene job for `-prune-empty-after`) inside PostgreSQL. PostgreSQL autovacuum reclaims
dead tuples from pruned rows; operators should monitor table bloat and autovacuum lag.

Pruning works in transactions of 200 sessions, so heartbeats are not held up behind it.

## Player export and erasure (OPS-03)

To answer a player's data-access or erasure request for one studio without touching any
other player or studio:

```
# Export everything stored for one player as JSON (stdout, or -out FILE mode 0600)
CARTHAGO_DATABASE_URL="postgres://..." carthago-gateway player export -tenant <studio> -player <player_hash> -out player.json

# Preview what erasure would delete, scrub, and keep (no writes)
CARTHAGO_DATABASE_URL="postgres://..." carthago-gateway player erase -tenant <studio> -player <player_hash> -dry-run

# Erase the player's data in one atomic transaction
CARTHAGO_DATABASE_URL="postgres://..." carthago-gateway player erase -tenant <studio> -player <player_hash> -yes
```

`player erase` refuses if the player currently has an active session unless `-include-active`
is passed (kick or wait for active sessions to end first so live heartbeats do not recreate
rows).

What `player erase` deletes or scrubs (for the named studio only):

- **Deleted:** `sessions` and every per-session table (`attestations`, `session_telemetry`,
  `session_drivers`, `oracle_scores`, `oracle_verdicts`, `oracle_cases`), `evidence`, `gameplay_sessions`,
  `match_replay_players` (unlinking the player from anonymous match replay blobs),
  `session_labels`, `toxicity_findings`, `player_reports` (both filed and received,
  including free-text notes), `review_cases`, `review_assignments`, `review_badges`,
  `ban_proposals`, `economy_entries`, `economy_flags`, and any `devices` used only by
  that player's deleted sessions (not referenced by any remaining session, attestation, or
  ban).
- **Scrubbed in place:** `counterparty` and `dirty_from` references to the player in
  other players' `economy_entries` rows are cleared to `''`, preserving other players'
  balances while removing the erased player's identifier.

What `player erase` preserves on purpose (and reports in its output):

- **`bans` and `ban_appeals`** (and any `devices` row referenced by a kept ban): kept so
  an erasure request cannot undo an enforcement decision or erase ban-appeal history.
- **`session_label_audit`**: append-only log of staff label changes; holds no
  `player_hash` column (only staff reviewer name and session UUID, whose link to the
  player is gone once `sessions` and `session_labels` are deleted).
- **`dashboard_audit` and external audit journal**: hash-chained and HMAC-sealed;
  rewriting or deleting rows would break tamper-evidence (`dashboard-audit verify`
  continues to pass after erasure).

Note that dead tuples left in PostgreSQL heap pages after erasure are reclaimed by
PostgreSQL autovacuum (or `VACUUM FULL`), and existing dumps or WAL archives keep
historical snapshots until they age out. See [`PRODUCTION-READINESS.md`](PRODUCTION-READINESS.md)
section 2.12 for the legal review items studios must sign off on before production.

## Hardware & kernel cheat resistance flags

See [`hardware-and-kernel-resistance.md`](hardware-and-kernel-resistance.md) for architecture
and privacy boundaries. All four pure user-mode + server-authoritative controls preserve
`-ban-policy=off` defaults and require explicit operator opt-in for stricter admission or
blocklist enforcement:

- **`-require-dma-protection`** (default `false`): requires `FlagDMAProtection` (bit 15,
  from verified TPM PCR 12 IOMMU authority or quote-verified Windows DMA Guard status) to
  reach Trust Level 3 (`TrustRankedBoot`). Keep `false` during initial rollout while
  observing **DMA Protection** coverage on the dashboard session page.
- **`-byovd-blocklist FILE`** (default empty): loads Microsoft's official Vulnerable Driver
  Blocklist `SiPolicy` XML or a Carthago BYOVD JSON policy file (converted via
  `carthago-gateway drivers import-blocklist -in SiPolicy_Enforced.xml -out byovd.json`) for
  exact SHA-256 matching (`byovd_hash_match`) on top of built-in family names
  (`byovd_name_match`).
- **`-decoy-min-interactions`** (default `3`) and **`-decoy-min-distinct`** (default `2`):
  corroboration thresholds for server-only phantom decoy entity interactions submitted via
  authenticated `POST /v1/decoys/interactions` (`Authorization: Bearer <server-key>`) or
  `GameplayBatch.decoy_interactions`. Client heartbeats carrying
  `FINDING_CODE_DECOY_INTERACTION` are always ignored.

## Carthago Oracle operations & studio insights

- **Dashboard view (`GET /oracle`):** authenticated, tenant-scoped advisory hub showing the
  Priority Triage Queue, Toggle & Escalation Watchlist (including trust-level and Kernel DMA
  Protection drops paired with elevated risk), Signal Precision Leaderboard, Calibration &
  Reviewer Agreement Health, and ban-learned proposals. Opening an unlabelled session keeps
  both hidden AI opinions and the deterministic Evidence Brief concealed until a human
  reviewer records a label.
- **CLI insights (`carthago-oracle insights`):** run `carthago-oracle insights -database-url
  ... -tenant <slug> [-recent-days 7] [-reference-days 28] [-top 15] [-json]` to inspect
  studio signal precision, calibration/drift alerts, priority triage queue, and toggle
  watchlist from cron or incident tooling. See [`oracle.md`](oracle.md).

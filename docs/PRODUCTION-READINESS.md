# Production readiness

What a deployment of Carthago Watchdog still needs, written from what is in the repository
and what was measured, at the merged head of `carthago-dev` (the commit this file is in).
It has three parts: the verdict and the blockers, a checklist by topic, and the end report
of the hardening that began with the audit at `1eabd3a`.

The findings behind every line are in [`SECURITY-AUDIT.md`](SECURITY-AUDIT.md), the trust
model in [`SECURITY-ARCHITECTURE.md`](SECURITY-ARCHITECTURE.md), day-to-day operation in
[`operations.md`](operations.md).

A word on how to read "done" here. A thing is called tested when a test in the repository
ran and passed on the machine named in section 4. It is called verified only where
somebody ran the real thing. Nothing in this project has run on a physical Windows PC
with a TPM, against a commercial game, or with real players.

## 1. Verdict

**Not ready for production with real players.** The server side (gateway, store,
dashboard) is in a state where a pilot with a studio that knows these limits is
reasonable. The client's Windows-specific code and every detection threshold are
unproven outside a simulator.

### Blockers

Each of these has to be closed, or accepted in writing by whoever deploys, before real
players are judged by this system.

| # | Blocker | Finding | What closes it |
| --- | --- | --- | --- |
| 1 | The Windows client has never run on Windows hardware in this work. Scans, the self-check, scan challenges answered in a game process, the TPM path and attestation renewal were compiled and linted for Windows. The client branch reports that its session tests and the sample check passed under Wine; that was not repeated at the merged head, and Wine has no TPM and is not Windows. | CLT-07, CLT-16, ATT-01, section 4.7 | The list in section 4.7, run by a person on real PCs |
| 2 | No rule has a false-positive rate measured on honest players. Every figure is from synthetic matches. | DET-06 | A pilot in flag-only mode (`-ban-policy off`, the default, and `-trial-rules`) with data from a real game, read by a person |
| 3 | The CI workflows have never run on GitHub. The Windows job (MSVC build and tests) has run nowhere. | CI-01 | Push, and fix what the hosted runners find |
| 4 | Token and identity keys now rotate with overlap (`carthago-gateway keys rotate-token` and `rotate-identity`) and were rehearsed end to end. Identity-key rotation still requires shipping a game build carrying both pins before promoting; `review.key`, `dashboard-secret.key`, and TLS-pin rotation are not yet rehearsed. | BE-07, OPS-04 | Rehearse TLS-pin rotation and second-machine restore; accept or add overlap rotation for `review.key` / `dashboard-secret.key` |
| 5 | Closed in code (`carthago-gateway player export` and atomic `carthago-gateway player erase`, preserving bans, ban appeals, and the sealed audit chain). | OPS-03 | Legal review of section 2.12 (confirming retention of ban records and immutable audit entries against erasure requests) |
| 6 | Closed (`-tenant-keys FILE` with 0600 check, `CARTHAGO_TENANT_KEYS`, multi-key overlap per studio; `-tenant` warns off loopback). | OPS-05 | Use `-tenant-keys` or `CARTHAGO_TENANT_KEYS` in production |
| 7 | The released binaries are not signed and there is no release pipeline. Microsoft's signing service does not accept an individual in Tunisia. | CI-05, section 2.13 | A code-signing certificate from an authority that does, and a release job |
| 8 | PostgreSQL (`pgx/v5`) + River and optional Valkey (`noeviction`) shared hot state (tickets, login limits, handshake rate/concurrency gates, hourly ban caps, standing-ban cache, and cross-node kick Pub/Sub) now support multi-node gateways; however, live client WebSocket AEAD keys remain process-local (restarting a node makes its clients reconnect to a peer), PostgreSQL/Valkey HA and PITR are operator-managed, and schema migrations have no down path. | BE-14, section 2.5 | Deploy PostgreSQL + Valkey (`maxmemory-policy noeviction`) with operator HA/backups, enable client reconnect (`reconnect_max_attempts`), and take a backup before every schema upgrade |

Not blockers for a flag-only pilot, but open: everything marked open in the index of the
audit. The ones an operator will meet first are in section 4.6.

## 2. Checklist

For each topic: what exists, what the operator has to do, and what is missing.

### 2.1 Secret management

Exists:

- The gateway's private keys are files in the data directory, created on first start with
  mode 0600 in a directory of mode 0700: `identity.key` (signs the handshake; its public
  half is pinned in the game), `token.key` (signs session tokens), `review.key` (community
  review links), `dashboard-secret.key` (seals two-factor secrets and audit entries),
  `oracle-pseudonym.key` when the Oracle is on.
- `public-keys.json` holds public keys and TLS pins only.
- Studio server keys can be loaded from `-tenant-keys FILE` (0600 enforced on Unix) or
  `CARTHAGO_TENANT_KEYS`, with multiple comma-separated keys per studio for zero-downtime
  rotation (OPS-05). `-tenant` remains for local development and warns off loopback.
- The operations listener's token can come from `CARTHAGO_OPS_TOKEN`, and the key of the
  Oracle's external analyst is read from the environment only.
- Dashboard passwords are argon2id hashes, recovery codes and session cookies are stored
  as hashes, authenticator secrets are encrypted with the key file.
- No secret is in the repository; the demo keys are refused on any address but loopback.

To do:

- Run the gateway as its own user. Nobody else reads the data directory.
- Treat a backup as the keys themselves: it contains them.
- Keep the audit journal on storage the gateway's administrator cannot rewrite.

Missing:

- No KMS, HSM or secret-manager integration: the keys are plain files.
- `-dashboard-key` still exists only as a command-line flag when demo mode is used;
  studio server keys now support `-tenant-keys FILE` and `CARTHAGO_TENANT_KEYS` (OPS-05).
- The software device key on a player's PC is a plain file (CLT-10).

### 2.2 TLS certificates

Exists:

- Players and game servers: `-tls-cert` and `-tls-key`. Clients do not use hostname or CA
  checks; they pin the key (SPKI SHA-256), published in `public-keys.json`. Plain `ws://`
  is refused off loopback, and so is `-tls-dev-cert`.
- A next key can be announced with `-tls-backup-pin`, so a game build can carry the pin of
  the key that will replace the current one.
- Dashboard: `-dashboard-tls-cert` and `-dashboard-tls-key`, or a TLS-terminating proxy
  with `-dashboard-secure-cookie`, `-dashboard-trusted-proxy` and `-dashboard-host`. Off
  loopback the dashboard does not start in plain HTTP or without `-dashboard-host`.

To do:

- Because clients pin the key and not the certificate, a renewed certificate on the same
  key needs no game update, and a new key does. Generate the next key early, put its pin
  into `-tls-backup-pin`, and ship a game build that carries both pins before switching.
- Renew the dashboard's certificate by whatever the studio uses; the gateway reads it at
  start, so a renewal needs a restart.

Missing:

- No ACME client and no reload of a certificate without a restart.
- The pin rotation was not rehearsed end to end.

### 2.3 Key rotation

`carthago-gateway keys` provides 3-phase overlap rotation (`stage` → `promote` → `retire`,
plus emergency `-phase force -yes`) for `token.key` and `identity.key` (see `operations.md`,
"Key rotation"). Studio server keys rotate via comma-separated overlap entries in
`-tenant-keys` / `CARTHAGO_TENANT_KEYS`.

| Key | How to replace | Cost |
| --- | --- | --- |
| TLS key | Announce with `-tls-backup-pin`, ship a build with both pins, then switch the files and restart | None for players on a build that has the new pin; the others cannot connect |
| `token.key` | `carthago-gateway keys rotate-token -phase stage`, distribute `public-keys.json`, `-phase promote`, wait `-token-ttl`, `-phase retire` | Zero downtime and no game client update; game servers accept both active and previous keys during overlap. Rehearsed end to end (`TestTokenKeyRotationEndToEnd`). Emergency `-phase force -yes` revokes immediately |
| `identity.key` | `carthago-gateway keys rotate-identity -phase stage` (publishes `server_identity_backup`), ship a game build pinning both keys (`<current>,<backup>` in `server_identity_key_hex`), `-phase promote`, `-phase retire` | Still requires a game client update before `promote` so clients carry the backup pin; clients on a dual-pin build reconnect with zero downtime, while clients built with only the old single pin fail until updated. Rehearsed end to end (`TestIdentityKeyRotationEndToEnd`, Rust `backup_server_identity_key_allows_rotation`) |
| Studio server key | List `<new>,<old>` in `-tenant-keys` / `CARTHAGO_TENANT_KEYS`, restart, roll game servers onto `<new>`, remove `<old>`, restart | Zero downtime; both keys verify game-server calls and player tickets during overlap (OPS-05) |
| `review.key` | Replace the file and restart | Review links already handed out stop working (no overlap rotation yet) |
| `dashboard-secret.key` | Replace the file and restart | Every user sets up two-factor again; the audit check can no longer vouch for entries sealed with the old key (no overlap rotation yet) |
| `oracle-pseudonym.key` | Replace the file and restart | Pseudonyms in new case files no longer match old ones |
| Dashboard passwords, second factors | In the dashboard, or `dashboard-user reset-password` / `reset-two-factor` | None |

`token.key` and `identity.key` rotations (including `-phase force`) were rehearsed in
automated end-to-end tests. TLS-pin rotation and second-machine backup/restore drills
have not yet been rehearsed.

### 2.4 Database backups

Exists: `carthago-gateway backup -data DIR -out NEWDIR` (with `CARTHAGO_DATABASE_URL` or
`-database-url-file`) verifies PostgreSQL connectivity/schema integrity, writes a
consistent PostgreSQL custom-format dump (`carthago.pgdump`) via `pg_dump` while the
gateway runs, and copies every key and bundle file from `-data` (`operations.md`).

To do: schedule it at least daily and before every upgrade (or configure PostgreSQL base
backups + WAL archiving for point-in-time recovery); move backups off the host; encrypt
them; expire old backups on a schedule that matches retention (a backup keeps what
retention removed).

Missing: no built-in backup schedule or upload, and WAL/PITR setup is left to the
operator's PostgreSQL deployment. Everything written after the last dump is lost in a
restore unless WAL archiving is configured, bans included.

### 2.5 Recovery procedures

Exists:

- **Database, durable jobs & shared hot state.** PostgreSQL (`pgx/v5` + `pgxpool`) holds
  all durable state and River (`river` + `riverpgxv5`) manages transactional background jobs
  (Oracle analyst reviews/retries, delayed/shadow ban enforcement, optional ban webhooks,
  periodic retention and hygiene pruning) in the same database so state transitions and job
  enqueues commit atomically and survive restarts. When `CARTHAGO_VALKEY_URL` /
  `-valkey-url-file` is configured, Valkey (`maxmemory-policy noeviction`, enforced at
  startup unless `-valkey-allow-eviction` is passed) provides shared multi-node hot state:
  atomic single-use ticket redemption, dashboard login rate limits, per-IP and per-studio
  handshake limits, shared per-studio hourly ban caps, read-through standing-ban caching
  with immediate invalidation and PostgreSQL fallback, and cross-node kick Pub/Sub.
  Single-node deployments run on PostgreSQL + River alone when Valkey is omitted.
- **Restart or crash.** Sessions that were open are read back at start and given
  `-restart-grace` to sign in again; bans that were waiting are armed again and River
  resumes pending jobs. A killed process recovers the same way. Tested with the gateway
  binary under live sessions (`TestGatewayRestartsUnderLiveSessions`,
  `TestGatewayRecoversAfterAKill`) and River restart tests
  (`TestOracleReviewTransactionalAndRestartSurvival`).
- **Restore.** Stop, restore `carthago.pgdump` via `pg_restore` and restore key files into
  `-data`, run `carthago-gateway dashboard-audit verify -tenant ID -data DIR`, start. With
  the audit journal kept outside the data directory the check names the first entry the
  restore lost; with the default journal, inside the data directory, the entries are gone
  from both and the check passes. After a restore, begin a new journal (`operations.md`,
  DASH-14).
- **Clients.** The SDK reconnects when the game asks for it (`reconnect_max_attempts`);
  the default is the old behaviour, one session and no retry.
- **Game servers.** The kick channel reconnects. By default a game server that cannot
  reach the gateway keeps admitting players (fail open); a studio can choose a grace
  period after which new players are refused (CLT-12).

Missing:

- No restore drill on a second machine, and none with players connected.
- PostgreSQL replication/PITR and Valkey HA/Sentinel are left to the operator's
  infrastructure; live WebSocket AEAD keys stay process-local, so restarting an individual
  gateway node makes its connected clients reconnect to a peer.
- No way back from a migration except a backup (BE-14).

### 2.6 Monitoring

Exists: `/healthz` (liveness), `/readyz` (the store answers and the gateway is not
stopping), and `/metrics` in the Prometheus text format on a separate listener
(`-ops-listen`, off by default, token required off loopback). The metrics are listed in
`operations.md`. No label comes from a request and none names a player or a studio.
`-log-format json` for a log collector.

To do: scrape `/metrics`; point the load balancer at `/readyz`; collect the logs; run
`carthago-gateway dashboard-audit verify` and, if the Oracle is on, `carthago-oracle drift
-fail-on-drift` on a schedule.

Missing: no dashboards and no alert rules are shipped. No metric for the dashboard
(sign-in failures, lockouts), for ban decisions or for evidence volume per rule; those are
in the database and the audit log only. No tracing.

### 2.7 Alerting

Exists: `operations.md` names what to alert on: analysis drops
(`carthago_pipeline_dropped_total`, `carthago_oracle_dropped_total`), store errors,
handshake errors, `/readyz` not 200, and heartbeat-timeout kicks without a restart.

To add by hand, because nothing measures them yet: a jump in bans or ban proposals per
hour (a rule gone wrong), a jump in `attestation_expired` or scan-coverage evidence after
a client release (a broken build, not cheating), and failed dashboard sign-ins.

Missing: thresholds. None of the limits was calibrated on real traffic (CLT-16).

### 2.8 Incident response

These are the procedures the product supports today. None was rehearsed (OPS-04).

**A rule is flagging honest players.**

1. Automatic bans are off unless `-ban-policy` was set. If it was, restart with
   `-ban-policy off`.
2. Take the rule out of everything that counts: restart with `-trial-rules RULE`. Its
   evidence is then recorded flag-only.
3. `carthago-gateway bans list -tenant ID`, then `bans lift -tenant ID -ref REF -note
   TEXT` for each wrong ban, or `-all`. A lift is recorded with its note.
4. `carthago-gateway trial report -tenant ID` shows what the rule keeps flagging.
5. Evidence already recorded stays, and expires from the ban policy's view as described
   in `enforcement.md`.

**A gateway key may have leaked** (a backup or the data directory was read).

1. Assume all of them leaked: they are in one directory.
2. `token.key` first: whoever has it can mint session tokens a game server accepts.
   Replace it as in 2.3.
3. `identity.key`: whoever has it can pose as the gateway to clients that reach them.
   Clients also pin the TLS key, so the attacker needs that as well, and it was in the
   same directory. Replace both; this needs a game update.
4. Replace the studio server keys and the dashboard key, reset every dashboard password
   and second factor.
5. Bans, evidence and the audit log may have been read. Tell the studios.

**A dashboard account was taken over.**

1. An admin removes or resets the account under Users, or `carthago-gateway
   dashboard-user reset-password` and `reset-two-factor` from the gateway host.
2. Read the audit log for what the account did; `dashboard-audit verify` says whether the
   log itself still holds.
3. Bans it made can be lifted; labels it wrote are in `session_label_audit`.

**The database or the audit log was tampered with.** `dashboard-audit verify` names the
first entry that does not hold and what the journal has that the database lacks. Restore
from the last backup taken before that entry. Someone who could write the database, the
key file and the journal can have rewritten all three; a journal kept elsewhere is what
makes this detectable.

**A studio's game server was compromised.** Its server key lets it send gameplay, economy
events and reports for that studio's players, and the gateway takes them on trust
(DET-04). Replace the key (2.3). No automatic ban follows from statistical evidence;
ledger evidence can reach the ban policy when one is switched on, so review what that
studio's bans rest on.

**The gateway is overloaded.** `/readyz` stays 200 under load; watch the drop counters.
Raise `-analysis-queue`, lower heartbeat frequency, or shed sign-ins with
`-max-handshakes`. A heartbeat is never held back for analysis, so players are not kicked
for the gateway's load; their heartbeats go unanalysed and are counted.

### 2.9 Tenant isolation

Exists:

- Each studio has its own server key; two studios cannot share one, and a game server's
  data can only attach to sessions of its own studio.
- Every store call takes the studio's id; dashboard accounts belong to one studio and the
  studio is read from the account on every request. Two-factor and recovery-code calls
  are scoped by studio as well (DASH-09).
- Sign-in limits, audit logs, bans, evidence, reports, review cases and Oracle settings
  are per studio.
- Tests ask as another studio and expect nothing back, in the store and through the
  dashboard's pages.

Limits:

- Isolation is logical. All studios share one process, one database file, one set of
  gateway keys and one backup. Whoever operates the gateway can read every studio's data.
- A device key is bound to the first studio that sees it (BE-08, open).
- Metrics and the analysis queue are shared: one studio's load delays another's analysis.
- For studios that must not share an operator, run one gateway per studio.

### 2.10 Data retention

| Data | Kept | Control |
| --- | --- | --- |
| Raw gameplay batches | 72 hours | fixed in the code |
| Match replays | 30 days after the last batch | fixed in the code |
| Chat findings, player reports | 90 days | fixed in the code |
| Ended sessions with their attestations, telemetry, evidence, driver lists, Oracle scores/verdicts/cases; unused device keys | for good, unless `-retention-days N` (N at least 90) | off by default |
| Dashboard audit log | for good, unless `-dashboard-audit-retention`; the journal files are never deleted by the gateway | off by default |
| Bans, proposals, appeals, labels, review cases, the economy ledger, dashboard accounts | for good | none |
| Logs | whatever the collector keeps | the operator |
| Backups | whatever the operator keeps | the operator |

To do: choose `-retention-days` and `-dashboard-audit-retention`, and write the periods
into the studio's privacy notice. Delete journal files and backups older than the periods
by hand or by a job of the operator's.

Missing: a period for bans and labels; one setting for everything; pruning measured
under load.

### 2.11 Privacy

What the system holds about a player:

- A player id as the studio sends it: by design a keyed hash made by the studio, so the
  gateway does not see the platform account. The gateway cannot check that it is a hash.
- A device public key, and for a PC with a TPM a SHA-256 of the TPM's endorsement key,
  which is a stable hardware identifier, with the boot flags derived from attestation.
  Raw boot logs and EK certificates are not stored.
- Scan findings: codes, addresses, sizes, base names of modules and processes. Not memory
  contents, full paths, screenshots or keystrokes.
- The list of kernel drivers loaded since boot, where the PC provides it.
- Gameplay from the game server: positions, view angles, shots, and what the rules
  derive from them; a top-down recording of each match for 30 days.
- Behaviour findings derived from the same gameplay events (`toxicity.md`). No chat, voice
  or text is read.
- Player reports, with the reporter's note of up to 280 characters stored as sent. The
  note is free text and so personal data (`player-reports.md`).
- Bans, their reasons, appeals, reviewer labels, and Oracle scores.
- No table holds a player's network address. The gateway's log lines for refused
  handshakes do, and log lines name player identifiers (OPS-02). The addresses the
  database holds are those of dashboard users (sign-in limits, the audit log, label
  history).

The brief asks that no telemetry be collected that anti-cheat does not need. Nothing was
added in this work that reports about a player beyond scanner health (did the scanner
run, what could it not read) and the attestation renewal. The metrics carry no player and
no studio. The system does not read browser data, cookies, download origins or run
history.

The Oracle's external analyst, when a studio switches it on, receives pseudonymised case
files (`oracle.md`); it is off by default and is the one place data leaves the gateway.

### 2.12 GDPR considerations

This is an engineering list, not legal advice; a lawyer has to read it before real
players in the EU are processed.

- **Roles.** The studio decides why players are processed and is most likely the
  controller; whoever runs the gateway for it is most likely a processor and needs a
  contract that says so.
- **Legal basis and notice.** The studio's notice has to say what section 2.11 lists,
  that a hardware identifier is kept, how long (2.10), and that decisions about bans are
  made.
- **Automated decisions.** With `-ban-policy off` (the default) every ban is a person's
  decision. `review` proposes and a person decides. `enforce` makes temporary bans
  without a person, which is an automated decision with a significant effect: the appeal
  path exists (`enforcement.md`), a ban without an end is always a person's, and the
  studio has to tell players how to contest one.
- **Access and portability.** `carthago-gateway player export -data DIR -tenant ID -player HASH [-out FILE]`
  exports everything stored for one player in one studio as JSON in a single read-only
  transaction (OPS-03).
- **Erasure.** `carthago-gateway player erase -data DIR -tenant ID -player HASH [-dry-run] -yes`
  erases one player's sessions, attestations, telemetry, drivers, evidence, gameplay
  summaries, replay links, Oracle scores/verdicts/cases, session labels, behaviour findings,
  player reports, community review records, ban proposals, economy entries/flags (and
  scrubs cross-player `counterparty`/`dirty_from` references), and orphaned device keys
  in one atomic transaction (OPS-03). Preserved on purpose: `bans` and `ban_appeals` (so
  erasure cannot undo a ban), `session_label_audit` (holds no `player_hash`), and the
  hash-chained, HMAC-sealed `dashboard_audit` log (which cannot be rewritten without
  breaking tamper-evidence). The studio's legal review must confirm that retaining ban
  records and immutable audit entries satisfies its legal basis (fraud/abuse prevention
  and legal claims).
- **Minimisation.** Player ids are hashes; scan findings carry no content. The EK hash
  and the device key are identifiers of a PC and so of a household, not only of an
  account (ENF-12).
- **Security of processing.** Sections 2.1 to 2.9.
- **Breach notification.** Section 2.8 says what to assume was read; the 72-hour clock
  is the controller's.
- **Transfers.** The gateway sends nothing anywhere by itself. The external Oracle
  analyst, if switched on, is a transfer to whoever hosts that model.

### 2.13 Secure updates

Exists:

- **Protocol compatibility.** The wire protocol is additive within `v1`, with golden
  vectors both languages check. An SDK of one release works with a gateway of the same or
  a later one, so the order is: gateway first, then game servers, then clients. Both C
  ABIs carry a version and a struct size (`integration.md`, section 7), and a test holds
  the headers to the Rust source.
- **Database.** Migrations run forward at start and refuse a database written by a newer
  gateway.
- **What the gateway knows about a client build.** A studio registers the SDK file it
  ships (`carthago-gateway sdk add`); a session from an unregistered build is visible as
  such and is not treated as cheating.
- **Oracle bundles** are checked against the hashes in their manifest at start, and the
  optional local GGUF model's SHA-256 is re-checked before every runtime start (cryptographic
  signing of `manifest.json` remains open pending an owner release signing key).
- **Client YARA scanning** runs pure-Rust `yara-x` (`pulley` interpreter, no JIT RWX pages)
  strictly over the game process and starts on `TrialByDefault` (`TierSuspicious`,
  `Integrity: false`), so standalone YARA matches never auto-kick or auto-ban.
- **Supply chain.** Go and Rust dependencies are locked; `govulncheck`, `gosec` and
  `cargo audit` run in CI; the workflow actions are pinned by commit.

Missing:

- No release pipeline: nothing builds, checksums or publishes the gateway or the SDK.
- No code signing of the SDK DLL or the gateway (CI-05). An unsigned DLL in a game is
  itself a risk, and Windows reputation checks will flag it.
- No signed update channel for the SDK: the studio ships it inside its own game update.
- The Rust toolchain is not pinned (CI-02), so two builds of one commit can differ.
- A client older than the attestation renewal falls to trust level 1 after fifteen
  minutes (ATT-09). Decide whether ranked queues accept that before updating a gateway
  under old clients.

### 2.14 Deployment rollback

Exists: a backup before the upgrade, and the old binary.

Procedure: stop the new gateway; restore the data directory from the backup taken before
the upgrade; start the old binary. Everything written since that backup is lost: sessions
(players sign in again), evidence, and bans made in between. An older gateway refuses a
database a newer one migrated, so rolling back the binary alone does not work once a
release has a migration.

For the SDK: clients on a newer SDK keep working with the older gateway only if the older
gateway is not older than the SDK's release. Roll back the gateway no further than the
newest SDK in the field.

Missing: down migrations (BE-14); a way to keep what was written since the backup; a
rehearsal.

## 3. The brief's definition of done

| It must demonstrate | State |
| --- | --- |
| A realistic and explicitly documented client trust model | Done: `SECURITY-ARCHITECTURE.md`. It says what the client cannot be trusted for and that none of the mitigations stops a cheat with the game's privilege |
| No automatic permanent bans by default | Done and tested: the default policy bans nobody; an automatic ban is never without an end under any policy (`TestDefaultGatewayBansNobody`, `TestNoPolicyBansWithoutAnEnd`) |
| Secure evidence handling and enforcement | Done on the gateway: tiers, classes, provenance, expiry, corroboration by independent mechanisms, review, appeal, audited override. Open: BE-06, ENF-12, ATT-10 |
| Tested anti-cheat detection logic | Tested against synthetic matches and a corpus of ordinary software. Not tested against a real game or a real cheat |
| Measured false-positive performance | **Not met.** Measured on a simulator only (DET-06). The framework to measure it exists; the data does not |
| Reliable client/gateway communication | Tested on Linux (the client branch also under Wine): reconnect, restart recovery, ordered shutdown, load up to 10,000 simulated sessions on the backend branch and 5,000 at this head. Not run on Windows or over a real network |
| Strong tenant and administrative security | Done and tested for the dashboard, with the limits in `dashboard-security.md`. Passkeys not tried with a real device. Isolation is logical (2.9) |
| Automated CI and regression testing | Written, and every command passes locally on Linux. **Never run on GitHub**; the Windows job has run nowhere |
| Documented operational recovery procedures | Written (`operations.md`, section 2 here). Restart recovery is tested and measured; restore, rotation and rollback were not rehearsed |

## 4. End report

Covers the work from `1eabd3a` (the head when the audit began) to the head this file is in:
phase 1 (audit), phase 2 (evidence and the ban engine, client trust, attestation), phase 3
(detection quality), phase 4 (backend, dashboard, client and integration) and phase 5
(the merge, this document). Checkpoint by checkpoint it is in section 15 of
`SECURITY-AUDIT.md`.

### 4.1 Files changed

From `git diff --stat 1eabd3a` at this head:

| Area | Files | Lines added | Lines removed |
| --- | --- | --- | --- |
| `backend/` (gateway, dashboard, command-line tools, simulators) | 254 | 24,757 | 1,433 |
| `client/` (Rust workspace) | 101 | 13,032 | 1,515 |
| `sdk/` (C and C++ headers and examples, Unity package, Unreal plugin) | 27 | 2,558 | 10 |
| `docs/` | 16 | 3,562 | 62 |
| `.github/` (workflows and their scripts) | 4 | 516 | 0 |
| `proto/` (wire schema and golden vectors) | 6 | 316 | 13 |
| `tools/` | 7 | 283 | 10 |
| `README.md`, `.gitignore` | 2 | 193 | 49 |
| **Total** | **417** | **45,217** | **3,092** |

146 files are new, 270 changed and 1 removed. Of the added lines, 10,167 are in 74 Go
test files.

No model weights, datasets or binaries were added. `BE-01` removed a 28 MB gateway binary
that had been committed. The wire protocol stayed `v1` and every change to it is additive.
The database gained six migrations (33, 34, 40, 50, 51, 52), all forward only.

### 4.2 Vulnerabilities fixed

The audit's index has 107 findings. Their state at this head:

| State | Count | Of which |
| --- | --- | --- |
| Fixed | 60 | 3 Critical, 16 High, 26 Medium, 15 Low |
| Partly fixed | 17 | 4 High, 9 Medium, 3 Low, 1 Info |
| Mitigated, the limit stays | 1 | CLT-07 (High): a user-mode SDK cannot prove itself |
| Documented as an accepted limit | 4 | DET-04 (High), ENF-11, ATT-08 (Low), ATT-06 (Info) |
| Confirmed, no defect | 1 | ML-03 |
| Open | 24 | 15 Medium, 7 Low, 2 Info |

"Fixed" means the code changed and a test in the repository covers the change, except
where the index says otherwise (ATT-05 has no test). It does not mean somebody attacked
the fix.

The Critical and High findings that are fixed:

| Finding | What was wrong | Now |
| --- | --- | --- |
| ENF-01, DOC-01 | Automatic bans were on by default, and the README said the opposite | The default policy bans nobody and proposes nothing |
| ENF-02 | Every ban was permanent and needed no reviewer | An automatic ban always has an end; a ban without one is a person's decision |
| ENF-03 | One client finding was proof | Evidence has tiers and classes; an automatic ban needs corroboration from independent mechanisms |
| ENF-04 | The economy ledger banned on one game-server report | It goes through the same policy as everything else |
| ENF-05 | Evidence never expired and repeats inflated risk | Expiry, and repeats of one finding are one finding |
| ENF-06 | Evidence carried no provenance | Each row records its mechanism, observer and the trust level it was seen at |
| ENF-07 | No approval, no appeal, no record of what a decision rested on | Review, appeal, audited override, and the inputs kept with the decision |
| CLT-01, CLT-02 | A scan that failed, or a client that reported nothing, looked clean | Scanner health is reported and its absence is evidence of its own class |
| CLT-06 | "The channel is authentic" and "the observation is true" were one thing | Told apart in code and in the trust model |
| CLT-09 | The game-server SDK did not bind a token to the player presenting it | `verify_for_player`, and an admission helper |
| ATT-01 | Attestation never expired in a session | The device key signs a fresh nonce every 5 minutes; 15 minutes without one is level 1 |
| DOC-02, DOC-03 | The README named the wrong evidence as automatic and said hardware cheats "are caught" | Corrected |
| BE-01 | A 28 MB gateway binary was committed | Removed and ignored |
| BE-02, BE-03 | Sessions were lost at a restart; shutdown was a 2 s cut | Recovery at start, ordered shutdown |
| DASH-01 | Sensitive actions did not ask for the password again | Confirmation with password and second factor, for a window |

Found and fixed during the work, not in the first audit: RS-05 (a signal taken for a lost
connection), BE-15 (a delayed ban lost its timer at a restart), DASH-11 (wrong two-factor
codes never added up), DASH-12 (an unescaped value in a redirect), BE-16 (two processes
opening a new database together could leave it unopenable).

`gosec` went from 335 findings at checkpoint 3 to 0, with 326 lines annotated one by
one with a reason and no rule or directory excluded. An annotation is a judgement that a
finding is not a defect; each can be read and disputed where it stands.

### 4.3 Features improved

- **Enforcement.** Three policies (`off`, `review`, `enforce`), `off` by default. Evidence
  tiers, classes, provenance, expiry and corroboration. Proposals a person approves,
  appeals, delayed bans, an audited override, `bans list|lift|delay`.
- **Client trust.** Scanner health telemetry, scan challenges the gateway sets, a
  self-check of the SDK's own code, heartbeat accounting, and a written trust model that
  says what none of this can prove.
- **Attestation.** Renewal every five minutes with expiry, the token dated with
  `attested_at`, trust levels that can fall in a session.
- **Detection.** Flag-only trial mode for rules (`-trial-rules`, `-promote-rules`,
  `trial report`), a validation framework with labelled synthetic populations
  (`carthago-validate`), bots out of lobby comparisons, a cross-match baseline rule (on
  trial), corrections for repeated testing, weapon, tick rate and aim assist, a corpus
  test of ordinary software, `carthago-oracle drift`.
- **Gateway.** Sessions recovered after a restart or a kill, ordered shutdown, a bounded
  analysis queue with counted drops, health, readiness and metrics on a separate
  listener, JSON logs, `backup`, `prune` and `-retention-days`, a load tool.
- **Dashboard.** Confirmation before sensitive actions, passkeys as a second factor, a
  cap on sessions per user, sign-in limits that survive a restart, an audit log that is
  hash-chained, sealed and copied to a journal, with `dashboard-audit verify` and a
  retention period.
- **Client and integration.** Reconnect on request, session events, versioned C ABIs for
  the client and a new game-server library, an admission helper with a studio's choice
  between fail open and refusing new players, `docs/integration.md` as the contract, and
  a script that builds and runs the C, C++ and C# examples against a test gateway.
- **CI.** Three workflows (Go, Rust, integration) with format, vet, build, tests, the
  race detector, `govulncheck`, `gosec`, clippy for Linux and Windows targets,
  `cargo audit`, golden vectors, migrations, restart, load smoke and end-to-end jobs.

### 4.4 Tests executed, passed and failed

Run on one Linux x86-64 VM (4 vCPU, 15.6 GiB), Go 1.27.4, Rust 1.100.0, at `2156e39`.
The commits after it change documents only. The commands are the ones the workflows run,
started by hand; the workflows themselves have not run.

| Command | Result |
| --- | --- |
| `gofmt -l .`, `go mod verify`, `go vet ./...`, `go build ./...` | clean |
| `go test -count=1 ./...` | 31 packages pass, none fails, 15 have no tests; 707 tests and subtests pass, 1 skipped, 0 fail (at `1eabd3a`: 434) |
| `go test -race -count=1 -timeout 30m ./...` | 31 packages pass, no data race reported, 12 min 17 s |
| `govulncheck ./...` | no vulnerability in code that is called. One advisory (GO-2026-5932, the `openpgp` package of `golang.org/x/crypto`) is in a required module and in no package the code imports |
| `gosec -exclude-generated ./...` | 0 findings in 227 files; 326 annotated lines |
| `cargo fmt --all -- --check` | clean |
| `cargo clippy --workspace --all-targets -- -D warnings`, on Linux without `sched-spike`, `carthago-attest` and `attest-spike`, and for `--target x86_64-pc-windows-gnu` | clean |
| `cargo test --workspace --locked` with the same three exclusions | 151 pass, 0 fail, 0 ignored (at `1eabd3a`: 97) |
| `cargo audit` | exit 0, 223 crates |
| golden vectors regenerated, `git diff --exit-code` | no change |
| Go and Rust vector tests, the self-check vector in both | pass |
| 5 migration tests; restart tests of the store, bans, gateway and dashboard | pass |
| 4 session-recovery tests in the gateway; `TestGatewayRestartsUnderLiveSessions`, `TestGatewayRecoversAfterAKill`, `TestProcessStopsInOrder` with the gateway binary | pass |
| 5 retention and backup tests | pass |
| `tools/carthago-load.sh --sessions 500 --ramp 250 --hold 15s --hb-interval 2s --hb-timeout 10s --restart` | `RESULT: PASS`: 500 of 500 signed in; handshake p50 2.5 ms, p99 19.3 ms, max 45.1 ms; heartbeat ack p50 0.9 ms, p99 2.5 ms, max 23.4 ms over 3,746 acks; none closed by the gateway; after SIGTERM the next process was ready in 0.07 s and recovered 500 sessions |
| `tools/carthago-e2e.sh` | PASS |
| `tools/carthago-oracle-check.sh` | PASS (stub analyst) |
| `tools/carthago-sdk-check.sh` | `RESULT: PASS`: the C and C++ examples and the C# bindings of the Unity package under Mono, through a session, an admission, a match, a gateway that goes away and comes back, and a kick |
| `carthago-cs16-bridge` built, `TestCSMatchesThroughTheBridge` | pass |
| `carthago-demo -exit` | `RESULT: PASS, 10 of 10 chapters as expected, 17 of 17 dashboard pages show data` |
| `carthago-econ-sim -exit` | `RESULT: 4 of 4 scenarios passed` |
| `carthago-shadow-sim -exit` | `RESULT: 5 of 5 scenes passed` |

Failed: none at this head.

Two things failed on the way and are fixed: `go vet` after the dashboard merge (both
branches had added the same test helper), and the test written for BE-16, run against the
code as it was (the database did not open afterwards).

A run at `0af1c21`, before BE-16 was found, had passed every step up to the demo and was
stopped in its race run to make room for the one above.

Also run by hand, once each, and not part of CI: the restore of a backup with the audit
journal inside and outside the data directory (2.5), and a command-line tool started
during a gateway's first start, 10 times before the fix of BE-16 and 20 times after.

### 4.5 Performance impact

There is no before-and-after comparison: at `1eabd3a` the repository had no load tool, so
nothing measures what the hardening cost against the old gateway. What was measured is the
gateway as it is now, with simulated players on the same machine as the gateway (loopback,
no real network, no scans on the clients).

| Measurement | Where | Result |
| --- | --- | --- |
| 500 players signing in at 250 a second, heartbeats every 2 s, held 15 s | this head (the CI smoke) | handshake p50 2.5 ms, p99 19.3 ms, max 45.1 ms; heartbeat ack p50 0.9 ms, p99 2.5 ms; none lost; gateway 66 MiB resident |
| 5,000 players at 250 a second, heartbeats every 15 s, held 60 s | this head, one run | handshake p50 2.3 ms, p95 3.6 ms, p99 10.9 ms, max 40.5 ms; heartbeat ack p50 1.2 ms, p99 2.2 ms, max 57.2 ms over 20,000 acks; none lost; gateway 343 MiB resident, 20.1 s of CPU; database 15 MB |
| The same | the backend branch before the merge (`e01f53c`), one run | handshake 2.3 / 3.2 / 10.0 / 41.2 ms; ack p99 1.9 ms; 360 MiB. The merge shows no difference outside what one run each can tell |
| 10,000 players at 500 a second, heartbeats every 5 s, held 60 s | the backend branch, one run | handshake p50 1.9 ms, p95 10.2 ms, p99 28.9 ms, max 81.4 ms; ack p99 2.1 ms over 120,000 acks; none lost; 725 MiB |
| Restart with players online (SIGTERM, start on the same data) | this head: 500 and 5,000 players | next process ready after 0.07 s and 0.24 s; all sessions recovered; all players signed in again; handshake p99 afterwards 6.3 ms and 6.2 ms |
| The same with 10,000 players | the backend branch | ready after 0.39 s; 10,000 recovered; handshake p99 afterwards 57.2 ms |
| `prune` of 10,000 ended sessions, `backup` of that 20 MB database | the backend branch | 0.6 s and 0.11 s, with no load on the gateway |
| `carthago_tick` in the game's frame, 200,000 calls | the client branch, on Linux | p50 91 ns, p99 124 to 133 ns, no allocation (`integration.md`, section 8) |
| The test suite | this head | `go test` 131 s; with the race detector 12 min 17 s; `cargo test` 31 s |

Read with care:

- The load tool's players send heartbeats and nothing else. No gameplay, no evidence, no
  dashboard use, and the client and gateway share four cores.
- Above about 1,000 sign-ins a second the handshake queues: 10,000 players asked to sign
  in at 2,000 a second waited a median of 5.1 s (`load-testing.md`). `-max-handshakes`
  bounds it.
- Analysis that cannot keep up is dropped and counted, not delayed; a deployment that
  sees the drop counters rise is under-provisioned for detection even if players notice
  nothing.
- The cost of scans, the self-check and attestation renewal on a player's PC was not
  measured on Windows at all.
- The renewal adds one signature every five minutes per session to the client's TPM or
  software key and one verification to the gateway. Its cost on a physical TPM is not
  known.

### 4.6 Remaining security limitations

Those that follow from the design and will stay (`SECURITY-AUDIT.md`, section 14):

- The client runs in user mode on a machine the player controls. A cheat with the same or
  a higher privilege can read and change the SDK. Scan challenges, the self-check and
  health telemetry raise the cost and make silence visible; they prove nothing (CLT-07).
- No detector for hardware and DMA cheats (DET-09), and none for a second PC or a camera.
- Attestation shows how the PC booted, not what runs on it now, and renewal shows the key
  is still there, not that the boot state is unchanged (ATT-09).
- The game server is trusted: its telemetry, ratings and economy events are taken as
  sent (DET-04).
- Every statistical rule can be wrong about an honest player; that is why none bans.

Those that are open work, most pressing first:

- No false-positive rate on real players for any rule (DET-06); thresholds for scanner
  health chosen, not measured (CLT-16).
- No overlap rotation for `review.key`, `dashboard-secret.key`, or `oracle-pseudonym.key` (BE-07 partial); the software device key is a plain file (CLT-10); review links cannot be revoked (BE-11).
- Player identifiers in logs (OPS-02); legal sign-off on retained ban/audit records after `player erase` (OPS-03).
- A ban by device key hits everybody on a shared PC and is escaped by deleting a file
  (ENF-12). No firmware reference values and no EK revocation check (ATT-03, ATT-04).
- Nothing on the gateway acts when a session's trust level falls (ATT-10).
- Process hardening by the game is not built (CLT-13). Scan challenges cover the SDK's
  own module only and their kinds are not a signed list (CLT-14, CLT-15).
- Lockout can still be used against a user at a new address (DASH-02). The dashboard does
  not label flag-only evidence (DASH-13). The audit journal after a restore (DASH-14).
- Economy writes are not one transaction (BE-06). A device key belongs to the first
  studio that sees it (BE-08). No down migrations (BE-14).
- Findings in a heartbeat over the rate limit are lost, though counted (CLT-11).
- Decoys and the newer gameplay messages are in the Rust game-server SDK only (SDK-03).
- The Rust toolchain is not pinned (CI-02). No code signing (CI-05).
- The cross-match baseline is in memory and empty after a restart (DET-01). The Oracle's
  drift check is not scheduled by the gateway and the dashboard does not show it (ML-01).

### 4.7 Issues requiring manual Windows hardware testing

Nothing below was done. Each needs a person, a real PC and in most cases a real game.

1. **Build and tests with MSVC.** The Windows job of `rust.yml` has run nowhere. Here the
   Windows target was type-checked and linted with the GNU toolchain only.
2. **The SDK in a real game process.** Load the DLL in a 64-bit game on Windows 10 22H2
   and Windows 11 23H2 and 24H2. Frame cost of `carthago_tick`, scan time, memory, and
   behaviour across loading screens, alt-tab, sleep and resume, and a debugger attached by
   a developer.
3. **Scans beside ordinary software.** Discord, OBS, the Steam and GeForce overlays,
   frame-rate tools, antivirus products that hook processes, Steam Input, screen readers
   and other accessibility tools. The corpus test covers what such software is expected
   to trigger, from a description of it, not from running it (DET-08).
4. **Scanner health limits** on slow and busy PCs: staleness, challenge deadlines and
   stall time were chosen at a desk (CLT-16). A wrong limit here becomes evidence against
   honest players with old hardware.
5. **The self-check and scan challenges** against the DLL as shipped, after a game update,
   and with antivirus hooks in the process (CLT-07).
6. **TPM attestation** on Intel PTT, AMD fTPM and discrete TPMs (Infineon, STMicro,
   Nuvoton): EK certificate chains against the shipped roots, TPMs without an EK
   certificate, a firmware TPM after a BIOS update, the time a quote takes, and a PC
   without a TPM (level 1). The AK binding change (ATT-05) has no test at all.
7. **Renewal on a physical TPM**: every five minutes for hours, while the TPM is busy,
   across sleep and resume. A renewal that fails on honest hardware lowers the trust level
   of honest players.
8. **The driver list** on the Windows builds `driver-list.md` names, including those
   where the function returns a signed empty list.
9. **The device key file**: its permissions as created on Windows, roaming profiles, and
   a second Windows user on the same PC (CLT-10, ENF-12).
10. **Reconnect on a real network**: Wi-Fi loss, sleep and resume, a VPN switching, a
    gateway restart seen from a real client, and TLS pinning with a real certificate
    through a rotation with `-tls-backup-pin`.
11. **The PowerShell scripts** (`carthago-e2e.ps1`, `carthago-sample.ps1`,
    `carthago-cs16.ps1`, `carthago-cs16-oracle.ps1`, `carthago-oracle-fetch.ps1`,
    `carthago-tpm-spike.ps1`) and the scripts that need Wine.
12. **The Unity package and the Unreal plugin**: never compiled in either engine.
    The C# bindings ran under Mono on Linux against the Linux libraries, which says
    nothing about Unity's runtime, IL2CPP or a Windows build.
13. **The game-server library** built with MSVC and linked into a dedicated server on
    Windows.
14. **Passkeys with Windows Hello**, a security key and a phone, in Chrome, Firefox and
    Safari, behind an HTTPS proxy. The tests use a software authenticator, and one
    pass was made in headless Chrome with its virtual authenticator.
15. **Pure user-mode hardware/kernel resistance checks on real Windows hardware**
    (`docs/hardware-and-kernel-resistance.md`):
    - Kernel DMA Protection (`NtQuerySystemInformation(SystemDmaGuardPolicyInformation)`
      and PCR 12 `IOMMURequired`) across Intel VT-d and AMD-Vi systems (both enabled and
      disabled firmware states) before enabling `-require-dma-protection=true`.
    - BYOVD `%SystemRoot%\System32\drivers\` read-only SHA-256 hashing alongside an
      official Microsoft Vulnerable Driver Blocklist `SiPolicy` XML passed to
      `-byovd-blocklist`.
    - User-mode mouse Raw Input (`WM_INPUT` `RIDEV_INPUTSINK` on focus) and
      `GetRawInputDeviceList` / `GetRawInputDeviceInfoW` (`RIM_TYPEMOUSE`) across high-poll
      USB mice (1000–8000 Hz), wireless dongles, laptops with touchpads, and KVM switches
      to confirm zero input latency regression and acceptable advisory signal rates.

### 4.8 Not run for other reasons

- **GitHub Actions.** The repository is not pushed from here; no workflow has run.
- **Wine.** The machine the merged head was checked on has none, so
  `carthago-sample-check.sh`, `carthago-cs16-check.sh` and the Windows-target tests the
  client branch ran under Wine were not repeated after the merge.
- **A real game and real players.** Every detection figure is synthetic.
- **A restore on a second machine, a key rotation, a rollback.** Written, not rehearsed.
  The restore was tried on the same machine (2.5).
- **The dashboard by eye.** The pages added in phase 4 pass their markup tests; nobody
  checked their layout and wording on screen.
- **Long runs.** Retention, the audit journal and the load tool ran for minutes, not days.
- **The Oracle with a language model.** The Oracle check ran with the deterministic stub
  analyst. Neither the local model nor a hosted one was called in this run. The new `/oracle`
  intelligence view (Priority Triage Queue, Toggle & Escalation Watchlist, Signal Precision
  Leaderboard, Calibration & Reviewer Agreement Health, ban-learned proposals),
  `carthago-oracle insights` CLI, cross-match trajectories, blind-review session evidence
  briefs, and hardware/kernel signal wiring (`FlagDMAProtection`, `vulnerable_driver`,
  `input_anomaly`, server-only `decoy_interaction`) are verified end-to-end with the stub
  analyst and real PostgreSQL 16 + Valkey (`carthago-demo -exit` 18/18 pages,
  `tools/carthago-oracle-check.sh`).

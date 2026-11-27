# Carthago Watchdog security audit

Audit of branch `carthago-dev` at commit `1eabd3a`, 27 November 2026. Every finding below
was read out of the code at that commit; where a document says something else than the
code does, the document is listed as a defect of its own (section 4).

This file is the working record of the hardening. The status column of the index is kept
up to date as fixes land: `fixed <commit>` names the commit that closed a finding, `partly
<commit>` one that closed a named part of it, and `open` names the phase that owns it.
Section 15 lists the checkpoints: what each fixed, what was run and what was not.

## 1. How to read this

**Severity.**

| Level | Meaning |
| --- | --- |
| Critical | A player can be punished wrongly, or a control the documents promise does not exist, in the default configuration. |
| High | A realistic attacker or an ordinary fault defeats a control, or causes lasting harm, without special access. |
| Medium | A weakness that needs a second condition (a configuration, a compromised studio component, a lucky race) to matter. |
| Low | Hygiene, hardening in depth, or a limit that is small in effect. |
| Info | A limit of the design that has to be documented rather than fixed, or a note. |

**Phases** (brief, section 14). Phase 2 is client trust, attestation, evidence and
enforcement. Phase 3 is detection quality, false positives and the Oracle. Phase 4 is the
Go backend, the Rust client's reliability and the dashboard. Phase 5 is CI, game
integration and production readiness.

**What was run for this audit.** At `1eabd3a`, on Linux x86-64 with Go 1.27.3 and Rust
1.100.0: `go vet ./...` is clean and `go test ./...` passes in all 27 packages that have
tests (434 tests and subtests pass, 1 is skipped, none fails); `cargo test --workspace` with the Linux exclusions the README names passes 97 tests
and fails none; `cargo check --workspace --all-targets --target x86_64-pc-windows-gnu`
passes. Nothing was run on Windows, on a physical TPM, or against a game. The findings
about the Windows scanners, the PCP/TBS attestation code and the C ABI are from reading
the source.

## 2. Headline findings

1. **Automatic bans were on by default and permanent** (ENF-01, ENF-02). `-auto-ban`
   defaulted to `true`. One client-reported finding of a "certain" rule banned the account
   and the device key for good, with no reviewer, while the README promised "No false-ban
   defaults" and that "automatic action is opt-in".
2. **A single finding was treated as proof** (ENF-03, ENF-04). The tier came from the rule
   name alone. Nothing asked for a second, independent signal, where the finding came
   from, or how old it was. The economy ledger banned on one report from a game server.
3. **Evidence never expired and repeated findings inflated risk** (ENF-05). A player
   flagged once stayed flagged for good, and the same finding in ten sessions counted ten
   times.
4. **A broken or absent scanner looked like a clean client** (CLT-01, CLT-02). Scan errors
   were swallowed on the client. A heartbeat with no scheduler summary, no coverage and no
   clock sample produced no evidence at all on the gateway. Where the gateway did notice a
   stalled scanner, it counted that as risk against the player (CLT-05).
5. **Telemetry had no freshness or continuity check above the frame layer** (CLT-03,
   CLT-04). A clock that ran backwards silently reset the speed-hack rule's windows.
6. **Attestation was checked once and never again** (ATT-01). A session kept its trust
   level for as long as it sent heartbeats, and the token did not say when the machine
   was attested.
7. **The game-server SDK did not bind a token to the player who presented it** (CLT-09).
8. Outside phase 2: a 28 MB gateway binary is committed (BE-01); live sessions are not
   recovered after a restart (BE-02); sensitive dashboard actions do not ask for the
   password again (DASH-01); the false-positive figures are from synthetic data only
   (DET-06); nothing prunes evidence, sessions, devices or the audit log (OPS-03).

## 3. Index

| ID | Severity | Finding | Owner | Status |
| --- | --- | --- | --- | --- |
| ENF-01 | Critical | Automatic bans on by default | Phase 2 | fixed 3d5e190 |
| ENF-02 | Critical | Every ban is permanent; an automatic ban needs no reviewer | Phase 2 | fixed 3d5e190 |
| ENF-03 | High | One client finding is treated as proof; no tiers above "certain", no corroboration | Phase 2 | fixed 3d5e190 |
| ENF-04 | High | The economy ledger bans on a single game-server report | Phase 2 | fixed 3d5e190 |
| ENF-05 | High | Evidence never expires; repeated findings inflate risk | Phase 2 | fixed 3d5e190 |
| ENF-06 | High | Evidence carries no provenance | Phase 2 | fixed 3d5e190 |
| ENF-07 | High | No reviewer approval, no appeal, no record of a decision's inputs | Phase 2 | fixed 3d5e190 |
| ENF-08 | Medium | A reviewer can ban for good on no evidence; no audited override | Phase 2 | fixed 3d5e190 |
| ENF-09 | Medium | An automatic ban labels 30 days of sessions as confirmed cheating | Phase 2 | fixed 3d5e190 |
| ENF-10 | Medium | A lift needs no reason and the command line's lift bypasses the dashboard's rules | Phase 2 | fixed 3d5e190 |
| ENF-11 | Low | `-auto-kick` acts on a single client finding | Phase 2 | documented 4b60c1d (the behaviour is unchanged, off by default) |
| ENF-12 | Medium | A device-key ban refuses every account on a shared PC, and a software key is replaced by deleting a file | Phase 5 | open |
| CLT-01 | High | Scan failures never reach the gateway | Phase 2 | fixed 294a9a4, 85d07be, 61e96a0 for a pass that could not observe at all; a pass that read some targets and not others still counts as complete (phase 4) |
| CLT-02 | High | A client that reports no scanner state is treated as clean | Phase 2 | fixed 85d07be, 61e96a0 |
| CLT-03 | Medium | No heartbeat sequence above the frame layer; gaps and dropped analyses are invisible | Phase 2 | fixed 85d07be, 61e96a0 |
| CLT-04 | Medium | No staleness check; a backwards clock silently resets the clock rules | Phase 2 | fixed 85d07be, 61e96a0 |
| CLT-05 | Medium | Scanner health counts as risk against the player | Phase 2 | fixed 3d5e190, 61e96a0 |
| CLT-06 | High | Transport authenticity and observation authenticity are not told apart | Phase 2 | fixed 3d5e190, 61e96a0, 4b60c1d (the limit itself stays, section 14) |
| CLT-07 | High | The SDK does not check itself (user-mode limit) | Phase 2, set 2 (mitigations; the limit stays) | mitigated 294a9a4, 85d07be, 61e96a0; the limit stays; Windows code not run |
| CLT-08 | Medium | Test hooks reachable in shipped builds | Phase 4 | open |
| CLT-09 | High | The game-server SDK does not bind a token to the player | Phase 2 | fixed 472a4a6 |
| CLT-10 | Medium | The software device key is a plain file | Phase 4 | open |
| CLT-11 | Low | The heartbeat rate limiter discards findings | Phase 4 | partly 61e96a0 (the dropped heartbeats are counted and shown; their findings are still lost) |
| CLT-12 | Medium | The kick channel fails open | Phase 5 | open |
| ATT-01 | High | Attestation never expires in a session; the token does not date it | Phase 2 | fixed 481e966, 08264c4 (the device key signs a fresh nonce every 5 minutes; without a valid answer for 15 the session is at level 1; the token carries `attested_at`). The boot measurements are not quoted again (ATT-09). The signing code in the Windows client was not run |
| ATT-02 | Medium | Trust levels do not say what they do not prove | Phase 2 | fixed d6dff5d (table with a "does not show" column in `docs/SECURITY-ARCHITECTURE.md`; the dashboard texts say it too) |
| ATT-03 | Medium | No reference values for firmware PCRs | Phase 5 | open |
| ATT-04 | Medium | No EK revocation check; TPM firmware version unused | Phase 5 | open |
| ATT-05 | Low | A new AK replaces the stored one before the device key is certified by it | Phase 2 | fixed 08264c4; no automated test, it needs a solved EK challenge from a TPM or a simulator |
| ATT-06 | Info | Attestation can be relayed from another machine (user-mode limit) | Phase 2 (documented) | documented d6dff5d; the limit stays. Renewal keeps the attested PC in the loop for the whole session and nothing more |
| ATT-07 | Low | The spike's HTTP verifier keeps enrollments without bound | Phase 4 | open |
| ATT-08 | Low | Trust level 1 is a claim, and reads like a grade | Phase 2 (documented) | documented d6dff5d (level 1 is described as a claim in the documents and on the dashboard; its number is unchanged) |
| DOC-01 | Critical | README: "No false-ban defaults", "automatic action is opt-in" | Phase 2 | fixed 8656ab0 |
| DOC-02 | High | README names the wrong evidence as what acts automatically | Phase 2 | fixed 8656ab0 |
| DOC-03 | High | README says hardware and DMA cheats "are caught" | Phase 2 | fixed 8656ab0 |
| DOC-04 | Medium | README states a 1 in 1,000 false-positive rate without saying it is synthetic | Phase 3 | open |
| DOC-05 | Medium | `dashboard-security.md`: "one reviewer action so far" | Phase 4 | fixed 8656ab0 |
| DOC-06 | Low | `dashboard-security.md`: "every form carries a token" | Phase 4 | open |
| DOC-07 | Low | `proto/README.md` says the gateway checks the client timestamp | Phase 2 | fixed 4b60c1d |
| DOC-08 | Low | Stale comments: dashboard "read-only", store "Postgres follows", session "obfuscated" key | Phase 4 | open |
| DOC-09 | Medium | README: attestation "proves" boot state, with no word on what it leaves unproven | Phase 2 | fixed 8656ab0, d6dff5d |
| DET-01 | High | Time-to-damage baseline is the same lobby | Phase 3 | open |
| DET-02 | Medium | Headshot rule: repeated testing, crude MMR curve, no weapon or mode | Phase 3 | open |
| DET-03 | Medium | Snap rule: no sensitivity, FOV, device or high-tick normalisation | Phase 3 | open |
| DET-04 | High | All gameplay telemetry, MMR and economy events are trusted from the game server | Phase 3 | open |
| DET-05 | Medium | Decoy fairness depends on rules the gateway cannot verify | Phase 3 | open |
| DET-06 | High | Every false-positive figure is from synthetic data | Phase 3 | open |
| DET-07 | Medium | No flag-only mode for a new rule | Phase 3 | open |
| DET-08 | Low | Overlay allowlist matches base names; injected-input rule hits accessibility tools | Phase 3 | open |
| DET-09 | Info | No detector for hardware or DMA cheats | Phase 3 | open |
| ML-01 | Medium | No drift monitoring; rollback is manual | Phase 3 | open |
| ML-02 | Medium | Oracle figures read as production figures | Phase 3 | open |
| ML-03 | Info | The Oracle cannot ban or kick; the CS2CD dataset is not in the repository | n/a | confirmed |
| BE-01 | High | A 28 MB gateway binary is committed | Phase 5 | fixed 21ff044 (history not rewritten) |
| BE-02 | High | Live sessions are not recovered after a restart | Phase 4 | open |
| BE-03 | High | Shutdown is a 2 s cut; timers outlive the database | Phase 4 | open |
| BE-04 | Medium | `/healthz` is always "ok"; no readiness, no metrics | Phase 4 | open |
| BE-05 | Medium | The gateway listener lacks the dashboard's HTTP limits | Phase 4 | open |
| BE-06 | Medium | Economy writes are not one transaction | Phase 4 | open |
| BE-07 | Medium | No rotation for identity, token or review keys | Phase 5 | open |
| BE-08 | Medium | A device key belongs to the first tenant that sees it | Phase 4 | open |
| BE-09 | Medium | Heartbeat analyses and Oracle events are dropped silently under load | Phase 4 | open |
| BE-10 | Low | Notice signing under the session lock | Phase 4 | open |
| BE-11 | Medium | Review links cannot be revoked | Phase 4 | open |
| BE-12 | Low | Reports are limited per reporter, not per server key | Phase 4 | open |
| BE-13 | Low | `-tls-dev-cert` is accepted on a public address | Phase 4 | open |
| BE-14 | Info | Migrations have no down path; one writer connection | Phase 5 | open |
| RS-01 | Medium | `set_activity` can block the game thread | Phase 4 | open |
| RS-02 | Medium | No reconnect; a dropped connection ends the session | Phase 4 | open |
| RS-03 | Low | The C header is kept in step by hand | Phase 5 | open |
| RS-04 | Low | `lock().unwrap()` in the companion's scan path | Phase 4 | open |
| DASH-01 | High | Sensitive actions do not ask for the password again | Phase 4 | open |
| DASH-02 | Medium | Lockout can be used against a user | Phase 4 | open |
| DASH-03 | Medium | Sign-in limits live in memory and are wiped when their table fills | Phase 4 | open |
| DASH-04 | Medium | No Host allowlist is required off loopback; invite links trust `Host` | Phase 4 | open |
| DASH-05 | Low | Earlier reset links stay valid | Phase 4 | open |
| DASH-06 | Low | The demo sign-in form has no CSRF token | Phase 4 | open |
| DASH-07 | Low | No cap on concurrent sessions; idle rows linger | Phase 4 | open |
| DASH-08 | Low | The audit "Changes" tab leaves out shadow, community and map actions | Phase 4 | open |
| DASH-09 | Low | Two-factor store calls are keyed by user id only | Phase 4 | open |
| DASH-10 | Medium | No passkeys; audit log has no export, retention or outside anchor | Phase 4 | open |
| CI-01 | High | No CI at all | Phase 5 | partly b74c0a4 (workflows added; never run on GitHub) |
| CI-02 | Medium | No pinned Rust toolchain; the lock file needs a recent Cargo | Phase 5 | open |
| CI-03 | Medium | No dependency audit for Go or Rust | Phase 5 | fixed b74c0a4, 3a9b7d1, 706e0a0 |
| SDK-01 | Info | No Unity or Unreal integration; one C header | Phase 5 | open |
| SDK-02 | Medium | The sample builds with the test hooks on by default | Phase 5 | open |
| OPS-01 | Medium | No backup or restore procedure for the data directory | Phase 5 | open |
| OPS-02 | Medium | Player identifiers in logs, with no retention guidance | Phase 5 | open |
| OPS-03 | High | Evidence, sessions, devices, attestations, bans and the audit log are never pruned | Phase 5 | open |
| OPS-04 | Medium | No incident, key-compromise or rollback runbook | Phase 5 | open |
| CLT-13 | Medium | The process hardening a game can switch on itself is unfinished | Phase 4 | open: it did not fit set 3. Every part is Windows-only and needs tests per title (overlays, input methods, engines with a JIT), none of which could be run here |
| CI-04 | Medium | gosec reports 301 findings (334 at checkpoint 2, 335 at checkpoint 3); the job is red until they are triaged | Phase 4 | open |
| CLT-14 | Low | Scan challenges are authenticated by the session channel only; the kinds a client answers are fixed in the SDK, not a signed list | Phase 4 | open |
| CLT-15 | Medium | Scan challenges cover the SDK's own module only, not the game's code; no honey values; the companion does not check the SDK from outside | Phase 4 | open |
| CLT-16 | Medium | The limits of the health signals (staleness, challenge deadlines, stall time) are chosen, not measured on real PCs | Phase 3 | open |
| ATT-09 | Medium | Renewal proves the TPM-held key is at hand, not the boot state: PCRs are quoted at the handshake only, and a client from before the request falls to level 1 after 15 minutes | Phase 5 | open |
| ATT-10 | Low | Nothing on the gateway acts on a trust level that dropped (queues and bans do not read it), and the client is told only by its new token: the SDK's own status calls keep the handshake's level and flags | Phase 4 | open |
| CI-05 | Low | Documents and plans assume Microsoft's signing service, which does not accept Tunisia | Phase 5 | open |

## 4. Documents against code

Each of these is a defect in its own right: an operator who trusts the document
configures the product wrongly.

**DOC-01 (Critical).** `README.md:47` has a feature row "No false-ban defaults", and
`README.md:605-608` says "Automatic action is opt-in". `backend/cmd/carthago-gateway/main.go:115`
declared `-auto-ban` with default `true`, and lines 218-230 wired the ban service into
the pipeline and the economy ledger when it was set. A gateway started as the README's
quick start shows banned accounts and device keys by itself. *Remediation:* default off,
behind an explicit policy (ENF-01); rewrite both passages from the code.

**DOC-02 (High).** `README.md:605-608` says automatic action is "limited to critical
integrity evidence, which today means two things: a writable executable region that
carries a PE header, and a clock that runs at a different rate". Those two are what
`-auto-kick` acts on. What banned was a different set (`backend/internal/analyzer/tiers.go:31-48`):
`renderer_replaced`, `foreign_module`, `code_changed`, `mapped_image`, `external_writer`,
`known_cheat` and three economy rules. *Remediation:* document both lists from the code.

**DOC-03 (High).** `README.md:16-17` and `README.md:598-601` say kernel, DMA and
hardware cheats "can't hide their effects on gameplay, so they are caught by the
server-side behavioural rules". The behavioural rules flag for review and can be evaded by
play that stays inside human ranges; `docs/driver-list.md:108` says DMA hardware is out of
scope; there is no hardware detector in the code. *Remediation:* say that behaviour
analysis raises the cost and produces review flags, and that no user-mode product detects
every hardware cheat.

**DOC-04 (Medium).** `README.md:40` gives the information-leak rule's false-positive rate
as 1 in 1,000 player-matches. `backend/internal/knowledge/segment.go:57-59` calls that a
target, fitted on the synthetic simulator. See DET-06.

**DOC-05 (Medium).** `docs/dashboard-security.md:149-152` says a reviewer has one action,
labelling. `backend/internal/dashboard/dashboard.go:220-252` gives a reviewer ban, lift,
shadow-pool ban-now and release, known-cheat add, remove, approve and dismiss, report
state, community decide and calibration.

**DOC-06 (Low).** `docs/dashboard-security.md:98-99` says every form that changes
something carries a token. The demo-key form does not
(`backend/internal/dashboard/templates/login.html:23-27`); it relies on the same-origin
check.

**DOC-07 (Low).** `proto/README.md` ("Sealed frames") says the plaintext repeats `seq`,
`session_id` and a timestamp "and the gateway checks that they match". The gateway checked
`seq` and `session_id` (`backend/internal/gateway/client.go:95`) and never read
`client_ts_ms`.

**DOC-08 (Low).** `backend/internal/dashboard/dashboard.go:1-5` calls the dashboard
read-only apart from labelling. `backend/internal/store/store.go:1-3` says Postgres
follows; the product must not require it. `client/crates/carthago-core/src/session.rs:41`
says the pinned key is "embedded and obfuscated in production builds"; nothing obfuscates
it.

**DOC-09 (Medium).** `README.md:19-20` says the TPM quote "prove[s] Secure Boot, HVCI, no
test signing and no kernel debugger". It proves what the firmware and boot loader measured
at boot of the machine that holds the TPM. It says nothing about the game process, about
drivers loaded later (the driver list covers part of that), or about whether the session
runs on that machine at all (ATT-06). *Remediation:* a trust-model document that
separates device identity, boot state and runtime integrity.

Checked and found consistent: `-auto-kick` is off by default; the Oracle, player reports,
community review and behaviour findings never call the ban service or a kick; statistical
rules are never of the banning tier; the dashboard's password, session, cookie, CSRF,
two-factor and audit claims other than DOC-05 and DOC-06; the string `cs2cd` appears
nowhere in the repository.

## 5. Evidence and the ban engine (brief, section 4)

**Status after checkpoint 1 (`3d5e190`).** ENF-01 to ENF-10 are closed; how the engine
works now is in `docs/enforcement.md`. In short: the ban policy is off unless the operator
names one; under a policy the gateway proposes a ban or makes a temporary one (at most 30
days) and never one without an end; only strong integrity and ledger evidence counts, by
default from two independent mechanisms; statistical, behavioural, advisory and health
evidence is not read by the decision; evidence carries provenance, is counted once and
expires; reviewers confirm, approve, reject, lift with a note and decide appeals; a ban
without an end needs strong evidence or an audited admin override. What is left open
here, on purpose:

- The decision records the session's trust level and does not weigh it. Evidence from a
  level 0 client counts like evidence from an attested one. To be revisited with set 3.
- The tiers are a structure, not a measurement: no false-positive rate has been measured
  for the strong rules on real players (DET-06).
- The mechanisms are independent in how they observe, not in what causes them: one
  program that tampers with the game can trip two. Corroborated is not proof.
- ENF-11 (kicks) and ENF-12 (device-key bans on shared PCs) are unchanged.

The findings below are kept as they were found at `1eabd3a`.

**ENF-01 (Critical). Automatic bans on by default.**
*Files:* `backend/cmd/carthago-gateway/main.go:115,218-230`; `backend/internal/pipeline/pipeline.go:389-391,492-494`; `backend/internal/bans/bans.go:99-164,184-191`.
*Impact:* a default gateway bans by itself. See DOC-01.
*Remediation:* no automatic enforcement unless the operator names a policy; log the
policy in force at start; tests that the default bans nobody.

**ENF-02 (Critical). Every ban is permanent, and an automatic one needs no reviewer.**
*Files:* `backend/internal/store/bans.go:14-48` (no expiry field); `backend/internal/bans/bans.go:130-155`.
*Impact:* a false positive of one scan rule costs a player the account and the PC (the
device key is banned with it) until somebody notices and lifts it by hand.
*Remediation:* bans carry an expiry; what the gateway does by itself is temporary at
most; a ban without an end needs a named person; tests that no automatic path produces a
ban without an end.

**ENF-03 (High). One client finding is treated as proof.**
*Files:* `backend/internal/analyzer/tiers.go:9-107`; `backend/internal/pipeline/pipeline.go:368-391`.
*Impact:* two tiers, suspicious and certain, decided by the rule's name. One heartbeat
carrying one finding of a "certain" rule is enough. The client is the least trustworthy
part of the system: a scanner bug, a signature check that fails on an honest mod, or
malware on the player's PC produces such a finding as easily as a cheat does.
*Remediation:* advisory, suspicious, strong, corroborated and conclusive tiers;
corroborated and conclusive are never properties of one row but of several independent
ones; statistical and behavioural rules barred from the automatic path by class as well
as by tier.

**ENF-04 (High). The economy ledger bans on a single game-server report.**
*Files:* `backend/internal/economy/economy.go:300-353`; `backend/internal/analyzer/tiers.go:41-46`.
*Impact:* `economy_balance_mismatch`, `economy_no_source` and `economy_unknown_source`
were of the banning tier. A game server that forgets to report one credit, reports an
event twice or misspells a source name bans the player. The ledger sees a studio's own
bookkeeping, not the player's machine.
*Remediation:* the ledger's findings go through the same policy as everything else and
never corroborate themselves.

**ENF-05 (High). Evidence never expires; repeated findings inflate risk.**
*Files:* `backend/internal/pipeline/pipeline.go:162-173,375-388,632-637` (the per-session `seen` map, dropped after ten idle minutes and on restart); `backend/internal/store/sqlite_evidence.go:98-103,225-241` (risk is `SUM(score × weight)` over every row ever stored).
*Impact:* the same unsigned DLL reported in each of ten sessions is ten times the risk.
After a gateway restart the same session reports everything again. A player flagged in
January is flagged in December.
*Remediation:* a fingerprint per finding; one row per session and fingerprint, counted
once per player; a lifetime per evidence class, after which a row is history and counts
for nothing.

**ENF-06 (High). Evidence carries no provenance.**
*Files:* `backend/internal/store/evidence.go:11-31` (`Source` is `client` or `gameplay`); `backend/migrations/sqlite/0003_detections.sql`.
*Impact:* a row does not say who observed it (the in-process scanner, the companion, the
gateway itself from a Windows-signed driver list, a game server, the ledger), what trust
level the session had, or which scan mechanism produced it. Without that, independence
cannot be judged and a decision cannot be explained.
*Remediation:* store observer, mechanism, tier, class, session trust level and expiry
with every row.

**ENF-07 (High). No reviewer approval, no appeal, no record of a decision's inputs.**
*Files:* `backend/internal/bans/bans.go`; `backend/internal/dashboard/bans.go`; `backend/migrations/sqlite/0022_bans.sql`.
*Impact:* a ban row keeps a rule name and 280 characters of summary. Which evidence rows
it rested on, which policy was in force and what tier was reached is not kept, so the
decision cannot be replayed. There is nothing between "no ban" and "banned": no proposal
a reviewer approves. A banned player is shown a reference and has nowhere to send it.
*Remediation:* a decision record with the policy and the evidence as it stood (kept even
if the evidence rows are later pruned); proposals that a reviewer approves or rejects;
appeals with a state and a decision by somebody other than the person who banned.

**ENF-08 (Medium). A reviewer can ban for good on no evidence.**
*Files:* `backend/internal/dashboard/bans.go:56-93`.
*Impact:* any reviewer account bans any session's account and device key permanently
with an optional reason. There is no distinction between a judgement call and a ban on
strong evidence, and no audited override.
*Remediation:* a ban without an end needs strong evidence on record, or an admin's
override with a written reason that is audited as such; otherwise a reviewer's ban is
temporary.

**ENF-09 (Medium). An automatic ban labels 30 days of sessions as confirmed cheating.**
*Files:* `backend/internal/learning/learning.go:48-125`.
*Impact:* a false automatic ban writes "confirmed cheat" labels into the Oracle's
training data. Lifting removes them, but only if somebody lifts.
*Remediation:* labels follow a person's decision: an automatic ban labels nothing until a
reviewer confirms it.

**ENF-10 (Medium). A lift needs no reason.**
*Files:* `backend/internal/dashboard/bans.go:176-199`; `backend/cmd/carthago-gateway/bans.go`.
*Impact:* a reversal is recorded but need not say why. `bans lift -all` on the command
line lifts every ban of a tenant in one audited line each.
*Remediation:* a reason on every reversal; keep the audit entries.

**ENF-11 (Low). `-auto-kick` acts on a single client finding.**
*Files:* `backend/internal/pipeline/pipeline.go:503-513`.
*Impact:* off by default, and a kick is recoverable (the player reconnects). Noted so
that the limit is documented.

**ENF-12 (Medium). Device-key bans and shared machines.**
*Files:* `backend/internal/store/sqlite_bans.go:80-88`; `client/crates/carthago-core/src/device.rs:136-147`.
*Impact:* a ban by device key refuses every account that later plays on that PC (a
household, an internet café). For a software key the ban is also empty: deleting one file
under `%LOCALAPPDATA%` gives a new key. The ban row records which kind of key it was
(`device_tpm`), and nothing acts on that.
*Remediation (policy, phase 5):* let a studio choose whether software keys are banned at
all, and show sibling accounts before a device ban.

## 6. Client trust and telemetry (brief, section 2)

**Status after checkpoint 2 (`b1e400f`).** CLT-01 to CLT-06 and CLT-09 are closed as far
as user mode allows, and the three mitigations for CLT-07 are in. How it works now is in
`docs/SECURITY-ARCHITECTURE.md` and `proto/README.md` ("Heartbeat continuity and
freshness", "Scanner state", "Scan challenges"). In short:

- A scan job reports a pass that could not observe apart from one that did, with a reason,
  and whether it cannot work on the system at all. The heartbeat carries those counts and
  the state of the scanner. The gateway derives a coverage level for every session (full,
  degraded, none, unknown), stores it with the telemetry and shows it with its reasons on
  the session page. A client that says nothing about its scanner is unknown, not clean.
- Heartbeats are numbered per session and echo the gateway's latest timestamp. A gap, a
  repeat, a stale or unknown echo, and heartbeats the gateway itself discarded are each
  recorded. A stale or repeated heartbeat does not feed the clock and stall rules. A client
  clock that goes back is recorded instead of being silently excused.
- The SDK compares its own code sections and export directory with its file, and reads
  the scan worker's suspend count from another thread. The gateway sends scan challenges
  (run this job now; a keyed digest of this random range of the SDK's code) bound to a
  fresh nonce and a deadline, and judges the answers against the heartbeat's own counters
  and against the SDK build the studio registered.
- Every one of these is evidence of class `health` at tier advisory. It adds no risk, is
  not read by the ban policy, raises no notice and kicks nobody.
  `TestScannerHealthNeverReachesEnforcement` runs every such signal under the most
  aggressive policy the gateway has (enforce, one strong finding, kicks and notices on)
  and checks that nothing is banned, proposed, kicked or told, with a control showing that
  the same setup does ban on one strong integrity finding.
- The game-server SDK has `verify_for_player`, which refuses a valid token issued to
  another player; the stub and the C++ sample use it.

What is left open, on purpose or for lack of means:

- **None of the Windows client code of this set was run.** The scan jobs' failure
  reports, the self-check job, the answers to challenges inside the game process and the
  suspend-count read are type-checked for `x86_64-pc-windows-gnu` and linted, nothing
  more. The digests are tested on Linux against a synthetic PE image on both sides
  (`proto/testvectors/selfcheck.json`); that a real `carthago_sentinel.dll` loaded by
  Windows gives the digest the gateway computes from its file is **untested**. If the
  loader changes bytes this code does not undo (anything besides base relocations and the
  import table), an honest client would be recorded as `scan_challenge_mismatch`. That is
  a health note and cannot ban, and it would be visible on the first real run.
- A cheat with the game's privilege defeats all of it (CLT-07, section 14).
- A pass that could read some of its targets and not others still counts as a completed
  pass (CLT-01, rest). The companion's scans (`external.rs`) report no failures yet.
- CLT-14: a challenge is authenticated by the session channel, which is bound to the
  pinned gateway identity. It is not signed by a key kept offline. Because a challenge is
  data of two fixed kinds and the client executes nothing from the gateway, a stolen
  gateway gains only the ability to ask those two questions.
- CLT-15: the code challenge covers the SDK's module. Extending it to the game's own
  executable needs reference hashes per game build from the studio. Honey values and a
  check of the SDK by the companion from outside were not built.
- CLT-16: the heartbeat timeout plus 10 s for staleness, 30 s and 2 min challenge
  deadlines and 20 s for a stalled worker are choices. How often an honest PC under load
  crosses them is not measured. The cost of a wrong one is a line on the session page.
- CLT-08, CLT-10, CLT-12 and the rest of CLT-11 are unchanged.

The findings below are kept as they were found at `1eabd3a`.

**CLT-01 (High). Scan failures never reach the gateway.**
*Files:* `client/crates/carthago-scan/src/jobs/*.rs`, `external.rs`, `win.rs` (errors end in `continue` or an early return); `client/crates/carthago-sched/src/job.rs` (a job can report a finding or nothing); `proto/carthago/v1/handshake.proto:377-382` (`JobCoverage` has runs, overruns, quarantined).
*Impact:* access denied, a failed snapshot or an unreadable module is the same on the
wire as "scanned, nothing found". Whoever can make a scan fail makes the client look
clean.
*Remediation:* a job reports failed and unavailable passes; the heartbeat carries those
counts and a status per job; the gateway keeps them and shows them.

**CLT-02 (High). A client that reports no scanner state is treated as clean.**
*Files:* `client/crates/carthago-core/src/lib.rs:422-428,495-530` (a scheduler that fails to start is a log line; the heartbeat then has no `sched` and no `coverage`); `backend/internal/analyzer/heartbeat.go:71-120` (every rule is skipped when its input is absent).
*Impact:* a session whose heartbeats carry nothing produces no evidence and no mark. The
simulated client in `backend/internal/sim/simclient` is such a session.
*Remediation:* the client says what state its scanner is in; the gateway derives a
coverage level for every session (full, degraded, none, unknown), stores it, and raises
advisory evidence when coverage is missing or shrinks.

**CLT-03 (Medium). No heartbeat sequence above the frame layer.**
*Files:* `backend/internal/gateway/client.go:86-100` (frames are strictly sequential, which is sound); `backend/internal/gateway/limits.go:745-772` and `client.go:609-617` (a heartbeat over the rate limit is acknowledged and discarded); `backend/internal/pipeline/pipeline.go:318-324` (a full queue drops the analysis).
*Impact:* a heartbeat that the gateway discards is gone with its findings, and neither
side records that there was one. Coverage counters that go backwards, or a scan job that
disappears from the list, go unnoticed.
*Remediation:* a telemetry sequence number in the heartbeat, checked for gaps and
regressions; coverage compared with the previous heartbeat.

**CLT-04 (Medium). No staleness check; a backwards clock resets the clock rules.**
*Files:* `backend/internal/analyzer/heartbeat.go:122-126,131-136,160-164`.
*Impact:* `client_ts_ms` is never read. Nothing bounds how old the observations in a
heartbeat are when it arrives. A sample whose counters went backwards is taken for a
restart and starts the window again; inside one session those counters cannot go
backwards, so a client that wants to avoid `time_source_divergence` (which needs two
windows in a row) sends one such sample per window.
*Remediation:* the client echoes the gateway's last timestamp, which bounds how old a
heartbeat can be; a stale heartbeat does not count as a heartbeat; a clock that goes
backwards or repeats inside a session is recorded as replayed telemetry instead of being
excused.

**CLT-05 (Medium). Scanner health counts as risk against the player.**
*Files:* `backend/internal/analyzer/heartbeat.go:91-107`; `backend/internal/store/evidence.go:118-124`.
*Impact:* `scanner_stalled` is medium severity with score 0.6, a risk of 1.8, above the
1.5 at which a player is listed as flagged. A PC under load, or an antivirus that
suspends a thread, flags its owner.
*Remediation:* a health class of evidence that is advisory, adds no risk, never
corroborates anything and cannot reach enforcement; the coverage level carries the
information instead.

**CLT-06 (High). Transport authenticity and observation authenticity are not told apart.**
*Files:* `backend/internal/pipeline/pipeline.go:401-404`; `backend/internal/analyzer/analyzer.go:48-73`.
*Impact:* the AEAD channel proves that a heartbeat came from the holder of the session
keys and was not altered on the way. It does not prove that what the heartbeat says was
observed, or observed on this machine. The code used the first as if it were the second:
a "certain" finding from a software-key, trust-0 session was worth the same as one from
an attested machine, and nothing recorded which it was.
*Remediation:* keep the session's trust level and the observer with every row; make the
trust model explicit in `docs/SECURITY-ARCHITECTURE.md`; never let one self-reported row
be conclusive.

**CLT-07 (High, user-mode limit). The SDK does not check itself.**
*Files:* `client/crates/carthago-sentinel`, `carthago-core` (no self-hash, no check for suspended threads, no check of its own exports).
*Impact:* a cheat in the same process can patch the scanner, suspend its worker while
the SDK thread keeps sending heartbeats, or feed it false results. The gateway's
stalled-scanner rule catches the crudest form (no worker CPU while frames advance).
*Remediation:* this cannot be closed from user mode and must not be claimed. Set 2 of
phase 2 adds what raises the cost of tampering and makes it visible, each as a signal of
the class `health` that can never reach the ban path by itself: self-checks of the SDK
(a hash of its own code, a check of its own exports, a suspended scan worker), scan
challenges from the gateway bound to a fresh nonce with a deadline, and coverage tracking
on the gateway. A cheat with the same privilege that studies the SDK can answer all of
them correctly; a cheat in the kernel can show the scanner one memory and run another.
The helper service and the enclave are not built.

**CLT-13 (Medium). The process hardening a game can switch on itself is unfinished.**
*Files:* `client/crates/carthago-harden` (the `Basic` and `Strict` profiles; dynamic-code
prohibition, control-flow guard and the launcher's process DACL are left out).
*Impact:* the cheapest injection routes stay open where a title could close them.
*Remediation:* `Strict` where the title allows it, dynamic-code prohibition and CFG per
engine, a restrictive process DACL set by the launcher; report the applied mask (already
done). None of it stops a process that holds a write handle or runs as administrator.
Owner: set 3 of phase 2 if it fits after the attestation work, otherwise phase 4.

**CLT-08 (Medium). Test hooks reachable in shipped builds.**
*Files:* `client/crates/carthago-core/src/lib.rs:296-300` (`suppress_heartbeats` is public in every build); `client/crates/carthago-sentinel/Cargo.toml:13-15`; `sdk/native/sample/CMakeLists.txt:10` (dev hooks default ON).
*Remediation:* gate the hook behind the feature in `carthago-core` too; default the
sample to OFF; a CI check that a release DLL exports no `carthago_dev_*`.

**CLT-09 (High). The game-server SDK does not bind a token to the player.**
*Files:* `client/crates/carthago-server/src/verify.rs:106-122`; `client/examples/gs-stub/src/main.rs:190-206`.
*Impact:* `Verifier::verify` checks the signature, issuer, tenant, lifetime and trust
level and returns the claims. Nothing compares `player_hash` with the player who
presented the token, and the stub admits on the token alone. A token handed to another
player, or stolen, admits that player until it expires.
*Remediation:* a verification call that takes the expected player and fails closed; the
stub and the documents use it.

**CLT-10 (Medium). The software device key is a plain file.**
*Files:* `client/crates/carthago-core/src/device.rs:136-147`.
*Impact:* copied, it is the same device elsewhere; deleted, it is a new device. This is
why a software key is trust level 0. *Remediation (phase 4):* DPAPI protection raises the
cost slightly; the honest fix is that policy never relies on a software key.

**CLT-11 (Low).** A heartbeat over the rate limit is acknowledged and dropped, with any
findings in it (`backend/internal/gateway/client.go:609-617`). The client has already
removed them from its queue.

**CLT-12 (Medium, documented design).** `client/crates/carthago-server/src/lib.rs:5-6`:
while the game server's connection to the gateway is down it keeps admitting verified
tokens and receives no kicks. *Remediation (phase 5):* an option to fail closed after a
grace period.

## 7. Attestation (brief, section 3)

**Status after checkpoint 3 (`d6dff5d`).** ATT-01, ATT-02 and ATT-05 are closed, ATT-06
and ATT-08 are documented. How it works now is in `docs/SECURITY-ARCHITECTURE.md` ("Trust
levels", "Expiry and renewal") and `proto/README.md` ("Renewal during the session"). In
short:

- Every five minutes (`-reattest-every`) the gateway sends a session with a TPM device key
  a fresh 32-byte nonce. The device key signs a digest of the session id and the nonce.
  One nonce is open at a time, it is used once, it has a deadline, and an answer to a
  nonce that is not open is not looked at.
- The token carries `attested_at`. When no valid answer has come for fifteen minutes
  (`-attest-max-age`), or an answer's signature is not the device key's, the session gets
  the flag `attestation_expired`, which caps it at level 1, a new token at once, a new
  state on the dashboard and a `TrustUpdate` to the game servers watching it. A later
  valid answer restores the level the same way. A game server can set its own limit
  (`Verifier::with_max_attestation_age`).
- A PC without a TPM is at level 0 as before and is never asked. A TPM that cannot sign
  says so and is asked again after a pause. Neither fails the session.
- The lapse is evidence of class `health` at tier advisory (`attestation_expired`,
  `reattest_failed`): no risk, no kick, no ban, proven by
  `TestScannerHealthNeverReachesEnforcement` and `TestHealthRulesAreAdviceInTheTable`.
- A newly enrolled AK is written to the device row only once it has certified the device
  key (ATT-05).

What it does not do, and what stays open:

- ATT-09: the renewal is a signature by the TPM-held key, not a new quote. The boot
  measurements are from the handshake; they describe the boot, and a reboot ends the
  session, but nothing later in the session is measured. A client built before the
  request does not answer and is at level 1 after fifteen minutes.
- ATT-06: the request can be forwarded to a clean PC with a TPM, which has to stay online
  for the whole session. Nothing in user mode prevents that.
- ATT-10: nothing on the gateway acts on a level that dropped. The studio sees it on the
  dashboard and the game server is told; queues and bans do not read it. The client gets
  the new token, but the level and flags the SDK reports to the game are still those of
  the handshake.
- ATT-03, ATT-04, ATT-07 are unchanged.
- The five and fifteen minutes are chosen, not measured: how long a TPM signature takes
  under load on real PCs is unknown here (CLT-16 applies to these limits as well).
- No trust level says that a player is not cheating, and attestation does not show that a
  running user-mode process is uncompromised.

What is sound: the quote and the device-key certification are bound to
`SHA-256("carthago/v1/quote" || transcript)`, and the transcript covers a fresh 32-byte
server nonce and the session id, so evidence from another handshake does not verify
(`backend/internal/protocol/handshake.go:70-73`, `backend/internal/attest/handshake.go:91-123`).
The quote must select exactly the eight Windows PCRs in the SHA-256 bank, each supplied
once; the event log must replay to them and cover every PCR that is not at its reset
value; PCR 12 events are checked for type and digest before the boot flags are read; the
AK must be restricted, fixed to its TPM and bound to the EK by a challenge only that EK
can answer; level 2 and above need an EK certificate chain verified in this handshake to
a bundled manufacturer root. A missing TPM, a refused quote or a failed check lowers the
level and never fails the handshake.

**ATT-01 (High). Attestation never expires in a session.**
*Files:* `backend/internal/gateway/client.go:375-380,619-629`; `backend/internal/protocol/token.go:30-40`.
*Impact:* the quote is verified once. Every renewed token repeats the trust level and
flags of the handshake for as long as heartbeats arrive, hours or days later, and the
token has no claim that says when the attestation was made. A game server cannot apply
its own maximum age. If the session keys leave the attested machine (ATT-06), nothing
ever asks the TPM again.
*Remediation:* record when a session was attested; put it in the token; give attestation
a maximum age; before it runs out, challenge the client with a fresh single-use nonce
over the sealed channel and verify new evidence; when it runs out without renewal, lower
the trust level in the next token.

**ATT-02 (Medium). Trust levels do not say what they do not prove.**
*Files:* `backend/internal/protocol/trust.go:21-27`; `proto/README.md` (session token).
*Impact:* a studio reading "trust level 3" may take it for "this player is not
cheating". It means: this device key is held by a TPM whose manufacturer certified it,
and that machine booted Windows with Secure Boot, HVCI and code integrity on and
debugging off. *Remediation:* trust-level definitions with a "does not prove" column.

**ATT-03 (Medium). No reference values for firmware PCRs.**
*Files:* `backend/internal/attest/handshake.go:205-257`.
*Impact:* PCRs 0, 2 and 4 are replayed and otherwise not judged. Firmware that measures
itself honestly but is malicious passes. Secure Boot state comes from PCR 7 events.
*Remediation (phase 5):* optional allowlists per platform are a large maintenance
burden; document the limit first.

**ATT-04 (Medium). No EK revocation; TPM firmware unused.**
*Files:* `backend/internal/attest/ek.go`; `backend/internal/attest/ekroots/`.
*Impact:* a manufacturer's revoked EK certificate, or a TPM firmware with a known key
leak, is trusted as any other. `TpmEnrollment.tpm_firmware` is a client claim that is
length-checked and then ignored.

**ATT-05 (Low). A new AK replaces the stored one before the device key is certified by it.**
*Files:* `backend/internal/gateway/client.go:433-441,459-463`.
*Impact:* the stored AK and EK of a device row are overwritten as soon as the EK
challenge is solved, even if the certification of the device key by that AK then fails.
Only the holder of the device's private key can do this, to its own row; the next
handshake of the real TPM enrolls again. *Remediation:* bind the new AK only when the
device key is certified by it.

**ATT-06 (Info, user-mode limit). Attestation can be relayed.**
*Impact:* a cheater can run the handshake on a clean, attested PC and play on another,
either by forwarding the TPM requests or by moving the session keys, which live in
ordinary process memory. Nothing in user mode prevents this. Periodic re-attestation
(ATT-01) forces the clean machine to stay online and in the loop; behaviour analysis is
indifferent to it. This has to be stated in the trust model.

**ATT-07 (Low).** `backend/internal/attest/verifier.go:150-164,245-247`: the HTTP verifier
used by `cmd/attest-spike` keeps every enrollment in a map for the life of the process.
It is not part of the gateway.

**ATT-08 (Low).** Trust level 1 means "the client says its key is a TPM key". Any client
can say so. `backend/internal/protocol/trust.go:23` names it honestly; the dashboard shows
it as a level above 0.

## 8. Detection quality, false positives, the Oracle (brief, sections 5 to 7; phase 3)

**DET-01 (High).** `backend/internal/analyzer/gameplay.go:394-419`: `time_to_damage`
compares a player with the other players of the same match (at least 3 players, 12
samples). Other cheaters, bots or a stacked lobby move the baseline both ways.
*Remediation:* a baseline across matches by skill tier; exclude bots.

**DET-02 (Medium).** `backend/internal/analyzer/gameplay.go:337-365`,
`analyzer.go:93-97`: the headshot test is repeated after every batch; the MMR curve is a
straight line clamped at both ends; weapon, mode and latency are not inputs; MMR comes
from the game server. The "1 in 5,000" in the comment is from 200,000 simulated coin
flips (`falsepositive_test.go:75-98`).

**DET-03 (Medium).** `angle_snap` uses fixed degrees per tick, scaled only below 64 Hz;
no sensitivity, field of view or input device.

**DET-04 (High).** Aim tracks, visibility, sounds, map geometry (unless pinned), MMR and
economy events are taken from the game server as true. That is a reasonable trust
boundary for a studio's own server and it is nowhere written down as one.

**DET-05 (Medium).** `docs/decoys.md` rules 4 to 8 (culling, audio, damage) are the
game's to keep; the gateway cannot check them. A game that breaks them shows decoys to
honest players or produces misleading evidence.

**DET-06 (High).** Every numeric rate in the repository comes from the simulator:
headshot (`analyzer.go:93-97`), leak and decoy target 1e-3 (`knowledge/segment.go:57-59`,
`README.md:40`, `docs/decoys.md:99-104`), live alert (`knowledge/alert.go:15-20`), Oracle
AUC (`docs/oracle.md:160-178`). `docs/oracle.md` and `docs/decoys.md` say so; the README
row does not. No real-match validation exists. *Remediation:* a validation framework
with honest-player data; until then every figure is labelled synthetic.

**DET-07 (Medium).** A rule missing from `ruleTier` is suspicious, which is safe, but
there is no way to run a new rule silently and compare it before it reaches the
dashboard's risk.

**DET-08 (Low).** The overlay allowlist matches base names (`analyzer.go:115-135`);
`injected_input` fires on Steam Input, remote play and accessibility tools (low
severity, documented in the rule).

**DET-09 (Info).** No detector for DMA or other hardware cheats exists, and none can be
complete from user mode. See DOC-03.

**ML-01 (Medium).** `backend/internal/oracle`: no drift monitoring; going back to an
earlier bundle is replacing a directory.

**ML-02 (Medium).** `docs/oracle.md:160-178` reports AUC 0.9965 on synthetic data; the
caveat is twenty lines further down and not on the dashboard.

**ML-03 (Info, confirmed).** Oracle scores are written to their own table, are not part
of risk, and no code path from them reaches a ban or a kick. Training data is the
simulator plus labels a studio exports. The CS2CD dataset is not referenced anywhere.

## 9. Go backend (brief, section 8; phase 4)

**BE-01 (High).** `backend/carthago-gateway` is a tracked 28,762,910-byte ELF binary with
debug information. `.gitignore` does not cover it. Binaries must not be committed.
*Remediation:* remove it from the tree, ignore build output under `backend/`, decide
whether to rewrite history.

**BE-02 (High).** `backend/internal/gateway/sessions.go:43-58`: the session manager
starts empty. Rows with state `active` stay in the database after a restart, the
dashboard counts them as online, and no deadline or kick exists for them.

**BE-03 (High).** `backend/cmd/carthago-gateway/main.go:258-263,464-468`: shutdown gives
both servers 2 seconds. Heartbeat and ban timers are not stopped before the store
closes.

**BE-04 (Medium).** `backend/internal/gateway/gateway.go:216`: `/healthz` writes "ok"
without looking at anything. No readiness endpoint, no metrics.

**BE-05 (Medium).** `main.go:245`: the gateway's `http.Server` sets only
`ReadHeaderTimeout`; the dashboard's (line 463) also sets read, write and idle timeouts
and a header limit.

**BE-06 (Medium).** `backend/internal/economy/economy.go:204-290`: ledger entry, flag and
ban are separate statements.

**BE-07 (Medium).** `backend/internal/gateway/keys.go`: one identity key, one token key,
one review key, no overlap period. Only TLS pins rotate.

**BE-08 (Medium).** `backend/migrations/sqlite/0001_init.sql:3-15`,
`backend/internal/gateway/client.go:237-244`: `device_id` is a global primary key; the
second tenant to see a device key is refused.

**BE-09 (Medium).** `backend/internal/pipeline/pipeline.go:318-324`,
`backend/internal/oracle/engine.go:155-164`: a full queue drops heartbeat analyses and
Oracle events; a counter exists in the process and is logged once a minute.

**BE-10 (Low).** `backend/internal/gateway/sessions.go:126-155`: an Ed25519 signature is
made while the manager's lock is held.

**BE-11 (Medium).** `backend/internal/review/token.go`: review links are bearer
capabilities with an expiry and a single vote; they cannot be revoked.

**BE-12 (Low).** `backend/internal/reports/reports.go`: limits are per reporter id, which
the game server chooses.

**BE-13 (Low).** `main.go:321-339`: `-tls-dev-cert` (self-signed, ten years) is accepted
on a public address.

**BE-14 (Info).** Migrations run in a transaction each and refuse a newer database;
there is no down path; SQLite has one connection.

Sound as found: constant-time comparison of server keys, duplicate keys refused, demo
keys refused off loopback, TLS 1.3 only, WAL with a busy timeout, size limits on every
endpoint, tenant checks on every game-server path.

## 10. Rust client reliability (brief, section 9; phase 4)

**RS-01 (Medium).** `client/crates/carthago-core/src/lib.rs:251-255`: `set_activity`
takes the scheduler lock that `heartbeat()` holds while it drains findings.

**RS-02 (Medium).** `lib.rs:647-661`: a lost connection ends the session; the game must
call `begin_session` again.

**RS-03 (Low).** `sdk/native/include/carthago_sentinel.h:1-3`: the header is written by
hand and no test compares it with the Rust source.

**RS-04 (Low).** `client/crates/carthago-scan/src/external.rs:247-256`: `lock().unwrap()`
where the rest of the client absorbs a poisoned lock.

Sound as found: panics do not cross the C boundary; a panicking scan job is quarantined
and the others continue; the game thread's `tick` never blocks; TLS is pinned by public
key and `ws://` is refused off loopback.

## 11. Dashboard (brief, section 10; phase 4)

**DASH-01 (High).** Ban, lift, shadow pool, user management, known-cheat list, economy
limits and map uploads do not ask for the password again
(`backend/internal/dashboard/users.go`, `bans.go`, `shadow.go`, and others). Disclosed in
`docs/dashboard-security.md`.

**DASH-02 (Medium).** `backend/internal/dashboard/limits.go:129-162`: five failures lock
an account for a doubling time, also for the right password.

**DASH-03 (Medium).** `limits.go:103-117,136-144`: limits are in memory; when the address
table reaches 10,000 entries it is cleared, which removes every live throttle.

**DASH-04 (Medium).** `backend/cmd/carthago-gateway/main.go:420-431`,
`backend/internal/dashboard/users.go:91-99`: off loopback, with no `-dashboard-host`,
the Host header is not checked and invite links are built from it.

**DASH-05 (Low).** `users.go:328-340`: issuing a reset link does not revoke earlier ones.

**DASH-06 (Low).** See DOC-06.

**DASH-07 (Low).** No cap on sessions per user; idle sessions are refused but their rows
stay until the absolute expiry.

**DASH-08 (Low).** `backend/internal/dashboard/audit.go:36-40`: the "Changes" filter
omits `shadow.`, `community.` and `map.`.

**DASH-09 (Low).** `backend/internal/store/sqlite_auth.go:116-154`: two-factor and
recovery-code statements take a user id without the tenant.

**DASH-10 (Medium).** No WebAuthn. The audit log is append-only by trigger and
hash-chained, which resists careless tampering; it has no export, no retention and no
copy outside the database.

Sound as found: argon2id, session ids hashed at rest and rotated at sign-in, CSRF tokens
on account forms, role and tenant checks on every route with tests that enumerate the
routes, sealed authenticator secrets with single-use codes, strict CSP.

## 12. CI, integration, operations (brief, sections 11 to 13; phase 5)

**CI-01 (High).** The repository has no `.github` directory and no other CI.
*Status:* `b74c0a4` brings in three workflows (`.github/workflows/go.yml`, `rust.yml`,
`integration.yml`, described in `docs/ci.md`). They have never run on GitHub, because
nothing is pushed; section 15 lists what the same commands gave on a Linux machine. The
Windows job (`cargo build` and `cargo test` on `windows-latest`) has run nowhere.

**CI-02 (Medium).** No `rust-toolchain.toml`. `client/Cargo.lock` resolves crates that
need the 2024 edition; Cargo 1.83 fails on it. `backend/go.mod` names Go 1.27.3.

**CI-03 (Medium).** Nothing runs `govulncheck`, `cargo audit` or `cargo deny`.
*Status:* the Go and Rust workflows run `govulncheck` and `cargo audit`. Both were red on
`1eabd3a` (GO-2026-6859 in `net/http` of Go 1.27.3; RUSTSEC-2026-0594 in `cookie` and
RUSTSEC-2026-0592 in `url`) and pass after `3a9b7d1` (Go 1.27.4) and `706e0a0`.

**CI-04 (Medium). gosec reports 301 findings.** `gosec -exclude-generated ./...` (v2.30.0)
at checkpoint 1: G115 integer conversions 183, G104 unhandled errors 63, G304 file path
from a variable 18, G703 9, G202 6, G306 5, G124 4, G301 3, G101 2, G204 2, G710 2, G404
1, G118 1, G705 1, G505 1; 196 high, 42 medium, 63 low by gosec's own grading. Two were
in code of checkpoint 1 and are fixed (`531d786`, an ignored error of `SetPolicy`;
`7773223`). Of the 57 others in files checkpoint 1 touched, none was found to be a real
defect: the path findings are the operator's own command-line arguments, G202 is a
constant SQL fragment, G118 is the shutdown goroutine, the two G101 are a description and
the test vector `v4.public.example`, and the G115 conversions are of values the gateway
produced or bounds elsewhere. The rest has not been read one by one. The job stays red
until phase 4 triages them: fix, annotate with a reason, or exclude a rule for the whole
tree with the reason written down. Nothing was annotated or excluded to make it green.

**CI-05 (Low). Signing assumptions.** Microsoft's signing service (Trusted Signing) does
not accept an individual in Tunisia. No document touched so far assumed it; a plan or
document that does has to be corrected when it is touched, and enclave signing (which
depends on the same service) is not available to this project today.

**SDK-01 (Info).** Integration is one C header, a Rust server crate, a C++ sample and
the Counter-Strike 1.6 kit. Unity and Unreal are named as "coming" in the README.

**SDK-02 (Medium).** See CLT-08: the sample's CMake defaults the dev hooks to ON.

**OPS-01 (Medium).** No documented backup or restore of the data directory (database,
WAL, identity, token, review and dashboard keys).

**OPS-02 (Medium).** Player hashes, session ids and remote addresses are logged; no
guidance on log retention.

**OPS-03 (High).** Gameplay batches, replays, behaviour findings and reports are pruned
(`backend/internal/pipeline/pipeline.go:650-668`). Evidence, sessions, devices,
attestations, telemetry, bans, labels and the audit log are kept for good. For a product
that processes data about players in the EU this needs a retention policy and a way to
erase a player.

**OPS-04 (Medium).** No runbook for a key compromise, an incident or a rollback.

## 13. Missing tests found by the audit

- No test that a default gateway bans nobody (ENF-01). *Added at checkpoint 1:*
  `TestDefaultPolicyBansAndProposesNothing`, `TestServiceDefaultBansNobody`,
  `TestDefaultGatewayBansNobody`, `TestBanPolicyFlags`.
- No test that statistical, behavioural, advisory or health evidence cannot reach a ban,
  other than by rule name (`backend/internal/analyzer/tiers_test.go`). *Added:*
  `TestUncertainEvidenceNeverCounts`, `TestNoPolicyBansWithoutAnEnd`,
  `TestEnforceBansAreTemporary`, `TestStoreRefusesAutomaticBanWithoutEnd`,
  `TestPermanentBanNeedsEvidenceOrOverride`, `TestLedgerFindingsGoThroughThePolicy`.
- No test of evidence expiry or duplicate counting (there was neither). *Added:*
  `TestDuplicatesAndExpiryCountForNothing`, `TestEvidenceCountsOnce`,
  `TestEvidenceProvenanceAndDurableDedup`.
- No test of a heartbeat with no scanner state, of a backwards clock inside a session,
  or of a telemetry gap. *Added at checkpoint 2:*
  `TestAClientThatSaysNothingIsUnknownNotClean`, `TestScannerProblemsAreCoverageNotGuilt`,
  `TestAClockThatGoesBackIsRecorded`, `TestAStaleHeartbeatDoesNotMoveTheCounters`,
  `TestHeartbeatNumbering`, `TestHeartbeatFreshness`, `TestRunJobChallenge`,
  `TestSelfCodeChallenge`, `TestChallengeNobodyAnswersIsMissed`, `TestChallengesOverTheWire`,
  `TestHeartbeatAnswerLimits`, `TestScannerHealthNeverReachesEnforcement`,
  `TestStaleHeartbeatsDoNotFeedTheClockRules`, `TestCoverageIsRecordedWithTheTelemetry`,
  `TestHealthRulesAreAdviceInTheTable`, `TestSessionPageShowsScanCoverage`,
  `TestSDKBuilds`, `TestSDKCommand`, the `sdkref` tests, and in Rust the scheduler's
  `tests/coverage.rs`, `carthago-scan`'s `selfcheck` and `link` tests and
  `binds_the_token_to_the_player`.
- Still missing: any test of the Windows scan jobs themselves (they need Windows), and a
  test of the code digest against a module loaded by the Windows loader.
- No test of attestation age; no test that a missing TPM gives level 0 or 1 through the
  whole handshake with a P-256 software key labelled as TPM beyond
  `TestTPMKeyWithoutAttestationGetsTrustLevel1`. *Added at checkpoint 3:*
  `TestReattestKeepsAnAnsweringSessionAtItsLevel`,
  `TestReattestExpiresWithoutAnAnswerAndRecovers`,
  `TestReattestRefusesWhatIsNotTheDeviceKeysAnswer` (a replayed, foreign, late or wrongly
  signed answer), `TestReattestPausesAfterARefusal`, `TestReattestByKindOfKey` (a software
  key is never asked and stays at 0; a TPM key without attestation stays at 1),
  `TestReattestOverTheWire` (token, stored session, game-server channel and evidence),
  `TestReattestAnswerLimits`, `TestAttestRenewalFlags`,
  `TestSessionPageShowsAttestationRenewal`; in Rust `attestation_age_and_expiry` and the
  `reattest_digest` vector.
- Still missing: a test of the AK binding (ATT-05) and of the whole TPM path, which need a
  TPM or a simulator; any run of the Windows client's signing with a TPM key.
- No test file for `backend/internal/gateway/sessions.go`, `keys.go`, `ingest.go`.
- No test that the C header matches the Rust ABI.
- No migration test that walks every numbered migration from an empty database and from
  each earlier version (the Oracle and auth migrations have their own).

## 14. Limits that will remain

These follow from running in user mode and are to be documented, not papered over:

- A cheat with the same or higher privilege than the game can lie to, suspend or patch
  the scanner (CLT-07). The self-checks and scan challenges of checkpoint 2 raise what
  that costs and make the simple ways visible; a cheat that keeps a clean copy of the
  SDK's code, or leaves the worker running and hides from it, answers them correctly.
- A valid signature on telemetry says who sent it, not that it is true (CLT-06).
- TPM attestation says how a machine booted, not what runs in the game process, and it
  can be relayed from another machine (ATT-06).
- Hardware and DMA cheats are outside what any user-mode component can observe
  (DET-09). Behaviour analysis on the server is the only signal and it is statistical.
- No rate of false positives is known for real players (DET-06).

## 15. Checkpoints

Each checkpoint lists what was fixed, what was run with its result, and what was not run.
"Not run" means exactly that: no result is known.

### Checkpoint 1: evidence and the ban engine, CI brought in (`7773223`)

**Commits.** `3d5e190` the engine; `8656ab0` documents and scripts; `b74c0a4` merge of the
CI workflows; `8d09f03` gofmt of one file; `b5b429b` `cargo fmt --all`, formatting only;
`3a9b7d1` Go 1.27.4 and a tidy `go.mod`; `706e0a0` `cookie` and `url` updated in
`Cargo.lock`; `21ff044` the tracked gateway binary removed and ignored; `531d786`,
`7773223` two findings of gosec in code of this checkpoint.

**Fixed.** ENF-01 to ENF-10, DOC-01, DOC-02, DOC-03, DOC-05, BE-01, CI-03; partly CI-01
and DOC-09. See the index and the status paragraph of section 5.

**Run on Linux x86-64, Go 1.27.4, Rust 1.100.0, at `531d786`** (the commands of the three
workflows, by hand; `7773223` after it removes one line and was covered by the race run):

| Command | Result |
| --- | --- |
| `gofmt -l .`, `go mod verify`, `go vet ./...`, `go build ./...` | clean |
| `go test -count=1 ./...` | 28 packages pass, none fails; 468 tests and subtests pass, 1 skipped, 0 fail |
| `go test -race -count=1 -timeout 30m ./...` | 28 packages pass, no data race reported, 10 min 56 s |
| `govulncheck ./...` (v1.10.0) | no vulnerability in code that is called |
| `gosec -exclude-generated ./...` (v2.30.0) | **fails**: 301 findings (CI-04) |
| `cargo fmt --all -- --check` | clean |
| `cargo clippy --workspace --all-targets --locked` with the Linux exclusions, `-D warnings` | clean |
| the same for `--target x86_64-pc-windows-gnu`, whole workspace | clean |
| `cargo test --workspace --locked` with the Linux exclusions | 97 pass, 0 fail |
| `cargo audit` (0.23.0) | no advisory |
| golden vectors regenerated, `git diff --exit-code` | no change |
| 6 Go vector tests, 4 Rust vector tests | pass |
| 5 migration tests, 4 restart tests (by name, `.github/scripts/go-named-tests.sh`) | pass |
| `tools/carthago-e2e.sh` | PASS |
| `tools/carthago-oracle-check.sh` | PASS |
| `carthago-cs16-bridge` built, `TestCSMatchesThroughTheBridge` | pass |
| `carthago-demo -exit` | `RESULT: PASS, 10 of 10 chapters as expected, 17 of 17 dashboard pages show data` |
| `carthago-econ-sim -exit` | `RESULT: 4 of 4 scenarios passed` |
| `carthago-shadow-sim -exit` | `RESULT: 5 of 5 scenes passed` |

`govulncheck` has to be run with a Go 1.27.4 installed as a normal `GOROOT`. With the
toolchain Go downloads into the module cache it fails to load the standard library; the
workflow uses `actions/setup-go`, which installs it the normal way.

**Not run.**

- The workflows on GitHub Actions: nothing is pushed.
- Anything on Windows: the MSVC build, the Windows-only crates' tests (`carthago-core`,
  `carthago-sentinel`, `carthago-attest`), `tools/carthago-sample.ps1`,
  `tools/carthago-cs16.ps1`, `tools/carthago-e2e.ps1`. The two scripts changed in this
  checkpoint (they now pass the ban policy to the gateway) were edited without a
  PowerShell to run them.
- `tools/carthago-sample-check.sh` and `tools/carthago-cs16-check.sh`: they need Wine,
  which this machine does not have. Both were edited for the new ban policy.
- Anything with a physical TPM.
- The new dashboard forms (confirm, proposals, appeals, admin override) in a browser.
  Their handlers are tested over HTTP in `backend/internal/dashboard`.

### Checkpoint 2: client trust and telemetry (`b1e400f`)

**Commits.** `294a9a4` scan jobs report what they could not observe, and the worker
answers challenges; `7cc960a` the reference digests in Go; `85d07be` the wire fields and
the client side; `61e96a0` the gateway's link layer, the health rules, coverage, the store
of SDK builds and the dashboard; `472a4a6` a game server accepts a token only for the
player it names; `338c3ea` the vector check in CI; `4b60c1d` documents; `b1e400f` two
corrections found by the run below.

**Fixed.** CLT-01 (for a pass that could not observe at all), CLT-02 to CLT-06, CLT-09,
DOC-07; CLT-07 mitigated with all three measures (self-checks, scan challenges, coverage),
the limit itself stays; ENF-11 documented; CLT-11 partly. New and open: CLT-14, CLT-15,
CLT-16. See the index and the status paragraph of section 6.

**Found by the run and corrected in `b1e400f`.**

- `carthago-demo -exit` failed at `4b60c1d` (9 of 10 chapters): the simulated client
  answered challenges only for its own five jobs, so a story that names other jobs drew a
  `scan_challenge_declined` record that the last chapter did not expect. The simulated
  client now answers for the jobs its heartbeat reports. No rule and no expectation of the
  demo was changed.
- The staleness limit was three heartbeat intervals plus 10 s, which is shorter than the
  heartbeat timeout in a configuration with a short interval, so a client that was only
  silent could be recorded as stale. The limit is now the larger of three intervals and
  the heartbeat timeout, plus 10 s. With the defaults (15 s, 45 s) it is 55 s as before.

**Run on Linux x86-64, Go 1.27.4, Rust 1.100.0.** At `b1e400f` unless the row says
otherwise:

| Command | Result |
| --- | --- |
| `gofmt -l .`, `go mod verify`, `go vet ./...`, `go build ./...` | clean |
| `go test -count=1 ./...` | 29 packages pass, none fails; 525 tests and subtests pass, 1 skipped, 0 fail |
| `go test -race -count=1 -timeout 30m ./...` at `4b60c1d` | all packages pass, no data race reported, 10 min 15 s |
| `go test -race -count=1` for `internal/gateway`, `internal/analyzer`, `internal/sdkref` at `b1e400f` | pass, no data race reported |
| `govulncheck ./...` | no vulnerability in code that is called |
| `gosec -exclude-generated ./...` | **fails**: 334 findings (CI-04). The 33 new ones are in files of this set: integer conversions of enum values and of values checked against a limit first (G115), and paths the operator gives the command line (G703). None was judged a defect |
| `cargo fmt --all -- --check` | clean |
| `cargo clippy` with the Linux exclusions, and for `--target x86_64-pc-windows-gnu`, `-D warnings` | clean |
| `cargo test --workspace --locked` with the Linux exclusions | 113 pass, 0 fail |
| `cargo audit` | no advisory |
| golden vectors regenerated, `git diff --exit-code` | no change |
| Go and Rust vector tests, with the new scan challenge vector on both sides | pass |
| 5 migration tests, 4 restart tests | pass |
| `tools/carthago-e2e.sh` | PASS |
| `tools/carthago-oracle-check.sh` | PASS |
| `carthago-cs16-bridge` built, `TestCSMatchesThroughTheBridge` | pass |
| `carthago-demo -exit` | `RESULT: PASS, 10 of 10 chapters as expected, 17 of 17 dashboard pages show data` |
| `carthago-econ-sim -exit` | `RESULT: 4 of 4 scenarios passed` |
| `carthago-shadow-sim -exit` | `RESULT: 5 of 5 scenes passed` |

The full race run was not repeated after `b1e400f`; that commit changes one comparison in
`internal/gateway/link.go` and the simulated client.

**Not run.**

- Every part of this set that runs in the game process on Windows: the failure reports of
  the scan jobs, the self-check job (code sections, exports, suspend count of the worker),
  and the answers to challenges. That code is type-checked and linted for
  `x86_64-pc-windows-gnu` and nothing more. In particular, the digest of a code range of a
  module loaded by the real Windows loader has not been compared with the digest the
  gateway computes from the file; the two are compared only on the synthetic image of the
  test vector.
- The workflows on GitHub Actions, the PowerShell scripts, the scripts that need Wine,
  anything with a physical TPM: as at checkpoint 1.
- The coverage block of the session page in a browser. It is tested over HTTP.
- No measurement of how often the health signals fire for honest players on real PCs
  (CLT-16).

### Checkpoint 3: attestation (`d6dff5d`)

**Commits.** `481e966` the wire messages, the digest, the token claim and the flag, in Go
and Rust with their vectors, and the client's answer; `08264c4` the gateway's renewal, the
expiry, the health rules, the dashboard, the flags of the command line, and ATT-05;
`d6dff5d` documents.

**Fixed.** ATT-01, ATT-02, ATT-05 (without a test), DOC-09; ATT-06 and ATT-08 documented.
New and open: ATT-09, ATT-10. CLT-13 (process hardening by the game) did not fit and is
open for phase 4. See the index and the status paragraph of section 7.

**Run on Linux x86-64, Go 1.27.4, Rust 1.100.0, at `d6dff5d`:**

| Command | Result |
| --- | --- |
| `gofmt -l .`, `go mod verify`, `go vet ./...`, `go build ./...` | clean |
| `go test -count=1 ./...` | 29 packages pass, none fails; 544 tests and subtests pass, 1 skipped, 0 fail |
| `go test -race -count=1 -timeout 30m ./...` | 29 packages pass, no data race reported, 10 min 15 s |
| `govulncheck ./...` | no vulnerability in code that is called |
| `gosec -exclude-generated ./...` | **fails**: 335 findings (CI-04). The one new finding is the conversion of the request's deadline to milliseconds in `internal/gateway/reattest.go` (G115); the deadline is one minute or three heartbeat intervals. Not judged a defect |
| `cargo fmt --all -- --check` | clean |
| `cargo clippy` with the Linux exclusions, and for `--target x86_64-pc-windows-gnu`, `-D warnings` | clean |
| `cargo test --workspace --locked` with the Linux exclusions | 114 pass, 0 fail |
| `cargo audit` | no advisory |
| golden vectors regenerated, `git diff --exit-code` | no change |
| Go and Rust vector tests, with the renewal digest and the token with `attested_at` on both sides | pass |
| 5 migration tests, 4 restart tests | pass |
| `tools/carthago-e2e.sh` | PASS |
| `tools/carthago-oracle-check.sh` | PASS |
| `carthago-cs16-bridge` built, `TestCSMatchesThroughTheBridge` | pass |
| `carthago-demo -exit` | `RESULT: PASS, 10 of 10 chapters as expected, 17 of 17 dashboard pages show data` |
| `carthago-econ-sim -exit` | `RESULT: 4 of 4 scenarios passed` |
| `carthago-shadow-sim -exit` | `RESULT: 5 of 5 scenes passed` |

**Not run.**

- The client's answer to a renewal request (`carthago-core`, Windows-only): type-checked
  and linted for `x86_64-pc-windows-gnu` and nothing more. The gateway's tests answer with
  a P-256 key in software, which the gateway cannot tell from a TPM key by its type or
  its signature. No renewal has been made by a physical TPM, so how long it takes and how
  it behaves while the TPM is busy are not known.
- The change to the AK binding (ATT-05) has no test: reaching it needs a solved EK
  challenge, which needs a TPM or a simulator.
- The workflows on GitHub Actions, the PowerShell scripts, the scripts that need Wine,
  the dashboard in a browser: as at checkpoints 1 and 2.

**Open after phase 2.** Everything marked open in the index. Of what phase 2 touched:
CLT-13 (process hardening), CLT-14 to CLT-16, the rest of CLT-01 and CLT-11, CLT-08,
CLT-10, CLT-12, ATT-03, ATT-04, ATT-07, ATT-09, ATT-10, ENF-11 (documented, unchanged),
ENF-12, and the gosec findings (CI-04).

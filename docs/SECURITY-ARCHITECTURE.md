# Security architecture

What each part of Carthago Watchdog trusts, what it can establish, and what it cannot. The
findings behind this document, with their status, are in
[`SECURITY-AUDIT.md`](SECURITY-AUDIT.md). The rules for evidence and bans are in
[`enforcement.md`](enforcement.md). The wire format is in
[`../proto/README.md`](../proto/README.md).

## The parts and who runs them

| Part | Runs on | Trusted by the gateway for |
| --- | --- | --- |
| Gateway (Go, PostgreSQL + River + optional Valkey) | the studio's server | everything it verifies itself: signatures, tokens, the ledger, its own clock |
| Game server with the server SDK | the studio's server | match telemetry and economy events, authenticated with the tenant's server key |
| Dashboard | the studio's server, used by reviewers | reviewers' decisions, under their accounts and roles |
| Client SDK (Rust, inside the game process) | the player's PC | nothing by itself: it reports, and the gateway decides what a report is worth |
| Companion (`carthago-sentinel`, the CS 1.6 companion) | the player's PC, outside the game process | the same as the client SDK |
| TPM and Windows boot measurements | the player's PC | how the PC was started and that a key lives in a TPM, when the attestation verifies |

The client SDK and the companion run in user mode with the privilege of the player. There
is no kernel driver. A cheat that runs with the same privilege, or a higher one, can read
and change what they do. Nothing in this design claims otherwise, and every rule that
leads to a ban is written with that in mind.

## Two different kinds of authenticity

**Transport authenticity** is what the session channel gives. After the handshake every
frame is sealed with keys derived from an exchange the gateway signed and the device key
answered. Frames carry a sequence number and the session id, so a frame cannot be forged,
replayed, reordered or moved to another session. This establishes that a heartbeat came
from the holder of the session keys, in order and once.

**Observation authenticity** would be that what the heartbeat says is what happened on the
PC. The channel does not give that and nothing in user mode can. The holder of the session
keys is a process on the player's PC; whoever controls that process controls what it
sends. A heartbeat with no findings means "the client reported nothing", not "nothing is
there".

The gateway keeps the two apart:

- **Studio-vouched account binding.** The `player_id_hash` a client claims in `Hello` is
  never trusted by itself. By default (`-player-tickets <studio>=required`), the gateway
  opens a session only with a single-use, short-lived player ticket signed by the studio's
  server key (or a `resume_token` from the same device's earlier bound session). Single-use
  nonces are persisted in PostgreSQL (`spent_tickets`) in single-node mode or atomically
  in Valkey (`SET ... NX PX`, requiring `maxmemory-policy noeviction`) in multi-node mode
  until expiry so replays fail across restarts and across peer gateway nodes. In opt-out `optional` mode, a session without a ticket is stored as
  `unbound:<device_id>` (`player_bound = false`), produces no evidence or bans against any
  account, and is refused by game servers (`wrong_player`).
- Every piece of evidence records who observed it (`client`, `gateway` or `game_server`),
  the mechanism, and the trust level of the session it came from.
- A single client report is at most *strong* evidence. Reaching the default threshold for
  the gateway to act needs strong evidence from two independent mechanisms. When
  `-ban-policy=enforce` is enabled, a per-studio hourly ban cap (`-ban-max-per-hour`,
  default 20) downgrades any excess automatic bans into review proposals and logs an
  `ERROR` alert (`alert=ban_cap`).
- What the gateway establishes itself (a missing heartbeat, a wrong answer to a challenge,
  a balance the ledger does not explain) is recorded with the gateway as its observer.

## Heartbeat continuity and freshness

Above the frame layer, a client of the current SDK numbers its heartbeats (`seq`, from 1)
and echoes the gateway's timestamp of the latest server message it had read
(`echo_server_ts_ms`). The gateway checks, per connection:

| What the gateway sees | Recorded as | Effect |
| --- | --- | --- |
| a number that skips ahead | `telemetry_gap` | coverage degraded; the missing heartbeats' content is unknown |
| a number that is not above the last one | `telemetry_replay` | the heartbeat's counters and clock samples are not used |
| an echo older than the heartbeat timeout plus 10 s | `telemetry_stale` | the same |
| an echo of a timestamp the gateway did not send in this session | `telemetry_stale` | the same |
| heartbeats it received and did not analyse (rate limit, busy) | `telemetry_dropped` | none; it is the gateway's doing and is shown as such |
| a client clock that went back | `clock_restarted` | the clock comparison starts again, and the session says so |

A client from before these fields sends neither. It is not flagged for it; its coverage
is shown as unknown.

## Scanner coverage

A session's page shows how much of what the scanner is there to see its heartbeats account
for: **full**, **degraded**, **none** or **unknown**, with the reason in words.

- The client reports the state of its scanner (`ScannerStatus`): whether the scheduler
  started, a counter the scan worker advances at least every 50 ms, how many jobs it
  holds, and the suspend count of the worker thread as another thread read it.
- Each scan job reports passes that observed (`runs_completed`) separately from passes
  that ran and could not observe (`runs_failed`, with a reason), and whether the job
  cannot work on this system at all.
- A client that reports no scanner state is **unknown**, not clean.
- A scanner that could not start is **none**. That is missing coverage. It is not evidence
  that the player cheats: an antivirus, a sandbox, a damaged Windows installation and a
  bug all produce it.

All of this is evidence of class `health`: shown to reviewers, never added to a player's
risk, never read by the ban policy, never a reason for a kick or a notice to the player.
Tests hold this in place (`TestScannerHealthNeverReachesEnforcement` and the rule table's
tests).

## Scan challenges and the SDK's checks of itself

A cheat that runs inside the game can stop the scan worker, or patch the SDK so that it
scans nothing and keeps sending clean heartbeats. Three things make that harder to do
unseen. None of them prevents it.

1. **Self-check.** A scan job compares the SDK's own executable sections and export
   directory in memory with its file on disk and reports a difference
   (`FINDING_CODE_SELF_CHECK`). The scan thread's suspend count is read from another
   thread.
2. **Scan challenges.** The gateway asks the scan worker, in a `HeartbeatAck`, for one of
   two things, bound to a fresh 32-byte nonce and a deadline:
   - *run a named scan job now* and report the pass count after it; or
   - *a keyed digest of a range of the SDK's own code*, chosen at random by the gateway
     and compared with the SDK file the studio registered (`carthago-gateway sdk add`).
   A challenge is data, never code. The client runs nothing the gateway sends. The worker
   thread itself answers, so a worker that does not run leaves the challenge unanswered.
   The nonce and the random range make an earlier answer useless.
3. **Coverage tracking**, as above: late, missing, wrong or declined answers lower the
   session's coverage and are listed for the reviewer.

What these are worth, plainly:

- They raise the cost of switching the scanner off and make the simple ways of doing it
  visible to the gateway.
- **A cheat with the privilege of the game defeats them.** It can keep an untouched copy
  of the SDK's code and answer code challenges from it, let the worker run and hide from
  what the worker looks at, or forge the counters. A cheat in the kernel can do all of it
  with less effort.
- Security software, overlays and debuggers also change code in a process and suspend
  threads, so a failed self-check or challenge is not rare on honest PCs.
- For both reasons these signals are of class `health`. Alone or together, in any number,
  they cannot reach the automatic ban path. They tell a reviewer where to look.
- A challenge is authenticated by the session channel. It is not separately signed with
  an offline key, so a compromised gateway could issue challenges; that is no worse than
  what a compromised gateway can already do.

## Enforcement

See [`enforcement.md`](enforcement.md). In short: the gateway bans nobody by itself unless
its operator switches the ban policy on; it never bans without an end; only strong
evidence about the game process or the ledger counts, by default from two independent
mechanisms; statistical, behavioural, advisory and health evidence never counts; a
reviewer can confirm, lift and decide appeals, and every action is audited.

`-auto-kick` is separate and older: it ends a session on one critical integrity finding
from the client. A kick is not a ban, the player can start a new session, and the flag is
off by default. It acts on a single client report and should stay off where a wrong kick
matters (audit ENF-11).

## Game servers and session tokens

The gateway signs a short-lived token for each session. A game server verifies it offline
with the gateway's public key. A valid token says the gateway opened a session for the
player named in it. It does not say the connection presenting it is that player: a token
handed to another account is still a valid token. The server SDK's
`Verifier::verify_for_player` therefore takes the account the game server has
authenticated on the connection and refuses a token issued to anybody else. `verify`
without a player remains for callers that bind the player themselves.

## Attestation

At the handshake a client with a TPM can prove that its device key lives in that TPM and
present the boot measurements Windows recorded. The gateway verifies the quote, the event
log and the endorsement key's certificate chain and sets the session's trust level and
flags (see `proto/README.md`).

What it shows is how the PC was started and that the key is held by a TPM. **It does not
show that the game process, or any user-mode process, is untouched**: a cheat started
after boot changes none of the measurements. The trust level is recorded with every piece
of evidence so that a reviewer sees it; the ban decision does not weigh it.

### Trust levels: what each establishes and what it does not

| Level | The gateway verified | It does not show |
| --- | --- | --- |
| 0 software key | The client holds the private half of a key kept in a file. | Anything about the PC. The file can be copied to another PC or deleted for a new identity. |
| 1 TPM key claimed | The client holds a P-256 key and says it is in a TPM. Either nothing more was verified, or a check failed, or the TPM's certificate does not chain to a known manufacturer, or the attestation was not renewed in time (flag `attestation_expired`). | That a TPM exists. Any client can say this; level 1 is a claim, not a grade above 0. |
| 2 attested | The device key cannot leave a TPM whose endorsement key a known manufacturer certified, the attestation key is in the same TPM, and a quote over this handshake's nonce matches the boot log. During the session the key has answered a fresh request within the allowed age. | How Windows was configured at boot beyond what the flags say. What runs now. That the PC answering is the PC playing. |
| 3 ranked boot | Level 2, and the boot log shows Secure Boot on, HVCI on, code integrity on, and test signing, kernel debugging and boot debugging off. | **That the player is not cheating.** That no driver was loaded later, that no user-mode cheat runs, that firmware is honest (PCRs 0, 2 and 4 are replayed, not compared with reference values), that the TPM's certificate was not revoked. |

At every level: attestation can be relayed. A cheater can let a clean PC with a TPM answer
the handshake and the later requests while playing on another PC. Nothing in user mode
prevents that. Renewal during the session means the clean PC has to stay online and in the
loop for as long as the session lasts, and that session keys copied off the PC stop being
renewed.

### Expiry and renewal

A session's attestation is not verified once and believed for good. Every five minutes
(`-reattest-every`) the gateway sends the client a fresh 32-byte nonce in a heartbeat
acknowledgement. The device key signs `SHA-256("carthago/v1/reattest" ‖ session id ‖
nonce)`; for a TPM key the TPM makes that signature. The answer has to arrive within the
deadline (one minute, or three heartbeat intervals if longer), a nonce is used once, and an
answer to a nonce that is not open is not looked at.

- The token carries `attested_at`: when the device key last answered. A game server can
  apply its own limit (`Verifier::with_max_attestation_age`).
- When no valid answer has come for fifteen minutes (`-attest-max-age`), or an answer
  carries a signature that is not the device key's, the gateway sets the flag
  `attestation_expired`, which caps the level at 1, issues a new token at once, updates the
  session on the dashboard and tells the game servers watching the session (`TrustUpdate`
  on the game-server channel). When the key answers again, the level comes back the same
  way.
- A client from before this request does not answer and is at level 1 after fifteen
  minutes. A software key is never asked.
- The lapse is recorded as advisory evidence (`attestation_expired`, `reattest_failed`,
  class `health`). It lowers the trust level and does nothing else: no risk, no kick, no
  ban.

The boot measurements are not quoted again during the session. They describe the boot, and
a reboot ends the session. What is renewed is the proof that the TPM-held key is at hand.

## What this design does not protect against

- A kernel-mode cheat, a hypervisor under Windows, or hardware that reads memory over DMA.
  The client cannot see them and says nothing about them.
- A cheat that runs with the game's privilege and is written against this SDK. It can
  blind the scanner and answer the gateway's checks. The server-side rules (match
  telemetry, the economy ledger, decoys) do not depend on the client and still apply.
- A second PC or a camera reading the screen.
- A stolen account. The device key and the ban on it limit what a banned player gains from
  a new account on the same PC; they do not identify a person.

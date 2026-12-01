# Evidence, bans and review

This is how evidence becomes, or does not become, a ban. The short version: the gateway
bans nobody by itself unless its operator switches a ban policy on; when it does, its bans
are temporary and wait for a reviewer; a ban without an end is always a person's decision;
and statistical, behavioural and advisory signals are never counted, in any amount.

The code is in `backend/internal/analyzer/tiers.go` (the rules' table),
`backend/internal/provenance` (what is written down with every piece of evidence),
`backend/internal/bans/policy.go` (the decision, a pure function) and
`backend/internal/bans/bans.go` (what is done with it).

## Evidence tiers

| Tier | What it is | What may follow |
| --- | --- | --- |
| advisory | The Oracle, players' reports, community review, the scanner's health | Shown to a reviewer. Adds nothing to risk. |
| suspicious | One observation that ordinary software or play also produces: aim rules, information leak, decoys, overlays, readers, debuggers, drivers | A flag for review, and risk on the dashboard. |
| strong | One hard observation about the game process or the ledger: an unsigned renderer library, an injected unsigned DLL, rewritten code of the renderer or client library, an image mapped by hand, an unsigned outside program with a write handle, a loaded file on the list of known cheats, money the ledger cannot explain | Counts toward a ban decision. |
| corroborated | Strong observations from at least two independent mechanisms | What the recommended policy acts on. |
| conclusive | Corroborated, and one of them is a file on the studio's list of known cheats | The same, with the cheat named. |

A single row is never above strong. Corroborated and conclusive are properties of a
player's evidence taken together, worked out when a decision is made.

**Mechanisms.** Evidence from the same mechanism shares a cause and counts once toward
corroboration. The module scan reports an unsigned renderer library, an injected DLL and a
known cheat file: all three are the mechanism `modules`. The others are `code`, `memory`,
`handles` and `ledger`. Two findings of the module scan do not corroborate each other; a
finding of the module scan and rewritten code do.

**Classes.** Every rule has a class: integrity, ledger, environment, statistical,
behavioural, advisory or health. Only integrity and ledger evidence can count toward a
ban. The decision reads the class from the rules' table, not from the stored row, so a row
that claims a tier or a class its rule does not have counts for nothing, and a rule that
nobody listed in the table can never count.

**Flag-only rules.** A rule can run on trial (`-trial-rules`, and by default every rule
that is new): its evidence is stored with the class `trial` at tier advisory and severity
info, with what it would have been kept beside it. Such a row adds nothing to risk, raises
no notice, kicks nobody and is not read by the ban policy, whatever its rule is.
`carthago-gateway trial report` lists what the rules on trial would have done. See
[`detection-validation.md`](detection-validation.md).

**What an unavailable scanner means.** The scanner's health (a stalled worker, a
quarantined job, missing coverage) is of the class `health`: advice, with a lifetime of
seven days, adding nothing to risk. A scanner that cannot run is not evidence that its
player cheats, and it is never on the path to a ban.

## What is recorded with evidence

Every row stores its tier, class and mechanism, who observed it (the client, the gateway
itself, or a game server), the trust level of the session it was observed in, a
fingerprint of what was observed, how often it was seen, and when it expires.

- **Counted once.** A finding a session reports again is the same row with one more
  occurrence, also across a gateway restart. The same observation in several sessions (the
  same file by name and hash, for example) has the same fingerprint and adds to the
  player's risk, and to a ban decision, once.
- **Expiry.** Integrity, ledger and environment evidence counts for 90 days; statistical,
  behavioural and advisory evidence for 30; the scanner's health for 7. After that the row
  is history: it is shown, and it adds nothing to risk or to a decision.

## The ban policy

The gateway is started with a policy. The default is `off`.

| `-ban-policy` | What the gateway does by itself |
| --- | --- |
| `off` (default) | Nothing. Evidence is recorded and shown; every ban is a reviewer's. |
| `review` | When a player's evidence reaches `-ban-min-tier`, a proposal appears on the dashboard's Bans page. Nobody is banned, refused or told anything until a reviewer bans or rejects it. |
| `enforce` | When a player's evidence reaches `-ban-min-tier`, the account and the device key are banned for `-ban-duration` (default 168h, at most 720h). The ban is listed as "not confirmed by a reviewer" until one confirms, extends or lifts it. |

`-ban-min-tier` is `corroborated` by default; `conclusive` is stricter; `strong` acts on a
single observation and is there for demos and for studios that accept more wrong bans.
The older `-auto-ban` flag is kept for scripts: it means `-ban-policy=enforce` when
`-ban-policy` is not given, and it now defaults to false.

What no setting changes:

- **The gateway never bans without an end.** There is no policy value for it, the decision
  function has no such action, the ban service gives its own bans an end, and the store
  refuses an automatic ban without an end or with one more than 30 days away.
- **Unbound sessions never accrue evidence or bans.** A session is bound to an account only
  by a studio-signed player ticket (or a resume token from an earlier bound session on the
  same device). In `-player-tickets <studio>=optional` mode, an unbound session's player is
  `unbound:<device_id>` and its evidence is ignored by the ban policy and shadow pool.
- **Per-studio hourly ban cap (`-ban-max-per-hour`, default 20, max 1000).** Under
  `-ban-policy=enforce`, once a studio reaches the hourly cap on automatic bans, further
  automatic decisions in that rolling hour are downgraded to review proposals instead of
  banning, logged at `ERROR` (`alert=ban_cap`), and counted in
  `carthago_bans_capped_total`. Under `-ban-policy=review`, proposals past the hourly cap
  are skipped (the evidence stays on record) and counted in
  `carthago_ban_proposals_capped_total`. Passing `-ban-max-per-hour 0` uses the default
  of `20`; explicit values are bounded to `1..1000` (`bans.Policy.Validate`), and the
  hourly cap cannot be disabled.
- **Uncertain evidence never counts.** Statistical, behavioural, advisory, health and
  environment evidence, and anything below strong or expired, is not read by the decision.
- **Every decision is kept.** A ban or proposal the gateway makes stores the policy, the
  evidence it counted and the reason, as JSON. `bans.Replay` runs that record again and
  says whether it still gives the same answer.

The simulators (`carthago-demo`, `carthago-econ-sim`, `carthago-shadow-sim`) and the local
test scripts (`tools/carthago-sample.ps1`, `tools/carthago-cs16.ps1`) switch the policy on
explicitly, to `enforce` on one strong finding, so that a run shows a ban. That is not what
a gateway starts with.

## What a reviewer can do

On a session page (reviewer role):

- **Ban for a time**: 1, 7, 30 or 90 days. This is a person's judgement and needs no
  particular evidence.
- **Ban without an end**: only when the player's evidence on record is strong or better.
  Without it the request is refused and says why.
- **Admin override**: an admin can ban without an end regardless, with a written reason.
  The reason is kept with the ban and the audit log gets an entry of its own
  (`ban.override`).

On the Bans page:

- **Confirm** a ban the gateway made, keeping its end, setting another, or removing it on
  the same terms as above.
- **Approve or reject a proposal**. Rejecting needs a note.
- **Lift** a ban. Lifting needs a note, on the dashboard and on the command line
  (`carthago-gateway bans lift -note`). Lifting undoes what followed from the ban: the
  labels on the account's sessions, the dirty marks on money it passed on, and the bans of
  accounts that were in the shadow pool only through its device key.
- **Decide an appeal**: uphold the ban or overturn it, which lifts it. The decision needs a
  note and is made by somebody other than the person who made or confirmed the ban. An
  admin may decide any appeal, and the audit log says when the admin was that person.

Every one of these is in the audit log under the account that did it: `ban.add`,
`ban.confirm`, `ban.override`, `ban.approve`, `ban.reject`, `ban.lift`, `ban.propose`,
`appeal.add`, `appeal.decide`.

## Appeals

The player's client is told only that it is banned, with a reference. The studio's backend
files an appeal with its server key:

```
POST /v1/appeals        {"ban_ref": "CW-XXXX-XXXX", "player_id_hash": "...", "statement": "..."}
GET  /v1/appeals?ban_ref=CW-XXXX-XXXX&player_id_hash=...
```

- The player must be the one the ban is on, and the ban must stand.
- One open appeal per ban. After an appeal is upheld the next against the same ban is
  taken seven days later.
- The answer carries the appeal's state (`open`, `upheld`, `overturned`) and when it was
  decided. The reviewer's note and what was detected stay on the server.
- An appeal changes nothing by itself.

## What is learned from a ban

A ban labels the account's sessions as confirmed cheating for the Oracle's training data
only when it is something to learn from: an automatic ban on corroborated evidence, an
automatic ban a reviewer has confirmed, or a person's ban where the evidence was strong.
An unreviewed ban on one observation labels nothing. See `docs/learning-from-bans.md`.

## Scanner health and telemetry

Whether the client's scanner runs, whether its heartbeats are complete and fresh, whether
it answers the gateway's scan challenges and what the SDK reports about its own code are
all evidence of class `health` at tier advisory: `scanner_unavailable`, `scanner_stalled`,
`scanner_suspended`, `scan_job_unavailable`, `scan_job_failing`, `scan_coverage`,
`scan_quarantined`, `coverage_regressed`, `telemetry_gap`, `telemetry_replay`,
`telemetry_stale`, `telemetry_dropped`, `clock_restarted`, `scan_challenge_late`,
`scan_challenge_missed`, `scan_challenge_mismatch`, `scan_challenge_declined`,
`sdk_self_check`, `sdk_unknown_build`, `evidence_flood`, and, for the renewal of a
session's attestation, `attestation_expired` and `reattest_failed`.

They set the session's scan coverage (full, degraded, none, unknown) on its page. They add
nothing to a player's risk, are never read by the ban policy in any amount, raise no
notice to the player and never kick. An attestation that is not renewed lowers the
session's trust level, which the studio's own queues may act on, and nothing else. A scanner that cannot run is missing coverage, not
proof of cheating; a wrong answer to a challenge is a reason for a reviewer to look, not a
verdict. See [`SECURITY-ARCHITECTURE.md`](SECURITY-ARCHITECTURE.md) for what these checks
can and cannot establish.

## Limits

- The tiers describe how much independent evidence there is, not a measured false-positive
  rate. No rate has been measured for the strong rules on real players.
- Evidence a client reports is the client's word. The session's trust level is recorded
  with it; the decision does not weigh it yet.
- Corroboration needs independent mechanisms on the same PC, and one program that tampers
  with the game can trip several. Corroborated evidence is stronger than one observation;
  it is not proof.
- A studio's reviewer and admin can still ban wrongly. The system records who did what and
  why, and makes a reversal undo what followed.

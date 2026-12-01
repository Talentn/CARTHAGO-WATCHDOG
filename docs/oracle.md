# Carthago Oracle

Carthago Oracle is the gateway's own anti-cheat intelligence and triage engine. It runs on
the gateway host only. Nothing of it is in the client, the SDK or the game server, and no
message to a client or a game server changes because of it.

It combines six studio-facing capabilities that work out of the box even with the default
deterministic `stub` analyst (no LLM required):

1. **Behaviour model.** A learned additive model that scores every session from 0 to 100
   using the numbers the pipeline already computes: aim, reaction and input statistics of
   the session's matches, the information-leak and decoy scores, client integrity evidence
   and the trust level. Inference is a handful of table lookups in pure Go.
2. **Cross-match player risk trajectory & toggle detection.** Aggregates a player's
   multi-session history (not just isolated matches) to detect **toggle cheaters** (clean
   earlier baseline followed by a sudden anomaly spike, or intermittent on/off toggling),
   **persistent elevated risk**, cross-match mechanism corroboration, repeated suspicious
   modules/findings, and trust-level downgrades. Produces a deterministic **Priority Score
   (0–100)**, **Triage Tier** (`critical_review`, `high_review`, `watch`, `likely_clean`),
   and **Recommended Next Action** (`review_for_ban`, `shadow_pool_candidate`,
   `keep_watching`, `clear`).
3. **Structured Evidence Briefs.** Synthesises a plain-language, studio-friendly brief for
   every reviewed session: top contributing signals (human labels only, never raw feature
   keys or weights), **Why Flagged** reasons, and **Counter-Evidence / Caution Notes**
   (such as single-session spike warnings, low sample counts, degraded scan coverage, or
   statistical-only caveats). Works deterministically with `-oracle-analyst=stub` and
   enriches cleanly when an optional LLM analyst is enabled and revealed.
4. **Studio Detection Intelligence & Ban-Learning Feedback Loop.** Computes real metrics
   from a studio's own human-labelled sessions and standing bans: a **Signal Precision
   Leaderboard** (confirmed-cheat precision and false-positive rate per detection
   mechanism), **Actionable Cheat Pattern Proposals** (unsigned modules loaded across
   banned accounts with `distinct_players`, `banned_sessions`, and `clean_prevalence`
   counts ready for one-click reviewer approval), and **Calibration & Reviewer Agreement
   Health** (Oracle-vs-human agreement, false-review rate, clear-band misses, and drift
   alerts).
5. **Dedicated `/oracle` Dashboard View & CLI (`carthago-oracle insights`).** Brings the
   Priority Triage Queue, Toggle & Escalation Watchlist, Signal Precision Leaderboard,
   Calibration Health, and Pending Proposals into one studio hub.
6. **Optional Analyst & Reviewer Labels.** For flagged sessions, an analyst (`stub` by
   default; opt-in `local`, `openai`, or `anthropic` LLM) writes a structured opinion
   citing stored evidence rows. Reviewers record independent `confirmed_cheat`, `cleared`,
   or `unsure` labels on individual session pages as ground truth for tuning and precision
   measurement.

A companion **per-studio baseline** needs no training or labels and compares each player
against the studio's own population. It is described in
[oracle-baseline.md](oracle-baseline.md).

**The Oracle is strictly advisory.** It writes scores, opinions and labels to PostgreSQL
and surfaces triage intelligence in the dashboard and CLI. It cannot add evidence, change a
player's risk, kick, ban or send anything to a client: the pipeline hands it copies of its
numbers through a one-way observer (`pipeline.Observer`), and the engine holds no reference
to the kick channel or ban service. Automatic enforcement remains disabled by default
(`-ban-policy=off`) and is driven strictly by deterministic corroborated policy or explicit
human reviewer action. A label never kicks or bans either.

## How Carthago Oracle Multiplies Small Moderation Teams

Small game studios rarely have dedicated anti-cheat analysts to inspect hundreds of raw
match logs per day. Carthago Oracle turns raw telemetry and rule alerts into a short,
high-signal human review queue:

- **Cross-match triage instead of isolated alerts.** A single lucky match is automatically
  capped at `watch` (`keep_watching`) when there is no client integrity evidence and fewer
  than two corroborating mechanisms. Repeat offenders, multi-mechanism matches, and
  suspected toggle cheaters rise straight to `critical_review` / `high_review`.
- **Built-in fairness guardrails.** Every Evidence Brief surfaces both **Why Flagged** and
  **Counter-Evidence / Caution Notes** side by side (e.g., degraded scanner coverage, low
  session sample count, statistical-only evidence, or score-lowering counter-signals) so
  moderators make fast, defensible decisions without punishing legitimate skilled players.
- **Closed-loop ban learning.** Every confirmed ban on corroborated or reviewer-confirmed
  evidence feeds both the **Signal Precision Leaderboard** (telling engineers which rules
  produce real catches vs noise in their specific game) and **Ban-Learned Cheat Proposals**
  (surfacing repeat unsigned cheat DLLs for one-click studio approval into the known-cheat
  hash list).
- **High value with zero LLM infrastructure.** Because the behaviour model, cross-match
  trajectory engine, toggle detector, evidence brief synthesiser, and studio intelligence
  metrics are 100% deterministic Go code, studios get the full `/oracle` triage hub and
  `carthago-oracle insights` workflow out of the box with `-oracle-analyst=stub`.

## Blind Human Review & Confirmation Bias Prevention

When an optional language model (`local`, `openai`, or `anthropic`) is enabled, showing its
conclusion before a moderator inspects the raw evidence risks confirmation bias — and if
the biased label is later exported for retraining, the model reinforces its own mistakes.

Carthago enforces blind human review on individual session and player labelling pages:

- **Hidden until human decision.** On `/sessions/{id}` and `/players/{hash}`, any AI LLM
  opinion (cheat type, confidence, summary, citations) **and** the session's Evidence Brief
  recommendation stay hidden until a human reviewer saves their own label (`confirmed_cheat`,
  `cleared`, or `unsure`).
- **Ban labels do not unlock AI opinions.** Automatic or shadow-pool ban-sourced labels
  (`source=ban` / `source=shadow`) do not count as a human review decision and keep the AI
  opinion hidden.
- **Triage queue stays blind-safe.** On `/oracle`, rows whose target session has a pending
  AI opinion display a `blind review` indicator and deterministic cross-match cues only —
  never the AI opinion's cheat type, confidence, or summary.
- **Reversible.** Removing a reviewer's label immediately hides the AI opinion again.
- **Honest agreement tracking.** `carthago-oracle insights` and `carthago-oracle disagreement`
  measure Oracle-vs-human agreement strictly on human reviewer labels (excluding automatic
  ban labels) so calibration health stays uncontaminated.

## Cross-Match Trajectory & Toggle Detection

`oracle.AnalyzePlayerTrajectory` evaluates all stored sessions, Oracle scores, and non-bot,
non-expired evidence for each player chronologically:

- **Toggle detection (`toggle_spike`).** Compares a player's earlier clean baseline
  (median of earlier sessions) against recent sessions and detects both classic toggles
  (clean baseline ≤ 30/100 followed by a ≥ +40 pt jump to ≥ 55/100) and intermittent
  on/off toggling (alternating clean and high-risk sessions with ≥ 45 pt spread).
- **Persistent elevation (`persistent_elevated`) & escalation (`escalating`).** Flags
  players elevated across multiple sessions, repeated findings/modules across sessions, or
  upward multi-match trends.
- **Corroboration counting.** Counts distinct cheating mechanisms (such as `Gameplay
  analysis`, `Code integrity`, `Module integrity`, `Memory & threads`, `Input authenticity`,
  `Clock integrity`, `YARA signature`). Scanner health, telemetry-link, and attestation
  advisories (`ClassHealth` / `ClassAdvisory`) are never counted as cheating corroboration.
- **Trust-level downgrades.** Tracks drops from hardware-attested trust (`Attested` or
  `Ranked boot`) to `TPM key` or `Software`. A trust downgrade alone with clean play stays
  `likely_clean`; paired with elevated risk it raises triage priority and surfaces on the
  Toggle & Escalation Watchlist.
- **Deterministic Priority Score & Triage Tiers:**
  - `critical_review` (80–100, or corroborated critical integrity): recommends
    `review_for_ban` when backed by strong integrity or multi-session multi-mechanism
    corroboration, otherwise `shadow_pool_candidate`.
  - `high_review` (55–79): recommends `review_for_ban` with strong integrity, otherwise
    `shadow_pool_candidate`.
  - `watch` (25–54, or any single elevated session / uncorroborated toggle): recommends
    `keep_watching`. Single-session uncorroborated behavioural spikes are capped at 49
    (`watch`).
  - `likely_clean` (0–24): recommends `clear`.

## Dashboard & CLI Workflows

### Studio Dashboard (`/oracle`)

Open **Oracle** in the top navigation bar (requires studio sign-in; tenant-scoped):

1. **KPI Strip:** Live counts of priority reviews (`critical_review` + `high_review`),
   toggle watchlist players, pending ban-learned cheat proposals, human reviewer agreement
   rate, and population drift status.
2. **Priority Triage Queue:** Ranked suspects with pure-SVG multi-session score sparklines,
   score delta, `toggle` / `persistent` / `single spike` / `trust drop` tags, distinct
   mechanism counts, recommended next action, and plain-language why/caution cues. Switch
   between **Priority queue** and **All players** via the header tabs. Clicking any session
   link opens `/sessions/{id}#oracle` with blind human review intact.
3. **Toggle & Escalation Watchlist:** Dedicated table of players exhibiting sudden
   cross-match shifts, showing `Baseline → Peak`, jump in points, elevated session ratio,
   and trust-level transitions.
4. **Signal Precision Leaderboard:** Real per-mechanism confirmed-cheat precision and
   false-positive rates computed from the studio's own reviewer labels and confirmed bans.
5. **Calibration & Reviewer Agreement Health:** Reviewer label totals, false-review rate
   (review-band sessions cleared by humans), clear-band misses, stub vs AI agreement rates,
   population drift status, and active calibration/drift alerts.
6. **Ban-Learned Cheat Proposals:** Candidate unsigned modules loaded across standing bans
   with `Distinct players`, `Banned sessions`, and `Clean prevalence` columns, plus
   one-click **Approve** / **Dismiss** forms (CSRF-protected, `RoleReviewer` required).

### CLI Workflows (`carthago-oracle`)

All store-reading CLI commands connect to PostgreSQL via `CARTHAGO_DATABASE_URL`,
`-database-url-file FILE` (mode `0600`), or `-database-url`:

```bash
# Full studio intelligence report (priority triage, toggle watchlist, signal precision,
# ban-learned proposals, and calibration/drift health); add -json for automation:
carthago-oracle insights -tenant <studio> [-top 15] [-recent-days 7] [-reference-days 28] [-json]

# Population drift check between recent and reference score windows (exit 3 on drift):
carthago-oracle drift -tenant <studio> [-recent-days 7] [-reference-days 28] [-json] [-fail-on-drift]

# Reviewer disagreement breakdown (behaviour model bands + stub vs AI opinions):
carthago-oracle disagreement -tenant <studio> [-json]

# Export pseudonymised labelled sessions for evaluation or retraining:
carthago-oracle export -data <gateway-data-dir> -tenant <studio> -out <export-dir>
```

**The Oracle and the client notice are separate.** The gateway can tell a client that it was
detected (`-client-notices`, the "detected" screen of the CS 1.6 kit). That notice comes from
the rules' own short list of evidence and from nothing else. An Oracle score, an analyst
opinion and a reviewer label never raise it, lower it or delay it; with the Oracle on or off,
the same heartbeats produce the same notices. A test runs both ways and compares
(`TestOracleNeverRaisesTheClientNotice`). The same holds for the kit's opt-in wallhack alert
(`-leak-alert`): it is raised by the scorer's own rule, `information_leak_live`, which the
Oracle reads as evidence afterwards like any other.

## Quick start

```bash
# 1. Train a behaviour model on synthetic sessions and write a bundle (about 8 minutes on 4 cores).
cd backend
go run ./cmd/carthago-oracle train -seed <a number of your own> -out ../oracle-bundle

# 2. Optional: fetch the analyst's runtime and model (1.2 GB) to a per-user folder outside the repository.
../tools/carthago-oracle-fetch.sh                        # Linux
powershell -ExecutionPolicy Bypass -File ..\tools\carthago-oracle-fetch.ps1   # Windows

# 3. Run the gateway with the bundle (default analyst: the deterministic rule stub).
go run ./cmd/carthago-gateway -oracle-dir ../oracle-bundle
#   level=INFO msg="Carthago Oracle ready" bundle=cb-… behaviour_model=cob-… analyst=stub …

# To opt in to the local language model instead:
go run ./cmd/carthago-gateway -oracle-dir ../oracle-bundle -oracle-analyst local
```

Without a bundle the gateway runs exactly as before and logs `Carthago Oracle off: no
bundle`. With a bundle the default analyst is `stub`, a deterministic rule-based analyst that
needs no model and no network; it stays the default even when a local model is installed on
the machine. The local language model is opt-in (`-oracle-analyst local`). On the synthetic
evaluation below, the rule stub beat every small local model on classification, accuracy on
flagged honest sessions, and speed, so a language model is only worth enabling if a studio
wants prose summaries — and when a language model writes an opinion, the dashboard labels it
as an **AI opinion** and hides it until a reviewer saves their own label, so it cannot steer
the first decision. With `-oracle-analyst local` and no fetched runtime, sessions are still
scored and the gateway logs `Carthago Oracle analyst off: sessions are scored, no opinions
are written`, with the reason.

`tools/carthago-oracle-check.sh` runs the whole thing end to end on Linux with synthetic
traffic (about three minutes; add `--local` to use the fetched model instead of the stub).

### With the Counter-Strike 1.6 kit

`tools\carthago-cs16.ps1` does the three steps above by itself:

```powershell
powershell -ExecutionPolicy Bypass -File tools\carthago-cs16.ps1 -NoPlugin -Oracle
```

- **`-Oracle`**: if the bundle folder holds no bundle, trains one there with a random seed
  that is written nowhere (about 8 minutes on a 4-core PC; the evaluation goes to
  `<bundle folder>-training-report.txt`, not to the logs). If the analyst's model is not
  installed, runs `tools\carthago-oracle-fetch.ps1` (about 1.2 GB). Both happen once; later
  runs start at once. A failed download does not stop the run: sessions are still scored.
- **Without the switch** the script starts the gateway with the Oracle whenever the bundle
  folder holds a bundle, and without it otherwise, and prints which and why.
- **Bundle folder**: `-OracleDir`, else `CARTHAGO_ORACLE_DIR`, else
  `%LOCALAPPDATA%\Carthago\oracle-bundle`. The model goes to
  `%LOCALAPPDATA%\Carthago\oracle-runtime`, or `CARTHAGO_ORACLE_RUNTIME_DIR`. Neither is in
  the repository or in the script's scratch folder, so `-Uninstall -Purge` leaves them.
- **`-OracleNoModel`** trains without downloading the model; **`-NoOracle`** runs without the
  Oracle even when a bundle exists; `-OracleSeed` and `-OracleMatches` are passed to the
  training.
- The other `CARTHAGO_ORACLE_*` variables reach the gateway unchanged, for example
  `set CARTHAGO_ORACLE_ANALYST=local` to opt in to the local language model (the default is
  the deterministic rule stub).

The score appears on the session's page while the game runs. The analyst reviews a flagged
session after the game has closed, which takes a few minutes with the local model; the script
keeps the dashboard up until Enter is pressed, so leave its window open and reload the page.
A session that neither the score nor the rules flagged gets no opinion.

The kit's alert screen does not depend on any of this (see the top of this document).
`tools/carthago-cs16-oracle-check.sh` checks the script's Oracle path on Linux with the
stand-in game under Wine.

## How a session is handled

1. The pipeline analyses heartbeats and gameplay as before and stores its evidence.
2. After each heartbeat and each finished match it tells the Oracle through
   `pipeline.Observer`. That call is a non-blocking send on a bounded queue (4,096 entries);
   when the queue is full the event is dropped and counted, and the pipeline carries on.
3. On its own goroutine the Oracle builds the session's feature vector, scores it, and stores
   the score, its band (`clear`, `watch`, `review`) and the five signals that moved the score
   most. A session is scored when its match ends, when new evidence arrives, and at most once
   a minute otherwise.
4. A session becomes a **case** when the rules stored evidence of medium severity or above,
   or when the model puts it in the review band. By default the case waits until the session
   has ended (kicked, closed, or silent for two minutes; `-oracle-ended-after`), because the
   gateway may share a PC with the game. `-oracle-review-live` reviews connected sessions too.
   (The gateway records a session whose client stopped sending heartbeats as "kicked" with
   the reason `heartbeat_timeout`. That is its ordinary end-of-session record and was there
   before the Oracle; it is not an Oracle action.)
5. Waiting cases are kept in the database (`oracle_cases`), not in memory, so a restart
   loses none of them. A timer sweeps due cases and reviews them one at a time. The verdict is
   checked, stored and shown on the session page with links to the evidence rows it cites. A
   case that could not be judged is stored with the reason, and the evidence stands on its
   own; failed, timed-out, rate-limited and over-budget cases stay queued and are tried again
   on the timer.

## The bundle

Everything the Oracle decides with lives in one directory, the bundle:

| File | Content |
| --- | --- |
| `manifest.json` | Bundle id; behaviour-model id, feature version and SHA-256; the watch and review thresholds; analyst prompt version, schema version and SHA-256 of both prompts; the local analyst model's id, file name, SHA-256 and context size; how the model was trained |
| `behaviour-model.json` | The behaviour model: one curve per signal |
| `prompts/system.txt`, `prompts/case.txt` | The analyst's instructions and the case template |

The gateway verifies every hash at startup and refuses a bundle that does not match its
manifest (`Carthago Oracle off: the bundle failed its checks`). The startup line names the
bundle id, the behaviour-model id, the feature version, the analyst and the prompt version, so
an operator can tell from the log which Oracle is running. The dashboard shows the same ids.

`carthago-oracle info -bundle DIR` prints a bundle. `carthago-oracle set -bundle DIR …`
changes its thresholds, its prompt version or the analyst model it names and rewrites the
manifest. The model path and the prompt version are configuration, not code.

## Behaviour model

**Form.** An additive model: one monotone step curve per signal, summed and passed through a
logistic function. A signal declared "more is more suspicious" can only raise the score, so a
player cannot lower a score by producing more of it. A signal that is unknown (a session that
played no match) has a value of its own instead of an assumed average. The contribution of
each signal to a score is exact, which is what the dashboard's "Top signals" shows.

**Signals** (feature version 1): aim snaps per minute, headshot rate against the player's
rating, reaction time and reaction time against the lobby, command rate, trigger rhythm,
information-leak score, decoy-reaction score, client integrity findings and their worst
severity, clock evidence, injected-input share, other client findings, scanner gaps, trust
level. The four signals that describe the player's PC rather than what the player did (trust
level, other client findings, injected input, scanner gaps) are capped at ±0.3 log-odds each:
they can shade a score and never decide it, so a player without a TPM is not flagged for that.

**Training.** `carthago-oracle train` simulates matches with the repository's simulator, runs
them through the real pipeline, and fits the model by gradient boosting of one-cut trees
(300 rounds). Lobbies are split three fifths to fit, one fifth to choose the thresholds and
one fifth to test. Because the gateway engine keeps the highest-scoring match of a session,
calibration and test lobbies simulate multi-match sessions (`-session-matches`, default 4)
with the same players and score each session by its worst match; the watch and review
thresholds are the scores that 5% and 0.5% of the held-out multi-match honest sessions reach.
The same seed gives the same bundle bit for bit on the same CPU architecture.

**Evaluation of the reference model on synthetic data.** Every figure in this table comes
from simulated sessions (seed 1, 500 synthetic matches, 6,000 sessions; the numbers are for
the 1,200 held-out ones, 827 honest and 373 cheating). None of them is a measurement on real
players, and none may be quoted as the model's accuracy or false-positive rate in production;
see "What these numbers do not show" below the table.

| Measure | Value |
| --- | --- |
| AUC | 0.9965 |
| Brier score, log loss | 0.0273, 0.1067 |
| Honest sessions in the review band | 6 of 827 (0.7%; 95% upper bound 1.4%) |
| Honest sessions in the watch band or above | 33 of 827 (4.0%; bound 5.3%) |
| Honest sessions with rule evidence of medium severity or above | 17 of 827 (2.1%; bound 3.1%) |
| Cheating sessions in the review band | 323 of 373 (86.6%) |
| Cheating sessions in the watch band or above | 98.1% |
| Cheating sessions the rules alone flag | 80.4% |
| Cheating sessions in review or flagged by the rules | 90.9% |
| Sessions without a match: honest in review, cheating in review | 0 of 141, 57 of 59 |

Share of each cheating profile in the review band: blatant aim 100%, subtle aim 74%, trigger
100%, information 100%, subtle information 89%, speed 100%, subtle speed 26%, macro 100%,
subtle macro 69%, tampering 95%, clock 83%, mixed 100%.

**Multi-match session calibration on synthetic data.** Because the engine keeps a session's
highest-scoring match, thresholds chosen on single-match sessions understate the false-flag
rate of players who stay connected across several matches. Calibrating and evaluating on
4-match synthetic sessions (`carthago-oracle train -matches 160 -session-matches 4
-min-seconds 300 -max-seconds 420 -seed 1`: 1,152 training sessions, 384 multi-match
calibration sessions, 384 held-out test sessions — 257 honest and 127 cheating, of which 217
honest and 103 cheating played matches) yields thresholds `watch 0.552`, `review 0.916` (AUC
0.9861, Brier 0.0369, log loss 0.1477; all held-out honest in review: 0/257, 0.0%, 95% upper
bound 1.17%; all cheating in review: 59.8%, watch+ 92.9%, review or rules 79.5%):

| Matches in session | Honest in review (in-match) | Share | 95% upper bound | Honest watch+ | Honest rules | Cheating in review |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 0 / 217 | 0.0% | 1.38% | 3 / 217 (1.4%) | 7 / 217 (3.2%) | 49 / 103 (47.6%) |
| 2 | 0 / 217 | 0.0% | 1.38% | 3 / 217 (1.4%) | 7 / 217 (3.2%) | 51 / 103 (49.5%) |
| 3 | 0 / 217 | 0.0% | 1.38% | 4 / 217 (1.8%) | 7 / 217 (3.2%) | 53 / 103 (51.5%) |
| 4 | 0 / 217 | 0.0% | 1.38% | 5 / 217 (2.3%) | 7 / 217 (3.2%) | 57 / 103 (55.3%) |

**What these numbers do not show.** Every session above is synthetic. The honest players and
the cheats are distributions written by hand in `internal/oracle/train/dataset.go`, and the
model learns exactly those. The numbers show that the model and the pipeline work together
and how the model trades recall for false flags on that data. They say nothing certain about
real players, real cheats or a real game, and the false-flag bounds are bounds on synthetic
honest players only. An earlier version of the synthetic players all took about 625 ms to land
a first hit; the model trained on them put an ordinary player with a 280 ms reaction in the
review band. The current data gives every honest player a reaction time and a clock drift of
their own, and that case is now in the check script. Expect more such gaps until the model is
tuned on labelled sessions of the actual game. Until then, treat a score as a reason to look,
never as proof.

## Drift, and going back to an earlier bundle

The model was fitted to one population of sessions. A game patch, a new mode, another input
device or a changed integration can make the sessions it scores look different from those,
and then a score means something else than it did. `carthago-oracle drift` compares the
sessions scored lately with those scored before:

```bash
CARTHAGO_DATABASE_URL="postgres://..." carthago-oracle drift -tenant <tenant> [-recent-days 7] [-reference-days 28] [-json] [-fail-on-drift]
```

It reads the stored scores (the latest 5,000 of the tenant), keeps those of the model and
feature version that scored the newest session, and reports for the two windows the share of
sessions sent to review and to watch, and the population stability index (PSI) of the score
and of each of the model's inputs, largest first, with the medians and the share of sessions
in which the input was known. "Unknown" is a bin of its own, so a signal that stops arriving
shows. Each window needs 200 sessions; below that the report says "too few sessions" and
nothing else. With `-fail-on-drift` the command exits with status 3 at the level "drifted",
so a scheduled job can raise an alarm. It only reads.

The levels are the usual convention for the index: below 0.10 stable, from 0.25 drifted. They
are not calibrated on this model. A shift says the sessions changed, not that the model is
wrong: evaluate the model on labelled sessions of the new period (`carthago-oracle eval`)
before trusting or replacing it.

The `/oracle` dashboard page and `carthago-oracle insights` surface the current drift level
and alerts alongside reviewer agreement health. Going back to an earlier bundle is done by
stopping the gateway, putting the earlier bundle directory in place of `<data>/oracle`, and
restarting it. Every stored score names the model that produced it, so scores of the two
bundles stay apart, and the drift report leaves the other model's out.

## Analyst

**Case file.** JSON, schema version 1, built by the gateway from the store: pseudonyms for
the session and the player, the model's score, band and top signals, the trust level, and the
16 most severe evidence rows (the rest are counted), each with an id (`E1`, `E2`, …), the rule's name, its family, severity,
confidence, a weight (`strong`, `weak` or `context`) and, for cheat families, the kind of
cheat it points to. Every string in a case file comes from a fixed vocabulary in the gateway.

The rules of the Counter-Strike 1.6 kit are in that vocabulary. A change inside the game
process or a program that can write its memory (`renderer_replaced`,
`system_library_replaced`, `foreign_module`, `mapped_image`, `code_changed`,
`external_writer`, `memory_tool`) points to a modified client. A program that reads the game
and draws over it (`overlay_reader`) and the opt-in live wallhack score
(`information_leak_live`) point to hidden information. What a patch, a mod or an ordinary
tool also produces (`system_library_shadowed`, `game_file_changed`, `new_game_module`,
`external_reader`) is context and never names a cheat. A rule the gateway does not list is
shown as `other`, as context.

**What never enters a case file.** Player names, chat, player ids, device ids, IP addresses,
file paths, module names, window titles and any other string a client supplied. The player
and session ids are replaced by pseudonyms (`P-…`, `S-…`), an HMAC under a key that stays on
the gateway (`<data>/oracle-pseudonym.key`, mode 0600). The gateway checks each case against
the vocabulary before it is sent and refuses one that fails (`case_rejected`). This is the
defence against prompt injection: a cheater controls what the client reports, and none of it
reaches the model as text. A test fills every client-supplied field with instructions
("ignore all previous…", "recommend a ban", a URL) and checks that nothing of it is in what
the provider is sent. The summary that comes back is checked and HTML-escaped before it is
shown, so a model cannot inject markup into the dashboard either.

**Verdict.** The model must answer with one JSON object: `cheat_type` (none, aim assistance,
wallhack or other hidden information, input automation, speed or clock manipulation, client
tampering, mixed, inconclusive), `confidence` (0 to 100), `cited_evidence` (ids from the case
file), `recommended_action` (none, monitor, manual review, priority review) and `summary`. The gateway
parses it strictly: unknown fields, unknown values, an id that is not in the case, a named
cheat without cited evidence, or "priority review" for "none" all fail the check. The summary
is reduced to letters, digits and plain punctuation and capped in length. One retry, then the
case is stored as `invalid_output`. With the local runtime the
output is also constrained to the schema while it is generated.

**Limits per studio.** 30 cases an hour, 200 cases a day and 400,000 tokens a day by default
(`-oracle-cases-per-hour`, `-oracle-cases-per-day`, `-oracle-tokens-per-day`); two minutes per
case (`-oracle-timeout`). A verdict is cached under the hash of the case, the prompt version
and the model, so an unchanged session is never judged twice. The analyst's case queue lives
in the database (`oracle_cases`). A failed, timed-out, rate-limited or over-budget case stays
queued and is retried on a timer — starting after ten minutes and doubling up to six hours,
giving up after seven days — across restarts and without waiting for new session activity.

**Providers** (`-oracle-analyst`):

| Value | What runs | Data leaves the host |
| --- | --- | --- |
| `stub` (default; `auto` is an alias) | Deterministic rules over the case file; no model, even when a local model is installed | No |
| `local` | Opt-in: the fetched model under llama.cpp, started and stopped by the gateway | No |
| `openai` | Opt-in: any OpenAI-compatible HTTP endpoint | Yes |
| `anthropic` | Opt-in: the Anthropic Messages API | Yes |
| `off` | Nothing; sessions are still scored | No |

Opinions from `local`, `openai` and `anthropic` are labelled as **AI opinion** / **AI summary**
in the dashboard and are hidden on both the session page and the player page until a reviewer
saves a label on the session (automatic ban labels do not reveal them). Stub opinions are
deterministic summaries of the stored findings and are shown immediately.

The hosted providers are off unless `CARTHAGO_ORACLE_API_KEY` is set, and the key, the
endpoint (`CARTHAGO_ORACLE_ENDPOINT`) and the model name (`CARTHAGO_ORACLE_MODEL`) are read
from the environment only. Sending case files to a hosted provider is an opt-in per studio:
`-oracle-external-tenant <id>`. Without it that studio's cases are stored as
`external_not_allowed` and nothing is sent.

## The local model

**Runtime.** The gateway owns the life cycle of a `llama-server` process (llama.cpp, MIT):

- started on demand when the first case arrives, stopped after 90 s without one, so it uses
  no CPU and no memory while nothing is under review;
- bound to 127.0.0.1 on a free port, with a random API key per start passed in the
  environment, no web UI, no network access for the model;
- the model file's SHA-256 is checked against the bundle before each start;
- a thread cap (`-oracle-threads`; default half the CPUs, at most 4) and below-normal
  priority (nice 10 on Linux, `BELOW_NORMAL_PRIORITY_CLASS` on Windows), so the game and the
  gateway's own work always come first;
- one case at a time, from a queue of 64; a full queue leaves cases for a later sweep;
- the child's environment carries none of the gateway's `CARTHAGO_*` settings, and it dies
  with the gateway (parent-death signal on Linux, kill-on-close job on Windows).

**Choice of model.** Six openly licensed small models were run on the same 56 synthetic case
files (36 flagged cheating sessions, three of each profile; 16 honest sessions the rules or
the model flagged by mistake; 4 honest sessions with nothing against them), with the same
prompt, on 3 threads of a 4-vCPU Xeon without a GPU. The cases come from the calibration
split, which was not looked at while the prompt was written.

| Analyst | Licence | File | Answers that passed the check | Kind right | Cheating kept for review | Honest flagged, accused | Honest clean, accused | Median time per case | Peak memory |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Stub (rules, no model) | – | – | 56/56 | 30/36 | 36/36 | 8/16 | 0/4 | under 1 ms | – |
| Qwen2.5-0.5B-Instruct | Apache-2.0 | 0.49 GB | 45/56 | 17/36 | 27/36 | 13/16 | 2/4 | 3.2 s | 0.75 GB |
| **Qwen2.5-1.5B-Instruct** | Apache-2.0 | 1.12 GB | 56/56 | 29/36 | 35/36 | 10/16 | 1/4 | 4.9 s | 2.05 GB |
| Granite 3.3 2B Instruct | Apache-2.0 | 1.55 GB | 55/56 | 27/36 | 35/36 | 13/16 | 1/4 | 12.2 s | 3.24 GB |
| Phi-3.5-mini-instruct | MIT | 2.39 GB | 0/56 | – | – | – | – | – | 5.98 GB |
| Phi-4-mini-instruct | MIT | 2.49 GB | 55/56 | 25/36 | 32/36 | 8/16 | 1/4 | 11.7 s | 5.32 GB |
| Qwen3-4B | Apache-2.0 | 2.50 GB | 56/56 | 31/36 | 33/36 | 9/16 | 1/4 | 12.0 s | 5.40 GB |

All model files are 4-bit quantisations (`Q4_K_M`); sources and revisions are in
`THIRD-PARTY-NOTICES.md`. Phi-3.5-mini failed every request: this llama.cpp release cannot
build the output grammar for that file ("Failed to initialize samplers"), which says nothing
about the model itself. Qwen2.5-3B-Instruct was not measured because its licence does not
allow commercial use. Other work ran on the machine during parts of the run, so read the
times as accurate to about a fifth.

"Kind right" counts the true kind, and also client tampering or mixed when the case holds
tampering evidence of high or critical severity, since a synthetic aim cheat that also left a
loader is correctly described either way. "Honest flagged, accused" is a session the rules
flagged by mistake for which the analyst still named a cheat. Memory is the peak resident
size of the runtime on the test machine (see the note under Performance).

**Winner: Qwen2.5-1.5B-Instruct (4-bit GGUF, Apache-2.0).** It is within two cases of the
most accurate candidate at 40% of its time and memory, and every answer passed the output
check. It is the model the fetch scripts download and new bundles name. Qwen3-4B is the
alternative for a gateway on its own machine: `carthago-oracle set -bundle DIR
-local-model-id … -local-model-file … -local-model-sha256 …` switches a bundle to it.

The table above was measured on case files from the first version of the synthetic data. The
winner and the stub were measured again on the reference bundle's final data (again 56 cases
from the calibration split), at the default thread cap of this machine (2 threads) and with
nothing else running:

| Analyst | Answers that passed the check | Kind right | Cheating kept for review | Honest flagged, accused | Honest clean, accused | Median, 90th percentile, first case | Peak memory |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Stub (rules, no model) | 56/56 | 25/36 | 36/36 | 7/16 | 0/4 | under 1 ms | – |
| Qwen2.5-1.5B-Instruct | 56/56 | 21/36 | 36/36 | 9/16 | 0/4 | 6.7 s, 8.4 s, 11.9 s | 2.05 GB |

A case is about 1,030 tokens in and 70 out. The first case includes loading the model.

**What the benchmark also shows.** The deterministic stub names the kind of cheat at least as
well as the small models: 30 of 36 against 17 to 31 in the six-model run, and 25 of 36
against the winner's 21 on the final data. It also accuses fewer honest sessions than most.
Out of the box the language model adds the written summary, not accuracy, and it sometimes
words a summary more firmly than the evidence supports. That is why the opinion is advisory,
why every opinion lists the evidence rows it cites, and why the path below exists to tune the
model on a studio's own reviewed cases. About half of the honest-but-flagged sessions are
"accused" by every analyst including the stub: the analyst reads the evidence the rules
produced, and when a rule is wrong the opinion repeats the mistake. An analyst opinion is not
a second, independent detection.

Carthago did not train the language model. See `THIRD-PARTY-NOTICES.md`.

## Performance

The game client is unchanged: `git diff carthago-dev..ai-engine -- client proto sdk` is
empty, and so is the diff of the gateway's connection code (`backend/internal/gateway`,
`backend/internal/attest`). In the pipeline the Oracle adds one non-blocking channel send per
heartbeat and one hand-over of the match summaries when a match ends. Everything else runs on
the Oracle's own goroutine or in the analyst's process.

**Handshake, heartbeat and telemetry ingest, before and after** (4-vCPU Xeon VM, SQLite
store; `go test ./internal/oracle/train -run xxx -bench 'Heartbeat|Gameplay'`, medians of 3
to 5 runs; the handshake row is the gateway's own `handshake_ms` over 108 handshakes, 18 at a
time, measured twice):

| Path | Oracle off | Oracle on |
| --- | --- | --- |
| Handshake, gateway side (median of 108, two measurements) | 14 ms, 13 ms | 13 ms, 12 ms |
| Heartbeat hand-off: what the client's connection waits for | 0.21 µs | 0.24 µs |
| Heartbeat, full processing on the pipeline worker, store writes included | 61.3 µs | 60.1 µs (57.8 to 76.9) |
| Gameplay batch: one second of a ten-player match, received to acknowledged | 2.93 ms | 2.87 ms |
| The batch that ends a match | 17.4 ms | 17.8 ms |
| The Oracle's own work per finished match (ten sessions scored and stored, after the acknowledgement, on its own goroutine) | – | 3.0 ms |

The differences in the first five rows are inside the run-to-run spread.

**Gateway CPU and memory** (the check script's traffic: 18 sessions with a heartbeat every
two seconds, two replayed matches, six flagged sessions; sampled once a second):

| Phase | Gateway, Oracle off | Gateway, Oracle on | Analyst runtime |
| --- | --- | --- | --- |
| No sessions | 0.0% of one core, 24.6 MB | 0.0%, 24.4 MB | not running: no CPU, no memory |
| 18 sessions connected | 0.31% of one core, 40.1 MB | 0.34%, 41.5 MB | not running |
| Sessions ended, analyst reviewing six cases | – | 0.75% of one core, 38.5 MB | 2 threads busy for 43 s in all, at nice 10; 2.08 GB resident |
| 90 s after the last case | – | 0.0% | stopped: no CPU, no memory |

The six cases took 12.5 s for the first (with the model load) and 5.8 to 7.0 s for each of
the others. The gateway's 0.75% while reviewing includes hashing the 1.1 GB model file before
the start.

**Memory on other CPUs.** The test machine's CPU has AMX, and llama.cpp's AMX code keeps a
second copy of the weights, so the runtime's resident size here is about twice the model
file: 1.2 GB private plus 0.9 GB of the mapped file. On a CPU without AMX, which is nearly
every gaming PC, expect roughly the size of the file plus half a gigabyte. That figure is an
expectation from how llama.cpp maps a model; it has not been measured on such a machine.

**On the same PC as the game.** By default the analyst does not run while a session is
connected, runs at below-normal priority, uses at most half the cores (at most 4), handles
one case at a time and exits 90 s after the last one. A case took 4.9 s on 3 threads and
6.7 s on 2; `-oracle-threads 1` was not measured. `-oracle-analyst off` or `stub` removes the
runtime entirely and keeps the scores.

## What stays secret

**Kept on the gateway host only:** the bundle (behaviour-model curves, thresholds, prompts,
the name and hash of the analyst model), feature vectors, case files, and the pseudonym key.

- The bundle is loaded from a path outside the dashboard's static directory. The dashboard
  embeds its static files at build time and has no route that reads bundle files from disk.
  The `/oracle` dashboard route is an authenticated studio intelligence view that shows only
  human-readable labels, triage rankings, sparklines, and aggregate metrics — never the
  bundle files, raw feature keys, feature values, thresholds, prompts, or case JSON. The
  check script verifies that `/oracle` renders cleanly without leaking any secret token,
  that `/oracle/manifest.json`, `/oracle/behaviour-model.json`, and case/feature paths
  return non-200 on both dashboard and gateway ports, and that `/oracle` is never served on
  the client gateway port.
- The dashboard shows, to a signed-in studio and for its own sessions only: the score, the
  band, the labels of the top signals with the direction and relative size of their effect,
  the analyst's opinion and the ids of the bundle and models. It never shows a threshold, a
  feature value, a curve, a prompt or a case file.
- Nothing is sent to a client or a game server. The client protocol has no Oracle message.
- The log at the default level carries the bundle and model ids and, for a case that could
  not be judged, the session id and a reason code. Verdict text, case files, feature values
  and provider errors never appear at the default level.
- The gateway warns at startup when the bundle directory is readable by other users.

**What an attacker can still learn.**

- The source is in this repository. Which signals exist and how they are computed is public,
  and so is the reference prompt. What is secret in a deployment is the studio's bundle:
  train it with a private seed, and later on private labelled data, and replace the prompts.
  A bundle trained with the public defaults and a known seed can be reproduced by anyone.
- A cheater who gets banned or reviewed learns that some combination of behaviour was
  noticed. With many accounts and slow changes they can estimate where a threshold lies.
  Scores are never shown to players, enforcement is a human decision, and the Oracle never
  acts in real time, so each probe costs a reviewed account and returns one bit, late.
- Anyone with read access to the gateway host or the store reads everything. The Oracle adds
  no protection against a compromised host.
- A studio employee with dashboard access sees scores and top-signal labels of that studio's
  players, and could infer roughly which behaviour raises a score.

## Reviewer labels and private tuning

**Labelling.** Every session page has a "Reviewer label" card: confirmed cheat, cleared or
unsure, an optional kind of cheat and a note of up to 280 characters. A label can be changed
or removed; every change is appended to the label's history with who, when and from which
address. A session with client integrity evidence of high or critical severity shows a
suggested label ("Confirmed cheat · Client tampering") that the reviewer accepts with one
click; the suggestion is never applied by itself. Labelling works for sessions that have
integrity evidence but never joined a match, which is the case when a game is watched from
outside without match data.

**Who may label, and under which name.** Labelling needs the reviewer role (see
`docs/dashboard-security.md`). An admin and a reviewer see the forms; a read-only account
sees the Oracle's result, the label and its history, and no form, and the route refuses a
request it makes by hand. The form carries the sign-in's token and the request must be
same-origin, like every other form of the dashboard.

- **Signed in with an account:** the label is recorded under the account's name. The form
  has no name field, and a name sent anyway is ignored.
- **Demo login** (the shared studio key, offered only on the gateway's own machine while the
  studio has no account): nobody is known by name, so the form asks for one and remembers it
  in the browser. Treat that name as a note, not as proof of who labelled.

Every label change is also written to the studio's audit log (`label.set`,
`label.accept_suggestion`, `label.remove`, under Audit, Changes) with the account, the
address, the session and the player. For the demo login the entry says so and gives the name
that was typed. The address a label came from is shown to admins only, in the history on the
session page as in the audit log.

**Export.** `carthago-oracle export -data <gateway data dir> -tenant <studio> -out <dir>`
writes two files, readable by the owner only:

- `behaviour.jsonl`: one line per labelled session with the label, the kind of cheat, the
  feature vector and pseudonyms for the player and the session. No player id, session id,
  device id, note or reviewer name.
- `analyst.jsonl`: one chat example per labelled session in the common fine-tuning format
  (`messages` with system, user and assistant turns): the bundle's prompt, the pseudonymised
  case file, and the verdict the label implies.

It prints how many sessions of each class it found and what is still missing.

**Reviewer disagreement.** `carthago-oracle disagreement -data <gateway data dir> -tenant <studio>`
(add `-json` for machine-readable output) compares reviewers' own labels (excluding automatic
ban labels) against the behaviour model's score bands (`clear`, `watch`, `review`) and
against the analyst's opinions, split between the rule stub and language-model AI opinions.
Use it during a trial period to check how often reviewers clear sessions in the review band
or disagree with an AI summary before deciding whether to keep the language model turned on.

**How many labels before retraining is worth it.** From the learning curves on synthetic
sessions (`carthago-oracle curve`; honest and cheating sessions in the proportion 70:30,
measured on the same 1,200 held-out sessions):

| Training sessions (honest + cheating) | AUC | Cheating sessions in review |
| --- | --- | --- |
| 35 + 15 | 0.836 | 33% |
| 140 + 60 | 0.954 | 54% |
| 280 + 120 | 0.978 | 62% |
| 560 + 240 | 0.989 | 65% |
| 1,120 + 480 | 0.996 | 84% |
| 2,460 + 1,140 | 0.997 | 87% |

With all honest sessions and only 100 cheating ones the model sends 37% of cheating sessions
to review; with 400 it sends 77%. Honest sessions matter less: 400 are enough for the fit.
The tool therefore reports a label set as ready from:

- **400 confirmed cheating sessions**, and **100 of each kind** the model should recognise
  (fewer cannot measure that kind's recall to within about ten points);
- **600 cleared sessions**. The fit needs fewer, but 600 held-out cleared sessions with none
  in review is the least that bounds the honest review rate at 0.5% with 95% confidence. A
  studio that holds out one fifth for that test needs 3,000 cleared sessions in all;
- **50 distinct players**, so the model learns behaviour and not a few people's habits.

Real play is noisier than the simulator, so read these as lower bounds. Below them, use
labels to check the model (`carthago-oracle eval -labelled behaviour.jsonl`), not to retrain
it.

**Retraining the behaviour model.** `carthago-oracle train -labelled behaviour.jsonl
-labelled-repeat N -seed … -out <new bundle>` adds the labelled sessions to the synthetic
ones (each counted N times) and writes a new bundle with a new id. Point the gateway at it and
restart.

**Labels from bans.** A ban on corroborated evidence, or on strong evidence that a reviewer has
made or confirmed, labels the banned account's recent sessions as confirmed cheating, with the
ban as the source; lifting the ban removes them. The export
includes them, and `train -labelled` prints how many real labels it used and how many of them
came from bans. See `docs/learning-from-bans.md`.

**Tuning the analyst.** `analyst.jsonl` is the training file for a LoRA or full fine-tune of
the base model with any standard trainer (for example llama.cpp's or Hugging Face's tools).
This repository does not run the fine-tune: it needs a GPU and a set of reviewed cases that
does not exist yet. After tuning, convert the result to GGUF, put the file in the runtime's
`models` folder and run `carthago-oracle set -bundle DIR -local-model-id <name>
-local-model-file <file> -local-model-sha256 <hash> -prompt-version <version>`. The gateway
then refuses to start the analyst on any other file.

**How this keeps a studio's model secret.** The tuned weights, the prompts and the labelled
data never leave the studio's gateway host: training happens on the studio's own machine from
its own export, the bundle names the model by hash, and no part of it is published, embedded
in a client or sent to another studio. Two studios running the same Carthago release
therefore run different Oracles.

## Limits

- Synthetic data only for the reference behaviour model, as described above. No real player
  data was used to train the shipped reference curves; real-world precision and false-positive
  rates are measured per studio from its own reviewer labels on `/oracle` and in
  `carthago-oracle insights`.
- The Oracle sees a session only through the pipeline's summaries and stored evidence. A
  cheat that neither the client scanners nor the game-server statistics can express is
  invisible to it.
- Cross-match trajectory aggregation and toggle detection run over stored sessions of each
  player within a tenant; a cheater who rotates accounts and hardware identities across
  every single match will appear as separate single-session accounts.
- The analyst reads the same evidence as the reviewer. It summarises; it does not detect.
- The local runtime is tested with the real model on Linux x86-64. The Windows start, stop,
  priority and thread-cap code is tested with a stand-in server under Wine only; the real
  `llama-server.exe` has not been run by these tests (it crashes under Wine), and the
  PowerShell fetch script was run under PowerShell 7 on Linux, not under Windows PowerShell 5.1.
- Model files are bit-identical for the same seed on the same CPU architecture only.

## Hardware & Kernel Resistance Signal Wiring

Carthago Oracle incorporates the four pure user-mode + server-authoritative hardware/kernel
resistance signals (`docs/hardware-and-kernel-resistance.md`) into cross-match trajectories,
structured Evidence Briefs, and vocabulary-gated analyst case files without relaxing any
safety or blind-review invariant:

- **Kernel DMA Protection (IOMMU / VT-d / AMD-Vi):** `AttestationNote` on session briefs
  reports whether `FlagDMAProtection` is enforced; cross-match trajectories detect
  `DMAProtectionDropped` (enforced in an earlier session, absent in the latest). Dropping or
  lacking IOMMU alone never escalates a clean player; paired with elevated risk it surfaces
  in the Toggle & Escalation Watchlist and brief context.
- **BYOVD vulnerable drivers (`vulnerable_driver`):** mapped to `FamilyEnvironment`
  (`WeightContext`) in analyst cases and surfaced in Evidence Briefs with exact SHA-256
  blocklist (`byovd_hash_match`) vs documented family name (`byovd_name_match`) context and
  an explicit caution note that legitimate hardware utilities bundle vulnerable drivers.
- **User-mode Raw Input mouse/HID forensics (`input_anomaly`):** mapped to `FamilyInput`
  with `WeightContext` (never produces a standalone analyst cheat verdict), excluded from
  trajectory `DistinctMechanisms` and the Signal Precision Leaderboard because it is
  strictly `ClassTrial`/`TierAdvisory`, and surfaced in Evidence Briefs with a caution note
  covering multi-mouse setups, trackpads, KVM switches, and accessibility tools.
- **Server-side phantom decoy interactions (`decoy_interaction`):** mapped to
  `FamilyInformation` (`wallhack_information`), strictly filtered to `SourceGameplay`
  (client-sourced rows ignored across trajectory, brief, analyst, and learning), surfaced in
  Evidence Briefs with server-authoritative corroboration wording and a human-review caution
  note.

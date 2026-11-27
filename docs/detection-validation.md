# Detection validation

How the gameplay rules are measured, what was measured, and what the measurements do not
show.

**Every figure in this document comes from synthetic matches.** The players are
distributions written by hand. The figures say how the rules behave under those
assumptions and where they break when an assumption changes. No false-positive rate has
been measured on real players, for any rule, and none of the figures below may be quoted
as one. What is needed for that is listed at the end.

## The framework

`backend/internal/validate` builds matches whose ground truth is known and runs them
through the rules the way the gateway does: batch by batch, evaluating after each.
`carthago-validate` prints the tables.

```
cd backend
go run ./cmd/carthago-validate                      # the whole suite, about a minute
go run ./cmd/carthago-validate -warm-matches 0      # a gateway that has just started
go run ./cmd/carthago-validate -scenarios bots,lan_player -matches 1000 -seed 7
go run ./cmd/carthago-validate -promote-rules time_to_damage_baseline -reaction-rule time_to_damage_baseline
go run ./cmd/carthago-validate -trial-rules angle_snap -json counts.json
```

The same seed gives the same tables. `go test ./internal/validate` runs a small part of
the suite at a fixed seed and fails when a change to a rule or a threshold moves what it
pins; `TestDefaultThresholdsArePinned` in `internal/analyzer` fails when a threshold
changes at all. Either failure means: run the full suite, look at both tables, and update
this document.

What is measured, per rule:

| Measure | How |
| --- | --- |
| False positives | honest player-matches a rule flagged, per scenario, with the exact (Clopper-Pearson) one-sided 95% upper bound on the rate. With no flag in *n* player-matches the bound is about 3/*n*: a run of 3,000 cannot show a rate below 0.1%. |
| Recall, false negatives | matches in which one player has a tell (below); the share the rule for that tell flagged, with the 95% lower bound, and the share it missed |
| Precision | from recall and the false-positive rate in the same scenario at a stated prevalence (2% of players by default). The prevalence is an assumption. |
| Detection latency | median time into the match at which the rule first flagged |
| Coverage | share of player-matches in which the rule had enough to judge (`Match.Judged`). A rule that did not judge a player did not clear them. |

### Scenarios

The reference is a ten-player match of ten minutes on a 64 Hz server, mouse and keyboard,
15 to 80 ms round trip. Each other scenario changes one thing the rules know little or
nothing about.

| Scenario | What changes |
| --- | --- |
| `tick_128`, `tick_20` | the server's tick rate |
| `high_sensitivity` | players who flick 1.6 to 2.5 times as fast as the median |
| `controller`, `touch` | the input device: a stick turns at a bounded rate; a swipe ends when the finger lifts |
| `controller_snap_assist` | the game itself turns an assisted player's view onto a target within one tick, in four fights out of ten |
| `connection_stalls` | 80 to 250 ms round trip, six stalls a minute of 80 to 400 ms after which the held commands arrive at once |
| `lan_player` | one player at 5 ms among players at 120 to 200 ms |
| `bots` | 4 people and 6 bots that all take about 700 ms to hit |
| `small_lobby` | 4 players |
| `strong_player` | one player rated 2500 among players rated about 1000 |
| `unrated` | the game server sends no rating |
| `headshot_weapons` | half the fights with a weapon that lands twice a rifle's share of headshots |
| `view_resets` | the game sets a player's view once a minute and the integration does not report it |
| `view_resets_reported` | the same, reported as the server SDK's `view_reset` does |
| `tick_stamps` | trigger presses stamped with the server tick instead of the client's time |
| `long_match` | 40 minutes |

### The players

Honest players follow the habits the Oracle's training data assumes
(`internal/oracle/train`): a rating, a headshot share around the rating's curve (standard
deviation 3.5 points), a reaction time that is log-normal between players and within a
player, minimum-jerk flicks whose duration grows with the angle, a command rate just
under one per tick, and, for two players in three, trigger tapping with an interval spread
of 16 to 60%. The round trip is added to every reaction time.

The cheating players are honest players with one tell laid over their telemetry: a view
that jumps and stays (`aim_snap`), the same jump spread over 4 to 7 ticks (`aim_smoothed`),
55 to 92% headshots (`headshots`) or 10 to 30 points above the player's own share
(`headshots_subtle`), most first hits 15 to 100 ms after the target appeared (`reaction`)
or a quarter to a half of them at 90 to 170 ms (`reaction_subtle`), 1.10 to 1.6 commands
per tick (`speed`) or 1.025 to 1.085 (`speed_subtle`), trigger intervals with a spread of
0.2 to 1.8% (`macro`) or 2 to 7% (`macro_subtle`). These are numbers in a telemetry
generator. There is no cheat in the repository and nothing that could be used as one.

## What was measured

Seed 1, 300 honest matches per scenario (3,000 player-matches; 1,200 in `bots` and
`small_lobby`), 200 matches per tell with one such player each. "Before" is the rule set
at the start of this work, "after" the rule set described in the next section, once
without a cross-match baseline (a gateway that has just started) and once with a baseline
filled from 100 further honest matches of the same scenario.

### Honest players flagged by any rule

| Scenario | Player-matches | Before | After, no baseline yet | After, baseline filled | 95% upper bound (after, filled) | Recorded flag-only (after, filled) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| reference | 3000 | 3 | 0 | 0 | 0.10% | 1 |
| tick_128 | 3000 | 4 | 0 | 0 | 0.10% | 5 |
| tick_20 | 3000 | 1 | 1 | 1 | 0.16% | 2 |
| high_sensitivity | 3000 | 6 | 3 | 1 | 0.16% | 1 |
| controller | 3000 | 2 | 0 | 0 | 0.10% | 1 |
| controller_snap_assist | 3000 | 760 | 2 | 2 | 0.21% | 756 |
| touch | 3000 | 4 | 1 | 0 | 0.10% | 2 |
| connection_stalls | 3000 | 5 | 2 | 0 | 0.10% | 0 |
| lan_player | 3000 | 1 | 1 | 1 | 0.16% | 24 |
| bots | 1200 | 9 | 1 | 1 | 0.39% | 0 |
| small_lobby | 1200 | 0 | 0 | 0 | 0.25% | 0 |
| strong_player | 3000 | 2 | 0 | 0 | 0.10% | 0 |
| unrated | 3000 | 0 | 0 | 0 | 0.10% | 2 |
| headshot_weapons | 3000 | 289 | 111 | 18 | 0.89% | 1 |
| view_resets | 3000 | 2964 | 2964 | 2964 | 99.11% | 0 |
| view_resets_reported | 3000 | not run | 1 | 1 | 0.16% | 2 |
| tick_stamps | 3000 | 5 | 0 | 0 | 0.10% | 7 |
| long_match | 3000 | 9 | 5 | 5 | 0.35% | 0 |

Which rule, where a count is not zero:

- `headshot_rate` produced every "before" flag except those named below, and what is
  left after: 18 in `headshot_weapons`, 5 in `long_match`, 2 in `controller_snap_assist`,
  1 each in `high_sensitivity`, `bots` and `view_resets_reported`. These are honest
  players whose own share is well above their rating's curve.
- `angle_snap`: 755 of 3,000 aim-assisted players before (25.2%), none after; the same
  755 are recorded flag-only. 2,964 of 3,000 in `view_resets`, before and after.
- `time_to_damage`: 6 of 1,200 people in `bots` before, none after; 1 each in `tick_20`
  and `lan_player`, before and after.
- `command_rate`, `macro_interval`: none in any scenario. `macro_interval` judged 63 to
  67% of players (those who tap), and none in `tick_stamps`, where the rule correctly
  declines to judge.
- Flag-only apart from the assisted players: `time_to_damage_baseline` (next section).

### Players with a tell

Recall of the rule that is there for the tell. "After" is with the baseline filled.

| Server | Tell | Rule | Before | After | 95% lower bound (after) | Median time to flag (after) |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| 64 Hz | aim_snap | angle_snap | 100.0% | 100.0% | 98.5% | 150 s |
| 64 Hz | aim_smoothed | angle_snap | 0.0% | 0.0% | 0.0% | - |
| 64 Hz | headshots | headshot_rate | 100.0% | 99.5% | 97.7% | 360 s |
| 64 Hz | headshots_subtle | headshot_rate | 52.0% | 32.0% | 26.6% | 420 s |
| 64 Hz | reaction | time_to_damage | 0.0% | 0.0% | 0.0% | - |
| 64 Hz | reaction_subtle | time_to_damage | 0.0% | 0.0% | 0.0% | - |
| 64 Hz | speed | command_rate | 100.0% | 100.0% | 98.5% | 30 s |
| 64 Hz | speed_subtle | command_rate | 8.0% | 8.0% | 5.1% | 30 s |
| 64 Hz | macro | macro_interval | 100.0% | 100.0% | 98.5% | 120 s |
| 64 Hz | macro_subtle | macro_interval | 4.5% | 4.5% | 2.4% | 120 s |
| 128 Hz | aim_snap | angle_snap | 99.5% | 99.5% | 97.7% | 120 s |
| 128 Hz | aim_smoothed | angle_snap | 0.0% | 30.0% | 24.7% | 450 s |
| 128 Hz | headshots | headshot_rate | 100.0% | 99.5% | 97.7% | 330 s |
| 128 Hz | headshots_subtle | headshot_rate | 48.5% | 29.5% | 24.2% | 450 s |
| 128 Hz | reaction | time_to_damage | 0.0% | 0.0% | 0.0% | - |
| 128 Hz | speed, macro | command_rate, macro_interval | 100.0% | 100.0% | 98.5% | 30 s, 120 s |
| 20 Hz | aim_snap | angle_snap | 0.0% | 0.0% | 0.0% | - |
| 20 Hz | headshots | headshot_rate | 99.5% | 99.5% | 97.7% | 330 s |
| 20 Hz | headshots_subtle | headshot_rate | 44.0% | 24.5% | 19.6% | 480 s |
| 20 Hz | reaction | time_to_damage | 1.5% | 1.5% | 0.4% | 150 s |
| 20 Hz | speed, macro | command_rate, macro_interval | 100.0% | 100.0% | 98.5% | 60 s, 120 s |

Without a baseline (a gateway that has just started), `headshots_subtle` is found in
37.0%, 33.5% and 30.0% of matches at 64, 128 and 20 Hz; the other rows are the same.

What the table says plainly:

- **The lobby comparison of `time_to_damage` finds none of the fast players in an
  ordinary lobby**, before or after. The reaction samples of nine honest players are
  spread so widely that a median of 100 ms is not 3.5 robust deviations below them. The
  rule fires in a lobby that is tight (the fixture of its unit test, a lobby of bots).
  The cross-match rule below finds them, and is flag-only.
- **`angle_snap` finds nothing at 20 Hz** (the threshold is scaled to 112° per tick
  there) and nothing that is spread over several ticks at 64 Hz.
- **The headshot rule finds fewer of the subtle tell than before.** That is the price of
  the change described below, and a decision for the owner.
- Subtle speed and subtle macro tells are mostly below the thresholds by construction.

Precision at an assumed 2% prevalence, after, 64 Hz: at least 95% for `aim_snap`,
`headshots`, `speed` and `macro` (lower bounds of recall and of the false-positive rate;
no honest player was flagged by those rules in the reference run, so the point estimate
is 100% and means little); at least 84% for `headshots_subtle`.

### The cross-match reaction rule, promoted

`time_to_damage_baseline` is flag-only by default. Measured as if it counted
(`-promote-rules time_to_damage_baseline`), with the baseline filled:

| Scenario | Honest player-matches flagged by it | 95% upper bound | Judged |
| --- | ---: | ---: | ---: |
| reference | 1 of 3000 | 0.16% | 90% |
| tick_128 | 5 of 3000 | 0.35% | 91% |
| tick_20 | 2 of 3000 | 0.21% | 91% |
| tick_stamps | 7 of 3000 | 0.44% | 91% |
| lan_player | 24 of 3000 | 1.12% | 90% |
| touch, unrated | 2 of 3000 each | 0.21% | 91%, 100% |
| high_sensitivity, controller, controller_snap_assist, headshot_weapons | 1 of 3000 each | 0.16% | 89 to 91% |
| connection_stalls, strong_player, long_match | 0 of 3000 | 0.10% | 90 to 91% |
| bots, small_lobby | 0 of 1200 | 0.25% | 0% (400 players never fill a tier) |

| Server | Tell | Found | 95% lower bound | Median time to flag | Precision at 2% prevalence |
| --- | --- | ---: | ---: | ---: | ---: |
| 64 Hz | reaction | 79.5% | 74.2% | 180 s | 98% (at least 91%) |
| 128 Hz | reaction | 87.0% | 82.4% | 180 s | 91% (at least 83%) |
| 20 Hz | reaction | 70.5% | 64.7% | 180 s | 96% (at least 86%) |
| any | reaction_subtle | 0 to 2% | | | |

The 24 in `lan_player` are the reason the rule is not on by default: a fast honest player
whose connection is 150 ms better than everybody else's looks like the tell. The gateway
is not told a player's latency, so it cannot correct for it.

## What changed in the rules

| Rule | Change | Finding |
| --- | --- | --- |
| `headshot_rate` | The test used to run again after every batch at its full significance, so a lucky streak had as many chances as the match had batches. The looks of a match now share the significance of one test: look *k* tests at `HeadshotZ`'s significance divided by (*k*+1)(*k*+2), which adds up to it over any number of looks. For a player at the baseline the chance of being flagged in a match is at most 1 in 31,600 however long the match is and however it is cut into batches (unit test: 1 of 150,000 simulated players over 400 hits looked at after every hit, against 22 of 150,000 under the old rule). Everything the new rule flags, the old one flagged. | DET-02 |
| `headshot_rate` | Hits are counted per weapon. Where the tenant's finished matches show a higher headshot share for a weapon at the player's skill tier than the rating curve assumes (at least 2,000 hits), that share is the expectation for the hits made with it. It never lowers the expectation below the curve. | DET-02 |
| `time_to_damage` | Bots are no longer part of the lobby a person is compared with. | DET-01 |
| `time_to_damage_baseline` | New. The same question against the median reaction times of at least 200 players of the same skill tier (rating bands of 500) in the tenant's earlier matches, on a logarithmic scale. On a server slower than 64 Hz the 180 ms limit is lowered by the extra length of a tick. Flag-only until promoted. | DET-01 |
| `angle_snap` | Above 64 Hz the movement is measured over as many ticks as one 64 Hz tick lasts, so the same jump is seen on a faster server. At 64 Hz and below nothing changes. | DET-03 |
| `angle_snap` | Evidence about a player the game server marks as aim-assisted is recorded flag-only: an assist that turns the view onto a target is the movement the rule looks for. | DET-03 |

Not changed: every threshold (`TestDefaultThresholdsArePinned`), `command_rate`,
`macro_interval`, the statistics the Oracle's features are made from (`Match.Summary`),
and the class and tier of every existing rule. Statistical and behavioural evidence still
cannot reach a ban: the policy reads integrity and ledger evidence only
([`enforcement.md`](enforcement.md)).

**The cross-match baseline** (`analyzer.Baseline`) is kept per tenant, in the gateway's
memory. A finished match adds its people: never a bot, never a player any rule produced
evidence about in that match, flag-only evidence included. It holds the newest 2,048
median reaction times per skill tier and hit counts for at most 512 weapon-and-tier
pairs, whatever a game server sends. **It is empty after a restart**, and the rules fall
back on the lobby and the rating curve until it has filled again. It is not stored, and
it is not shared between tenants.

**What the owner should decide.** The headshot change lowers both the false flags and the
recall of the subtle tell (52% to 32-37% at 64 Hz in this suite). `HeadshotZ` is the one
number that moves both. At 3.54 (1 in 5,000 per match, the rate the old rule's comment
gave for it), eight scenarios of the suite (reference, tick_128, high_sensitivity,
controller, touch, connection_stalls, strong_player, long_match; 24,000 honest
player-matches, no baseline) give 29 honest flags and 47.5% recall of the subtle tell at
64 Hz, against 35 and 52% before and 11 and 37% at the 4.0 that is set. Synthetic numbers cannot settle which is right for a game.

## Flag-only mode

A rule that is new, or that someone doubts, can run without consequences.

- `carthago-gateway -trial-rules a,b` puts rules on trial; `-promote-rules a,b` takes
  rules off that are on trial by default. A name that is not a rule the pipeline writes
  is refused at start.
- A rule on trial is evaluated as always. Its evidence is stored with the class `trial`,
  tier advisory, severity info, and what it would have been (severity, integrity) kept
  beside it. It adds nothing to risk, raises no notice, kicks nobody, is not read by the
  ban policy, and is not a reason for the Oracle's analyst to open a case.
- `carthago-gateway trial report -tenant ID [-days N]` lists, per rule, how many rows and
  players the trial produced and what severity they would have had.
- A rule can also mark single pieces of evidence flag-only when it is not validated for
  the player in question (`angle_snap` and aim assistance).
- A rule added to the rules' table must be put on trial by default or added to the list
  of established rules in `internal/analyzer/trial_test.go`; the test fails otherwise.
  `time_to_damage_baseline` is the first rule that started this way.

## What the gateway takes on trust

Aim tracks, visibility, shots, sounds, map geometry (unless pinned with `-map-pins`),
ratings, the input device, the aim-assist and bot flags, and economy events come from the
studio's game server, authenticated with the game server's key. The gateway checks their
shape and bounds and nothing else. That is the trust boundary: the game server is part of
the studio's trusted side, as the gateway is.

What follows from it:

- Whoever controls a game server or its key can make any gameplay rule say anything about
  any player of that tenant, and can keep it silent. This is one reason gameplay evidence
  is never read by the ban policy.
- A rating the game server sends decides the headshot expectation and the skill tier. A
  wrong or missing rating moves both.
- A slot marked as a bot or as aim-assisted is treated as one. The flags come from the
  game server, not from the player.
- An integration that samples a view across a change the game itself made (a spawn, a
  teleport, a forced camera) without calling `view_reset` gets nearly every player
  flagged by `angle_snap` (`view_resets` above). The rule cannot tell the two apart.

## Decoys, and hardware cheats

Rules 4 to 8 of [`decoys.md`](decoys.md) (what is rendered, what is audible, what takes
damage) are the game's to keep. The gateway sees a decoy's track and the player's
reaction to it; it cannot see what the client drew or played. A game that breaks those
rules shows decoys to honest players or produces evidence that means nothing.
`decoy_reaction` is therefore flag-only evidence of the behavioural class and stays so.

No rule here detects a DMA card or any other hardware that reads memory from outside the
PC, and user-mode software cannot do so reliably. What such a cheat does with the
information is the only thing the gateway sees: the information-leak score, decoy
reactions, reaction times and aim. All of that is statistical, raises the cost of
cheating unnoticed, and proves nothing about a single player.

## What these measurements do not show, and what would

- **No real player is in any figure.** Real reaction times, flicks, headshot shares per
  weapon, stalls and input devices may differ from every assumption above. A rule with no
  false flag in 3,000 synthetic player-matches has shown that its rate is below 0.1% on
  the synthetic players, and nothing about others.
- **Needs real matches:** honest-player telemetry from the studio's own game, per mode,
  device and weapon, replayed through `carthago-validate`'s measures; a period in which
  `time_to_damage_baseline` runs flag-only and `trial report` is read; the same for
  `angle_snap` on a game with aim assistance; reviewer labels for recall. About 3,000
  honest player-matches per segment are needed before a rate of 1 in 1,000 can be bounded
  at all, and about 30,000 for 1 in 10,000.
- **Not modelled:** game modes, weapon recoil and range, spectating and death cameras,
  latency per player as the rules see it, packet loss, crosshair events, the
  information-leak and decoy rules (they have their own simulator, `knowledge/synth`,
  with its own synthetic caveat), and every client-side rule.
- **Client-side rules** are covered by a corpus of what ordinary software does to a game
  process (`TestOrdinarySoftwareIsNeverStrongEvidence`): overlays, capture hooks, frame
  counters, launchers, JIT code, hardware-monitor drivers, crash handlers, mod libraries,
  input injected by Steam Input, remote play and accessibility tools. The corpus is
  findings written by hand in the form the client reports them. Whether a real overlay
  on a real Windows PC produces exactly those findings is checked only by running it.
- **The limits of the scanner-health signals** (staleness, challenge deadlines, stall
  time) are chosen, not measured. Measuring them needs real Windows PCs under load.

# Learning from bans

A ban that rests on enough evidence teaches the product two things: which sessions were a
cheater's, for the Oracle's training data, and which files only cheaters load, for the list
of known cheats. Both stay inside one studio. Nothing here bans anybody by itself, and no
file is put on the list without a reviewer.

## Ban labels

When such a ban is made, the session it was made from and the banned account's other
sessions of the last 30 days get the label "confirmed cheat" in the same store as the
reviewer labels, with the source `ban` and the ban's reference. On the session page the
label card shows it as set by `ban CW-XXXX-XXXX`.

- A ban the gateway makes by itself (under a ban policy, see `docs/enforcement.md`) labels
  when its evidence was corroborated or better: strong observations from two independent
  mechanisms. A ban on one strong observation labels nothing until a reviewer has
  confirmed it, so that one wrong finding cannot write "confirmed cheating" into the
  training data. The same holds for an entry of the shadow pool.
- A ban a person makes on the dashboard labels when the player's evidence on record was
  strong, or the session it was made from holds a strong integrity finding of high
  severity. A ban on judgement alone labels nothing; the reviewer can label the session by
  hand.
- A session that already has a label keeps it. A label a reviewer sets later replaces the
  ban's and is the reviewer's from then on.
- Lifting the ban, on the dashboard or with `carthago-gateway bans lift -note`, or
  overturning it on appeal, removes the labels
  that ban made and no others. Every change is in the label history of the session.
- There are no automatic "clean" labels. A session is only called clean by a reviewer.

## Training on real labels

`carthago-oracle export` writes the labelled sessions of a studio, from reviewers and from
bans, and `carthago-oracle train -labelled` adds them to the synthetic sessions and says how
many it used (here on a small trial run, `-matches 8`):

```
real labels used: 6 (6 from bans, 0 from reviewers): 6 cheating, 0 clean, next to 96 synthetic sessions (behaviour.jsonl)
```

The export checks every label that names a ban against that ban once more and leaves it
out when the ban was lifted, is not on record, or is the gateway's own on one strong
observation that no reviewer has confirmed. It prints how many it left out. That covers
labels a gateway from before this rule wrote, and a label whose removal failed when its
ban was lifted. `TestBanLabelsReachTrainingOnlyWithCorroborationOrReview` follows a ban
through the export and through what `train -labelled` reads from it.

A ban the gateway makes by itself on corroborated evidence still labels without a person.
The evidence behind it comes from the client the account connected with, so it is as
trustworthy as the gateway's proof of who that client is. A studio that wants a person
behind every ban label runs its ban policy in review mode, where the gateway proposes and
a reviewer bans.

The bundle's manifest records the same. `carthago-oracle eval -labelled` checks a bundle on
them. The export no longer needs the Oracle to have run first: if the data directory has no
pseudonym key yet, it creates the one the Oracle will use.

## Proposed known cheats

From the file hashes the sessions already report, the gateway works out which unsigned
files banned accounts load far more often than established clean accounts. A file is proposed
when all of this holds:

- it is not validly signed (not signed, changed after signing, untrusted signer or expired
  certificate);
- it is outside the Windows folder (files under it are not in this evidence at all);
- at least N distinct accounts with a standing ban loaded it; N is the studio's setting,
  2 by default;
- among banned accounts and established clean accounts (unbanned accounts with at least 5
  sessions and no high-severity or integrity findings), banned accounts make up at least 80%
  of the loaders and at most 5% of all established clean accounts loaded it (on a brand-new
  studio with no 5-session accounts yet, all unbanned accounts are compared);
- it is not on the list of known cheats and was not dismissed.

Proposals are on the dashboard's Known cheats page under "Proposed", with the names the
file was loaded under and the counts. A reviewer approves one (it is added to the list
under the name the reviewer gives, with the counts in its note) or dismisses it (it is not
proposed again). Both are in the audit log. An admin sets N on the same page.

On the command line, against the gateway's data directory, running or not:

```
carthago-gateway cheats proposed -tenant demo -data <dir>
carthago-gateway cheats propose-after -tenant demo -accounts 1 -data <dir>
```

In the CS 1.6 kit, `-ProposeAfter 1` sets N for the local test gateway.

With a shadow period set, a caught player is not banned at once and the same learning
starts at entry into the pool, with labels of source `shadow`. See `docs/shadow-pool.md`.

## Limits

- A ban says the account cheated, not that every one of its sessions of the last 30 days
  shows it. Labels from bans are noisier than a reviewer's, and they are all "cheating":
  the clean side of the training data is still the simulator and the reviewers.
- While no account that is not banned has reported its files, the game's own unsigned
  files look like a cheat's: only banned accounts load them. The page says so in red. With
  one PC and one test account, expect the whole unsigned part of the game on the list.
- A cheat that is validly signed, or sits under the Windows folder, is never proposed.
- The proposals are worked out from the stored module evidence each time the page is
  opened. That is fine for a test and for a small studio; a large one needs it kept as a
  table.

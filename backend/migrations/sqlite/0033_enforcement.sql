-- Evidence provenance, expiry and de-duplication; bans that end; ban proposals a reviewer
-- decides; appeals. Times are Unix milliseconds.

-- What the gateway knows about where a piece of evidence came from and how much it can
-- carry. tier follows analyzer.Tier (0 advisory, 1 suspicious, 2 strong); class and
-- mechanism follow analyzer.Class and the mechanism names. observer is who saw it: client,
-- gateway or game_server. trust_level is the trust level of the session it was observed
-- in, -1 when it was not observed in a session.
--
-- Rows from before this migration keep tier 1 and an empty class: nothing recorded what
-- they were when they were written, so they are shown and add to risk as before, and no
-- ban policy counts them.
ALTER TABLE evidence ADD COLUMN tier INTEGER NOT NULL DEFAULT 1;
ALTER TABLE evidence ADD COLUMN class TEXT NOT NULL DEFAULT '';
ALTER TABLE evidence ADD COLUMN mechanism TEXT NOT NULL DEFAULT '';
ALTER TABLE evidence ADD COLUMN observer TEXT NOT NULL DEFAULT '';
ALTER TABLE evidence ADD COLUMN trust_level INTEGER NOT NULL DEFAULT -1;

-- fingerprint names what was observed, the same in every session of the player: risk and
-- corroboration count a fingerprint once. dedup names the finding within its session: a
-- finding reported again in the same session, also after a gateway restart, raises
-- occurrences and last_ms of the row it already has instead of adding a row.
ALTER TABLE evidence ADD COLUMN fingerprint TEXT NOT NULL DEFAULT '';
ALTER TABLE evidence ADD COLUMN dedup TEXT NOT NULL DEFAULT '';
ALTER TABLE evidence ADD COLUMN occurrences INTEGER NOT NULL DEFAULT 1;
ALTER TABLE evidence ADD COLUMN last_ms BIGINT NOT NULL DEFAULT 0;

-- After expires_ms a row is history: it is listed, and it adds nothing to risk or to a
-- decision. Rows from before this migration expire 90 days after they were observed.
ALTER TABLE evidence ADD COLUMN expires_ms BIGINT NOT NULL DEFAULT 0;
UPDATE evidence SET expires_ms = observed_ms + 7776000000, last_ms = observed_ms;

CREATE UNIQUE INDEX IF NOT EXISTS evidence_dedup ON evidence (tenant_id, session_id, dedup) WHERE dedup <> '';
CREATE INDEX IF NOT EXISTS evidence_player_tier ON evidence (tenant_id, player_hash, tier, expires_ms);

-- A ban ends at expires_ms; 0 is a ban without an end, which only a person can make.
-- tier is the tier the evidence reached when the ban was made (analyzer.Tier), and
-- decision the record of that decision as JSON: the policy in force, the evidence that
-- was counted as it stood, and the time, so the decision can be read and run again when
-- the evidence rows are gone. confirmed_by is the reviewer who confirmed an automatic
-- ban. override_reason is what an admin wrote to ban without an end on evidence that
-- does not carry it.
ALTER TABLE bans ADD COLUMN expires_ms BIGINT NOT NULL DEFAULT 0;
ALTER TABLE bans ADD COLUMN tier INTEGER NOT NULL DEFAULT 0;
ALTER TABLE bans ADD COLUMN decision TEXT NOT NULL DEFAULT '';
ALTER TABLE bans ADD COLUMN confirmed_by TEXT NOT NULL DEFAULT '';
ALTER TABLE bans ADD COLUMN confirmed_ms BIGINT NOT NULL DEFAULT 0;
ALTER TABLE bans ADD COLUMN override_reason TEXT NOT NULL DEFAULT '';

-- A ban the gateway proposes under the review policy. It refuses nobody; a reviewer
-- approves it, which makes a ban, or rejects it. One open proposal per player.
CREATE TABLE IF NOT EXISTS ban_proposals (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id   TEXT NOT NULL,
    player_hash TEXT NOT NULL,
    device_id   TEXT NOT NULL DEFAULT '',
    session_id  TEXT NOT NULL DEFAULT '',
    rule        TEXT NOT NULL DEFAULT '',
    reason      TEXT NOT NULL DEFAULT '',
    tier        INTEGER NOT NULL,
    decision    TEXT NOT NULL DEFAULT '',
    created_ms  BIGINT NOT NULL,
    state       TEXT NOT NULL DEFAULT 'open', -- open | approved | rejected
    decided_by  TEXT NOT NULL DEFAULT '',
    decided_ms  BIGINT NOT NULL DEFAULT 0,
    note        TEXT NOT NULL DEFAULT '',
    ban_ref     TEXT NOT NULL DEFAULT '' -- the ban an approval made
);
CREATE UNIQUE INDEX IF NOT EXISTS ban_proposals_open ON ban_proposals (tenant_id, player_hash) WHERE state = 'open';
CREATE INDEX IF NOT EXISTS ban_proposals_tenant ON ban_proposals (tenant_id, id);

-- What a banned player has to say, passed on by the studio with the reference the player
-- was shown. A reviewer upholds the ban or overturns it, which lifts it. One open appeal
-- per ban.
CREATE TABLE IF NOT EXISTS ban_appeals (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id   TEXT NOT NULL,
    ban_id      INTEGER NOT NULL,
    ban_ref     TEXT NOT NULL,
    player_hash TEXT NOT NULL,
    statement   TEXT NOT NULL DEFAULT '',
    created_ms  BIGINT NOT NULL,
    state       TEXT NOT NULL DEFAULT 'open', -- open | upheld | overturned
    decided_by  TEXT NOT NULL DEFAULT '',
    decided_ms  BIGINT NOT NULL DEFAULT 0,
    note        TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS ban_appeals_open ON ban_appeals (tenant_id, ban_id) WHERE state = 'open';
CREATE INDEX IF NOT EXISTS ban_appeals_tenant ON ban_appeals (tenant_id, id);

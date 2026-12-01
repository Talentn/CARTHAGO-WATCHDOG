-- Evidence provenance, expiry and de-duplication; bans that end; ban proposals; appeals.
ALTER TABLE evidence ADD COLUMN tier INTEGER NOT NULL DEFAULT 1;
ALTER TABLE evidence ADD COLUMN class TEXT NOT NULL DEFAULT '';
ALTER TABLE evidence ADD COLUMN mechanism TEXT NOT NULL DEFAULT '';
ALTER TABLE evidence ADD COLUMN observer TEXT NOT NULL DEFAULT '';
ALTER TABLE evidence ADD COLUMN trust_level INTEGER NOT NULL DEFAULT -1;

ALTER TABLE evidence ADD COLUMN fingerprint TEXT NOT NULL DEFAULT '';
ALTER TABLE evidence ADD COLUMN dedup TEXT NOT NULL DEFAULT '';
ALTER TABLE evidence ADD COLUMN occurrences INTEGER NOT NULL DEFAULT 1;
ALTER TABLE evidence ADD COLUMN last_ms BIGINT NOT NULL DEFAULT 0;

ALTER TABLE evidence ADD COLUMN expires_ms BIGINT NOT NULL DEFAULT 0;
UPDATE evidence SET expires_ms = observed_ms + 7776000000, last_ms = observed_ms;

CREATE UNIQUE INDEX IF NOT EXISTS evidence_dedup ON evidence (tenant_id, session_id, dedup) WHERE dedup <> '';
CREATE INDEX IF NOT EXISTS evidence_player_tier ON evidence (tenant_id, player_hash, tier, expires_ms);

ALTER TABLE bans ADD COLUMN expires_ms BIGINT NOT NULL DEFAULT 0;
ALTER TABLE bans ADD COLUMN tier INTEGER NOT NULL DEFAULT 0;
ALTER TABLE bans ADD COLUMN decision TEXT NOT NULL DEFAULT '';
ALTER TABLE bans ADD COLUMN confirmed_by TEXT NOT NULL DEFAULT '';
ALTER TABLE bans ADD COLUMN confirmed_ms BIGINT NOT NULL DEFAULT 0;
ALTER TABLE bans ADD COLUMN override_reason TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS ban_proposals (
    id          BIGSERIAL PRIMARY KEY,
    tenant_id   TEXT NOT NULL,
    player_hash TEXT NOT NULL,
    device_id   TEXT NOT NULL DEFAULT '',
    session_id  TEXT NOT NULL DEFAULT '',
    rule        TEXT NOT NULL DEFAULT '',
    reason      TEXT NOT NULL DEFAULT '',
    tier        INTEGER NOT NULL,
    decision    TEXT NOT NULL DEFAULT '',
    created_ms  BIGINT NOT NULL,
    state       TEXT NOT NULL DEFAULT 'open',
    decided_by  TEXT NOT NULL DEFAULT '',
    decided_ms  BIGINT NOT NULL DEFAULT 0,
    note        TEXT NOT NULL DEFAULT '',
    ban_ref     TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS ban_proposals_open ON ban_proposals (tenant_id, player_hash) WHERE state = 'open';
CREATE INDEX IF NOT EXISTS ban_proposals_tenant ON ban_proposals (tenant_id, id);

CREATE TABLE IF NOT EXISTS ban_appeals (
    id          BIGSERIAL PRIMARY KEY,
    tenant_id   TEXT NOT NULL,
    ban_id      BIGINT NOT NULL,
    ban_ref     TEXT NOT NULL,
    player_hash TEXT NOT NULL,
    statement   TEXT NOT NULL DEFAULT '',
    created_ms  BIGINT NOT NULL,
    state       TEXT NOT NULL DEFAULT 'open',
    decided_by  TEXT NOT NULL DEFAULT '',
    decided_ms  BIGINT NOT NULL DEFAULT 0,
    note        TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS ban_appeals_open ON ban_appeals (tenant_id, ban_id) WHERE state = 'open';
CREATE INDEX IF NOT EXISTS ban_appeals_tenant ON ban_appeals (tenant_id, id);

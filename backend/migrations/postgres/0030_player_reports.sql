-- Reports players make about other players, sent by the studio's game server.
CREATE TABLE IF NOT EXISTS player_reports (
    id         BIGSERIAL PRIMARY KEY,
    tenant_id  TEXT NOT NULL,
    reporter   TEXT NOT NULL,
    reported   TEXT NOT NULL,
    match_id   TEXT NOT NULL,
    match_ms   BIGINT NOT NULL DEFAULT -1,
    reason     TEXT NOT NULL,
    note       TEXT NOT NULL DEFAULT '',
    state      TEXT NOT NULL DEFAULT 'open',
    created_ms BIGINT NOT NULL,
    decided_by TEXT NOT NULL DEFAULT '',
    decided_ms BIGINT NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS player_reports_once ON player_reports (tenant_id, reporter, reported, match_id);
CREATE INDEX IF NOT EXISTS player_reports_reported ON player_reports (tenant_id, reported, created_ms);
CREATE INDEX IF NOT EXISTS player_reports_state ON player_reports (tenant_id, state, created_ms);
CREATE INDEX IF NOT EXISTS player_reports_time ON player_reports (created_ms);

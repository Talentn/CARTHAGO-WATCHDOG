-- The top-down recording of a match, for the dashboard's replay page.
CREATE TABLE IF NOT EXISTS match_replays (
    tenant_id   TEXT NOT NULL,
    match_id    TEXT NOT NULL,
    started_ms  BIGINT NOT NULL,
    updated_ms  BIGINT NOT NULL,
    duration_ms BIGINT NOT NULL DEFAULT 0,
    samples     INTEGER NOT NULL DEFAULT 0,
    truncated   BOOLEAN NOT NULL DEFAULT FALSE,
    data        BYTEA NOT NULL,
    PRIMARY KEY (tenant_id, match_id)
);
CREATE INDEX IF NOT EXISTS match_replays_updated ON match_replays (updated_ms);

CREATE TABLE IF NOT EXISTS match_replay_players (
    tenant_id   TEXT NOT NULL,
    match_id    TEXT NOT NULL,
    slot        INTEGER NOT NULL,
    player_hash TEXT NOT NULL,
    session_id  TEXT NOT NULL DEFAULT '',
    bot         BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (tenant_id, match_id, slot)
);
CREATE INDEX IF NOT EXISTS match_replay_players_player ON match_replay_players (tenant_id, player_hash);
CREATE INDEX IF NOT EXISTS match_replay_players_session ON match_replay_players (tenant_id, session_id);

CREATE INDEX IF NOT EXISTS evidence_match ON evidence (tenant_id, match_id, observed_ms);

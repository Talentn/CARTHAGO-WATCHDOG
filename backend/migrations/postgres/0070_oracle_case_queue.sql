-- Carthago Oracle: analyst case tracking table.
CREATE TABLE IF NOT EXISTS oracle_cases (
    tenant_id   TEXT NOT NULL,
    session_id  TEXT NOT NULL,
    player_hash TEXT NOT NULL,
    state       TEXT NOT NULL,
    reason      TEXT NOT NULL DEFAULT '',
    attempts    INTEGER NOT NULL DEFAULT 0,
    due_ms      BIGINT NOT NULL,
    created_ms  BIGINT NOT NULL,
    updated_ms  BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, session_id)
);
CREATE INDEX IF NOT EXISTS oracle_cases_due ON oracle_cases (due_ms) WHERE state = 'waiting';

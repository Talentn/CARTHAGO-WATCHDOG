-- Carthago Oracle: the analyst's queue. One row per session whose case is waiting for the
-- analyst, has been reviewed, or was given up on. It is kept here and not in the
-- gateway's memory so that a case that got no opinion (the analyst was down, over its
-- hourly rate or out of budget) is tried again on a timer, and so that a restart loses
-- no waiting case. Times are Unix milliseconds.
--
-- Nothing here is evidence: a row never adds to a player's risk, never kicks and never
-- bans. The row goes when its session is pruned.
CREATE TABLE IF NOT EXISTS oracle_cases (
    tenant_id   TEXT NOT NULL,
    session_id  TEXT NOT NULL,
    player_hash TEXT NOT NULL,
    state       TEXT NOT NULL, -- waiting | done | gave_up
    reason      TEXT NOT NULL DEFAULT '', -- why the last try gave no opinion, as a fixed word
    attempts    INTEGER NOT NULL DEFAULT 0, -- tries since the case was last queued
    due_ms      BIGINT NOT NULL, -- when a waiting case is next looked at
    created_ms  BIGINT NOT NULL, -- when the case was last queued
    updated_ms  BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, session_id)
);
CREATE INDEX IF NOT EXISTS oracle_cases_due ON oracle_cases (due_ms) WHERE state = 'waiting';

-- Client trust: what a session's heartbeats account for, and the SDK builds a studio
-- registered so that the gateway can check a client's answers about its own code. Times
-- are Unix milliseconds.

-- coverage_level follows analyzer.CoverageLevel (unknown, full, degraded, none; empty for
-- a row from before this migration). coverage_note says why in words. link is a JSON
-- object with what the gateway saw of the connection: heartbeat numbering, staleness,
-- scan challenges and the client's scanner state. None of it is evidence against a player.
ALTER TABLE session_telemetry ADD COLUMN coverage_level TEXT NOT NULL DEFAULT '';
ALTER TABLE session_telemetry ADD COLUMN coverage_note TEXT NOT NULL DEFAULT '';
ALTER TABLE session_telemetry ADD COLUMN link TEXT NOT NULL DEFAULT '';

-- One row per SDK file a studio registered. code is the file's executable sections as
-- the loader maps them before relocation (internal/sdkref): the gateway computes from it
-- what an untouched SDK answers to a challenge about its own code. code_id is the SHA-256
-- that names the build, 64 lower-case hex digits; a client reports the same value.
CREATE TABLE IF NOT EXISTS sdk_builds (
    tenant_id TEXT NOT NULL,
    code_id   TEXT NOT NULL,
    name      TEXT NOT NULL,
    added_by  TEXT NOT NULL,
    added_ms  BIGINT NOT NULL,
    code      BLOB NOT NULL,
    PRIMARY KEY (tenant_id, code_id)
);

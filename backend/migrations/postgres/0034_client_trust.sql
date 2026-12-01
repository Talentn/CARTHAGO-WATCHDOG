-- Client trust: heartbeat coverage metadata and registered SDK builds.
ALTER TABLE session_telemetry ADD COLUMN coverage_level TEXT NOT NULL DEFAULT '';
ALTER TABLE session_telemetry ADD COLUMN coverage_note TEXT NOT NULL DEFAULT '';
ALTER TABLE session_telemetry ADD COLUMN link TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS sdk_builds (
    tenant_id TEXT NOT NULL,
    code_id   TEXT NOT NULL,
    name      TEXT NOT NULL,
    added_by  TEXT NOT NULL,
    added_ms  BIGINT NOT NULL,
    code      BYTEA NOT NULL,
    PRIMARY KEY (tenant_id, code_id)
);

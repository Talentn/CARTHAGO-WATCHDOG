-- The outline of a map a studio registered for the match replay.
CREATE TABLE IF NOT EXISTS map_outlines (
    tenant_id  TEXT NOT NULL,
    map_id     TEXT NOT NULL,
    kind       TEXT NOT NULL,
    lines      TEXT NOT NULL DEFAULT '',
    segments   INTEGER NOT NULL DEFAULT 0,
    png        BYTEA,
    width      INTEGER NOT NULL DEFAULT 0,
    height     INTEGER NOT NULL DEFAULT 0,
    min_x      INTEGER NOT NULL DEFAULT 0,
    min_y      INTEGER NOT NULL DEFAULT 0,
    max_x      INTEGER NOT NULL DEFAULT 0,
    max_y      INTEGER NOT NULL DEFAULT 0,
    updated_by TEXT NOT NULL DEFAULT '',
    updated_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, map_id)
);

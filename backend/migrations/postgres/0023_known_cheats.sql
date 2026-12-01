-- Known cheat files: per studio, the SHA-256 of a file that is a cheat.
CREATE TABLE IF NOT EXISTS known_cheats (
    id        BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    sha256    TEXT NOT NULL,
    name      TEXT NOT NULL,
    note      TEXT NOT NULL DEFAULT '',
    added_by  TEXT NOT NULL,
    added_ms  BIGINT NOT NULL,
    UNIQUE (tenant_id, sha256)
);

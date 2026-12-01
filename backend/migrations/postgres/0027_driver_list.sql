-- The driver list of a session. seq preserves insertion/update order on equal received_ms.
CREATE TABLE IF NOT EXISTS session_drivers (
    seq          BIGSERIAL NOT NULL,
    tenant_id    TEXT NOT NULL,
    session_id   TEXT NOT NULL,
    player_hash  TEXT NOT NULL,
    trust_level  INTEGER NOT NULL DEFAULT 0,
    status       TEXT NOT NULL,
    reason       TEXT NOT NULL DEFAULT '',
    overflowed   BOOLEAN NOT NULL DEFAULT FALSE,
    test_signing BOOLEAN NOT NULL DEFAULT FALSE,
    flagged      INTEGER NOT NULL DEFAULT 0,
    drivers      TEXT NOT NULL DEFAULT '[]',
    received_ms  BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, session_id)
);
CREATE INDEX IF NOT EXISTS session_drivers_player ON session_drivers (tenant_id, player_hash, received_ms);

CREATE TABLE IF NOT EXISTS attestation_settings (
    tenant_id       TEXT PRIMARY KEY,
    unattested_pool BOOLEAN NOT NULL DEFAULT FALSE
);

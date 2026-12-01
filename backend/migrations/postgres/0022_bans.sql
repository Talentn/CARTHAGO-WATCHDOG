-- Bans: per studio, an account and the device key it was last seen with are refused at the
-- handshake. Times are Unix milliseconds.

CREATE TABLE IF NOT EXISTS bans (
    id           BIGSERIAL PRIMARY KEY,
    tenant_id    TEXT NOT NULL,
    ref          TEXT NOT NULL,
    player_hash  TEXT NOT NULL,
    device_id    TEXT NOT NULL DEFAULT '',
    device_tpm   BOOLEAN NOT NULL DEFAULT FALSE,
    reason       TEXT NOT NULL DEFAULT '',
    rule         TEXT NOT NULL DEFAULT '',
    session_id   TEXT NOT NULL DEFAULT '',
    banned_by    TEXT NOT NULL,
    banned_ms    BIGINT NOT NULL,
    effective_ms BIGINT NOT NULL,
    lifted_by    TEXT NOT NULL DEFAULT '',
    lifted_ms    BIGINT NOT NULL DEFAULT 0,
    lift_note    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS bans_player ON bans (tenant_id, player_hash, lifted_ms);
CREATE INDEX IF NOT EXISTS bans_device ON bans (tenant_id, device_id, lifted_ms);
CREATE INDEX IF NOT EXISTS bans_tenant ON bans (tenant_id, id);

CREATE TABLE IF NOT EXISTS ban_settings (
    tenant_id      TEXT PRIMARY KEY,
    auto_delay_min INTEGER NOT NULL DEFAULT 0
);

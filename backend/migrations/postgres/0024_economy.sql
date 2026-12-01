-- Economy ledger: what a studio's game servers report about in-game money and items.
CREATE TABLE IF NOT EXISTS economy_entries (
    id           BIGSERIAL PRIMARY KEY,
    tenant_id    TEXT NOT NULL,
    event_id     TEXT NOT NULL,
    player_hash  TEXT NOT NULL,
    currency     TEXT NOT NULL,
    amount       BIGINT NOT NULL,
    source       TEXT NOT NULL DEFAULT '',
    counterparty TEXT NOT NULL DEFAULT '',
    at_ms        BIGINT NOT NULL,
    received_ms  BIGINT NOT NULL,
    dirty        BIGINT NOT NULL DEFAULT 0,
    dirty_from   TEXT NOT NULL DEFAULT '',
    UNIQUE (tenant_id, event_id)
);
CREATE INDEX IF NOT EXISTS economy_entries_player ON economy_entries (tenant_id, player_hash, currency, at_ms);
CREATE INDEX IF NOT EXISTS economy_entries_counterparty ON economy_entries (tenant_id, counterparty, at_ms);
CREATE INDEX IF NOT EXISTS economy_entries_dirty ON economy_entries (tenant_id, dirty_from) WHERE dirty > 0;

CREATE TABLE IF NOT EXISTS economy_flags (
    id          BIGSERIAL PRIMARY KEY,
    tenant_id   TEXT NOT NULL,
    player_hash TEXT NOT NULL,
    rule        TEXT NOT NULL,
    certain     BOOLEAN NOT NULL DEFAULT FALSE,
    currency    TEXT NOT NULL DEFAULT '',
    amount      BIGINT NOT NULL DEFAULT 0,
    source      TEXT NOT NULL DEFAULT '',
    summary     TEXT NOT NULL DEFAULT '',
    event_id    TEXT NOT NULL DEFAULT '',
    ban_ref     TEXT NOT NULL DEFAULT '',
    at_ms       BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS economy_flags_tenant ON economy_flags (tenant_id, id);
CREATE INDEX IF NOT EXISTS economy_flags_player ON economy_flags (tenant_id, player_hash, id);

CREATE TABLE IF NOT EXISTS economy_limits (
    tenant_id TEXT NOT NULL,
    source    TEXT NOT NULL,
    currency  TEXT NOT NULL,
    per_hour  BIGINT NOT NULL DEFAULT 0,
    per_day   BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, source, currency)
);

CREATE TABLE IF NOT EXISTS economy_settings (
    tenant_id TEXT PRIMARY KEY,
    tolerance BIGINT NOT NULL DEFAULT 0
);

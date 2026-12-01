-- Player-ticket account binding and replay-protection nonce table.
ALTER TABLE sessions ADD COLUMN player_bound BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE spent_tickets (
    tenant_id  TEXT   NOT NULL,
    nonce      TEXT   NOT NULL,
    expires_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, nonce)
);
CREATE INDEX spent_tickets_expires ON spent_tickets (expires_ms);

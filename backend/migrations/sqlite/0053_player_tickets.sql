-- Whether a session is bound to an account: the studio vouched for its player id with a
-- player ticket (proto/README.md, "Whose session"). A session from before this column
-- is not: its player id is what a client claimed, and the ban policy does not read what
-- such a session reported.
ALTER TABLE sessions ADD COLUMN player_bound BOOLEAN NOT NULL DEFAULT FALSE;

-- Player tickets that were used, until they expire: a ticket is good for one session,
-- also after a restart. One row per sign-in with a ticket, deleted a few minutes later.
CREATE TABLE spent_tickets (
    tenant_id  TEXT    NOT NULL,
    nonce      TEXT    NOT NULL,
    expires_ms INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, nonce)
) WITHOUT ROWID;
CREATE INDEX spent_tickets_expires ON spent_tickets (expires_ms);

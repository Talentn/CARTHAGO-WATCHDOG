-- Sign-in limits that outlive a restart: failure counts per address and per account,
-- locks, and the addresses an account has signed in from. Keys are an address, or a
-- hash of the studio and user name as typed; no password and no cookie is stored.
CREATE TABLE dashboard_login_limits (
    kind       TEXT    NOT NULL,
    key        TEXT    NOT NULL,
    n          INTEGER NOT NULL DEFAULT 0,
    locks      INTEGER NOT NULL DEFAULT 0,
    first_ms   BIGINT  NOT NULL DEFAULT 0,
    last_ms    BIGINT  NOT NULL DEFAULT 0,
    until_ms   BIGINT  NOT NULL DEFAULT 0,
    expires_ms BIGINT  NOT NULL,
    PRIMARY KEY (kind, key)
) WITHOUT ROWID;

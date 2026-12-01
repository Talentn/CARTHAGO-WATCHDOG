-- Sign-in limits that outlive a restart.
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
);

-- Dashboard accounts, sign-in sessions, invites and the audit log. Times are Unix
-- milliseconds. Every table is scoped by tenant_id; no secret is stored in a usable form.

CREATE TABLE dashboard_users (
    id                  BIGSERIAL PRIMARY KEY,
    tenant_id           TEXT NOT NULL,
    name                TEXT NOT NULL,
    role                TEXT NOT NULL,
    password_hash       TEXT NOT NULL,
    totp_secret         BYTEA,
    totp_last_step      BIGINT NOT NULL DEFAULT 0,
    disabled            BOOLEAN NOT NULL DEFAULT FALSE,
    created_ms          BIGINT NOT NULL,
    created_by          TEXT NOT NULL DEFAULT '',
    password_changed_ms BIGINT NOT NULL,
    last_login_ms       BIGINT NOT NULL DEFAULT 0,
    UNIQUE (tenant_id, name)
);

CREATE TABLE dashboard_recovery_codes (
    user_id   BIGINT NOT NULL REFERENCES dashboard_users (id),
    code_hash TEXT NOT NULL,
    PRIMARY KEY (user_id, code_hash)
);

CREATE TABLE dashboard_invites (
    token_hash TEXT PRIMARY KEY,
    tenant_id  TEXT NOT NULL,
    kind       TEXT NOT NULL,
    name       TEXT NOT NULL,
    role       TEXT NOT NULL DEFAULT '',
    user_id    BIGINT NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL,
    created_ms BIGINT NOT NULL,
    expires_ms BIGINT NOT NULL,
    used_ms    BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX dashboard_invites_tenant ON dashboard_invites (tenant_id, expires_ms);

CREATE TABLE dashboard_sessions (
    id_hash      TEXT PRIMARY KEY,
    tenant_id    TEXT NOT NULL,
    user_id      BIGINT NOT NULL DEFAULT 0,
    kind         TEXT NOT NULL,
    created_ms   BIGINT NOT NULL,
    last_seen_ms BIGINT NOT NULL,
    expires_ms   BIGINT NOT NULL,
    ip           TEXT NOT NULL DEFAULT '',
    user_agent   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX dashboard_sessions_user ON dashboard_sessions (tenant_id, user_id);

CREATE TABLE dashboard_tenant_settings (
    tenant_id    TEXT PRIMARY KEY,
    require_totp BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE dashboard_audit (
    id        BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    at_ms     BIGINT NOT NULL,
    actor_id  BIGINT NOT NULL DEFAULT 0,
    actor     TEXT NOT NULL,
    ip        TEXT NOT NULL DEFAULT '',
    action    TEXT NOT NULL,
    target    TEXT NOT NULL DEFAULT '',
    detail    TEXT NOT NULL DEFAULT '',
    prev_hash TEXT NOT NULL,
    hash      TEXT NOT NULL
);
CREATE INDEX dashboard_audit_tenant ON dashboard_audit (tenant_id, id);

CREATE FUNCTION dashboard_audit_block_update() RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'the dashboard audit log is append-only';
END;
$$ LANGUAGE plpgsql;

CREATE FUNCTION dashboard_audit_block_delete() RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'the dashboard audit log is append-only';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER dashboard_audit_no_update BEFORE UPDATE ON dashboard_audit
FOR EACH ROW EXECUTE FUNCTION dashboard_audit_block_update();

CREATE TRIGGER dashboard_audit_no_delete BEFORE DELETE ON dashboard_audit
FOR EACH ROW EXECUTE FUNCTION dashboard_audit_block_delete();

-- Re-authentication, passkeys and pending WebAuthn challenge.
ALTER TABLE dashboard_sessions ADD COLUMN reauth_ms BIGINT NOT NULL DEFAULT 0;
ALTER TABLE dashboard_sessions ADD COLUMN challenge TEXT NOT NULL DEFAULT '';

CREATE TABLE dashboard_passkeys (
    id            BIGSERIAL PRIMARY KEY,
    tenant_id     TEXT NOT NULL,
    user_id       BIGINT NOT NULL REFERENCES dashboard_users (id),
    credential_id BYTEA NOT NULL UNIQUE,
    public_key    BYTEA NOT NULL,
    alg           INTEGER NOT NULL,
    sign_count    BIGINT NOT NULL DEFAULT 0,
    rp_id         TEXT NOT NULL,
    name          TEXT NOT NULL,
    created_ms    BIGINT NOT NULL,
    last_used_ms  BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX dashboard_passkeys_user ON dashboard_passkeys (tenant_id, user_id);

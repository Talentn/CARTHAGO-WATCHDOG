-- Re-authentication, passkeys and the session's pending WebAuthn challenge.

-- reauth_ms: when this session last proved the password (and the second factor when the
-- account has one). Actions that change something ask again once it is too long ago.
-- Sessions from before this migration start at 0, so they are asked at their next action.
ALTER TABLE dashboard_sessions ADD COLUMN reauth_ms BIGINT NOT NULL DEFAULT 0;

-- challenge: the random value the browser's authenticator has to sign next, for one
-- attempt. Empty when no passkey ceremony is under way.
ALTER TABLE dashboard_sessions ADD COLUMN challenge TEXT NOT NULL DEFAULT '';

-- A passkey (WebAuthn credential) of one account. Only the public key is stored: it
-- checks a signature and cannot make one.
CREATE TABLE dashboard_passkeys (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id     TEXT NOT NULL,
    user_id       INTEGER NOT NULL REFERENCES dashboard_users (id),
    credential_id BLOB NOT NULL UNIQUE,
    public_key    BLOB NOT NULL,              -- PKIX, DER
    alg           INTEGER NOT NULL,           -- COSE algorithm: -7 ES256, -8 EdDSA, -257 RS256
    sign_count    BIGINT NOT NULL DEFAULT 0,  -- the authenticator's use counter, when it keeps one
    rp_id         TEXT NOT NULL,              -- the host name the passkey was made for
    name          TEXT NOT NULL,
    created_ms    BIGINT NOT NULL,
    last_used_ms  BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX dashboard_passkeys_user ON dashboard_passkeys (tenant_id, user_id);

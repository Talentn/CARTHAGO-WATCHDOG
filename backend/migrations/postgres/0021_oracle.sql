-- Carthago Oracle: behaviour model score per session, analyst advisory verdict,
-- per-tenant analyst usage and reviewers' session labels. Times are Unix milliseconds.

CREATE TABLE IF NOT EXISTS oracle_scores (
    tenant_id       TEXT NOT NULL,
    session_id      TEXT NOT NULL,
    player_hash     TEXT NOT NULL,
    match_id        TEXT NOT NULL DEFAULT '',
    model_id        TEXT NOT NULL,
    feature_version INTEGER NOT NULL,
    score           DOUBLE PRECISION NOT NULL,
    band            TEXT NOT NULL,
    signals         TEXT NOT NULL DEFAULT '',
    features        TEXT NOT NULL DEFAULT '',
    updated_ms      BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, session_id)
);
CREATE INDEX IF NOT EXISTS oracle_scores_player ON oracle_scores (tenant_id, player_hash, updated_ms);

CREATE TABLE IF NOT EXISTS oracle_verdicts (
    tenant_id      TEXT NOT NULL,
    session_id     TEXT NOT NULL,
    player_hash    TEXT NOT NULL,
    case_hash      TEXT NOT NULL,
    status         TEXT NOT NULL,
    reason         TEXT NOT NULL DEFAULT '',
    provider       TEXT NOT NULL DEFAULT '',
    analyst_model  TEXT NOT NULL DEFAULT '',
    prompt_version TEXT NOT NULL DEFAULT '',
    cheat_type     TEXT NOT NULL DEFAULT '',
    confidence     INTEGER NOT NULL DEFAULT 0,
    action         TEXT NOT NULL DEFAULT '',
    summary        TEXT NOT NULL DEFAULT '',
    cited          TEXT NOT NULL DEFAULT '',
    case_file      TEXT NOT NULL DEFAULT '',
    latency_ms     BIGINT NOT NULL DEFAULT 0,
    tokens_in      BIGINT NOT NULL DEFAULT 0,
    tokens_out     BIGINT NOT NULL DEFAULT 0,
    created_ms     BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, session_id)
);
CREATE INDEX IF NOT EXISTS oracle_verdicts_player ON oracle_verdicts (tenant_id, player_hash, created_ms);

CREATE TABLE IF NOT EXISTS oracle_usage (
    tenant_id TEXT NOT NULL,
    day       TEXT NOT NULL,
    cases     BIGINT NOT NULL DEFAULT 0,
    tokens    BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, day)
);

CREATE TABLE IF NOT EXISTS session_labels (
    tenant_id   TEXT NOT NULL,
    session_id  TEXT NOT NULL,
    player_hash TEXT NOT NULL,
    label       TEXT NOT NULL,
    cheat_type  TEXT NOT NULL DEFAULT '',
    note        TEXT NOT NULL DEFAULT '',
    reviewer    TEXT NOT NULL DEFAULT '',
    labelled_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, session_id)
);
CREATE INDEX IF NOT EXISTS session_labels_player ON session_labels (tenant_id, player_hash, labelled_ms);

CREATE TABLE IF NOT EXISTS session_label_audit (
    id         BIGSERIAL PRIMARY KEY,
    tenant_id  TEXT NOT NULL,
    session_id TEXT NOT NULL,
    action     TEXT NOT NULL,
    label      TEXT NOT NULL DEFAULT '',
    cheat_type TEXT NOT NULL DEFAULT '',
    note       TEXT NOT NULL DEFAULT '',
    reviewer   TEXT NOT NULL DEFAULT '',
    remote     TEXT NOT NULL DEFAULT '',
    at_ms      BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS session_label_audit_session ON session_label_audit (tenant_id, session_id, id);

-- Community review: players watch the anonymised replay of a suspicious match and give a verdict.
CREATE TABLE IF NOT EXISTS review_settings (
    tenant_id     TEXT PRIMARY KEY,
    enabled       BOOLEAN NOT NULL DEFAULT FALSE,
    quorum        INTEGER NOT NULL DEFAULT 5,
    agreement     DOUBLE PRECISION NOT NULL DEFAULT 0.7,
    report_weight DOUBLE PRECISION NOT NULL DEFAULT 1.0,
    updated_ms    BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS review_cases (
    id          BIGSERIAL PRIMARY KEY,
    tenant_id   TEXT NOT NULL,
    match_id    TEXT NOT NULL,
    suspect     TEXT NOT NULL,
    source      TEXT NOT NULL,
    calibration BOOLEAN NOT NULL DEFAULT FALSE,
    expected    TEXT NOT NULL DEFAULT '',
    state       TEXT NOT NULL DEFAULT 'open',
    verdict     TEXT NOT NULL DEFAULT '',
    kind        TEXT NOT NULL DEFAULT '',
    agreement   DOUBLE PRECISION NOT NULL DEFAULT 0,
    created_ms  BIGINT NOT NULL,
    closed_ms   BIGINT NOT NULL DEFAULT 0,
    decision    TEXT NOT NULL DEFAULT '',
    decided_by  TEXT NOT NULL DEFAULT '',
    decided_ms  BIGINT NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS review_cases_once ON review_cases (tenant_id, match_id, suspect);
CREATE INDEX IF NOT EXISTS review_cases_state ON review_cases (tenant_id, state, created_ms);

CREATE TABLE IF NOT EXISTS review_assignments (
    id          BIGSERIAL PRIMARY KEY,
    tenant_id   TEXT NOT NULL,
    case_id     BIGINT NOT NULL,
    reviewer    TEXT NOT NULL,
    suspect     TEXT NOT NULL,
    calibration BOOLEAN NOT NULL DEFAULT FALSE,
    assigned_ms BIGINT NOT NULL,
    expires_ms  BIGINT NOT NULL,
    verdict     TEXT NOT NULL DEFAULT '',
    weight      DOUBLE PRECISION NOT NULL DEFAULT 0,
    voted_ms    BIGINT NOT NULL DEFAULT 0,
    outcome     TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS review_assignments_once ON review_assignments (tenant_id, case_id, reviewer);
CREATE INDEX IF NOT EXISTS review_assignments_reviewer ON review_assignments (tenant_id, reviewer, assigned_ms);

CREATE TABLE IF NOT EXISTS review_badges (
    tenant_id    TEXT NOT NULL,
    reviewer     TEXT NOT NULL,
    badge        TEXT NOT NULL,
    earned_ms    BIGINT NOT NULL,
    delivered_ms BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, reviewer, badge)
);

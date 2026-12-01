-- Learning from bans. A session label can come from a ban instead of a reviewer.
ALTER TABLE session_labels ADD COLUMN source TEXT NOT NULL DEFAULT '';
ALTER TABLE session_labels ADD COLUMN ban_ref TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS cheat_proposal_settings (
    tenant_id    TEXT PRIMARY KEY,
    min_accounts INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS cheat_proposal_dismissals (
    tenant_id    TEXT NOT NULL,
    sha256       TEXT NOT NULL,
    dismissed_by TEXT NOT NULL,
    dismissed_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, sha256)
);

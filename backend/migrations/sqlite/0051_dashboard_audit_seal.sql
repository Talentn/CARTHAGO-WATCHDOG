-- The audit log becomes tamper-evident against someone who writes to the database file.

-- seal: a keyed fingerprint (HMAC) of the entry's hash. The key is in the dashboard key
-- file, not in the database, so whoever rewrites a row and recomputes the hashes after it
-- still cannot make the seals. Entries from before this migration have none.
ALTER TABLE dashboard_audit ADD COLUMN seal TEXT NOT NULL DEFAULT '';

-- Retention. Entries up to through_id were moved out of the database after they were
-- written to the audit journal; hash is the hash of entry through_id, which the first
-- entry still here chains onto. The row is sealed like an entry, and it only moves forward.
CREATE TABLE dashboard_audit_floor (
    tenant_id  TEXT PRIMARY KEY,
    through_id INTEGER NOT NULL,
    hash       TEXT NOT NULL,
    pruned_ms  BIGINT NOT NULL,
    seal       TEXT NOT NULL DEFAULT ''
);

CREATE TRIGGER dashboard_audit_floor_forward BEFORE UPDATE ON dashboard_audit_floor
WHEN NEW.through_id <= OLD.through_id OR NEW.tenant_id <> OLD.tenant_id
BEGIN
    SELECT RAISE(ABORT, 'the audit floor only moves forward');
END;

CREATE TRIGGER dashboard_audit_floor_no_delete BEFORE DELETE ON dashboard_audit_floor
BEGIN
    SELECT RAISE(ABORT, 'the audit floor only moves forward');
END;

-- An entry may be deleted only once the floor has passed it.
DROP TRIGGER dashboard_audit_no_delete;
CREATE TRIGGER dashboard_audit_no_delete BEFORE DELETE ON dashboard_audit
WHEN NOT EXISTS (SELECT 1 FROM dashboard_audit_floor f WHERE f.tenant_id = OLD.tenant_id AND f.through_id >= OLD.id)
BEGIN
    SELECT RAISE(ABORT, 'the dashboard audit log is append-only');
END;

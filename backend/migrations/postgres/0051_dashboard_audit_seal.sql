-- Tamper-evident audit seals and retention floor.
ALTER TABLE dashboard_audit ADD COLUMN seal TEXT NOT NULL DEFAULT '';

CREATE TABLE dashboard_audit_floor (
    tenant_id  TEXT PRIMARY KEY,
    through_id BIGINT NOT NULL,
    hash       TEXT NOT NULL,
    pruned_ms  BIGINT NOT NULL,
    seal       TEXT NOT NULL DEFAULT ''
);

CREATE FUNCTION dashboard_audit_floor_check_update() RETURNS TRIGGER AS $$
BEGIN
    IF NEW.through_id <= OLD.through_id OR NEW.tenant_id <> OLD.tenant_id THEN
        RAISE EXCEPTION 'the audit floor only moves forward';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE FUNCTION dashboard_audit_floor_block_delete() RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'the audit floor only moves forward';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER dashboard_audit_floor_forward BEFORE UPDATE ON dashboard_audit_floor
FOR EACH ROW EXECUTE FUNCTION dashboard_audit_floor_check_update();

CREATE TRIGGER dashboard_audit_floor_no_delete BEFORE DELETE ON dashboard_audit_floor
FOR EACH ROW EXECUTE FUNCTION dashboard_audit_floor_block_delete();

CREATE OR REPLACE FUNCTION dashboard_audit_block_delete() RETURNS TRIGGER AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM dashboard_audit_floor f WHERE f.tenant_id = OLD.tenant_id AND f.through_id >= OLD.id) THEN
        RAISE EXCEPTION 'the dashboard audit log is append-only';
    END IF;
    RETURN OLD;
END;
$$ LANGUAGE plpgsql;

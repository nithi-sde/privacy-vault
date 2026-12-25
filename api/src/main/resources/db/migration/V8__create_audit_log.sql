-- FR-8.1, 8.2. Append-only audit trail. No PII values: ids, an action code, a target reference, a truncated IP.
--   actor_id    who did it (null = the system: jobs, or an unauthenticated caller)
--   subject_id  whose data it concerns (lets users see events about them, FR-8.4, e.g. an admin viewing their data)
-- No foreign keys on purpose: entries must outlive the users they mention. After erasure the ids are random
-- UUIDs that no longer link to a person.
CREATE TABLE audit_log (
    id         UUID PRIMARY KEY,
    ts         TIMESTAMPTZ  NOT NULL,
    actor_id   UUID,
    subject_id UUID,
    action     VARCHAR(40)  NOT NULL,
    target     VARCHAR(100),
    ip_trunc   VARCHAR(45),
    result     VARCHAR(10)  NOT NULL CHECK (result IN ('SUCCESS', 'FAILURE', 'DENIED'))
);
CREATE INDEX idx_audit_ts ON audit_log (ts DESC);
CREATE INDEX idx_audit_actor ON audit_log (actor_id, ts DESC);
CREATE INDEX idx_audit_subject ON audit_log (subject_id, ts DESC);

-- Append-only in the database. Rows may only be deleted by the retention job (Day 19), which must opt in with
-- SET LOCAL pv.retention = 'on'. Updates are never allowed. (Hash-chaining for tamper evidence is v2, FR-8.3.)
CREATE FUNCTION pv_forbid_delete_except_retention() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF current_setting('pv.retention', true) = 'on' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'table % is append-only', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
END;
$$;

CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION pv_forbid_update();
CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION pv_forbid_delete_except_retention();
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION pv_forbid_update();

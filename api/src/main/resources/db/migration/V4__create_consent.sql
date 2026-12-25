-- FR-4.1 consent purposes (v1: seeded here; admin UI is v2) and FR-4.3 insert-only consent records.

CREATE TABLE consent_purposes (
    id             UUID PRIMARY KEY,
    code           VARCHAR(64)  NOT NULL UNIQUE,
    description    TEXT         NOT NULL,
    policy_version VARCHAR(20)  NOT NULL,
    active         BOOLEAN      NOT NULL DEFAULT TRUE
);

INSERT INTO consent_purposes (id, code, description, policy_version) VALUES
  ('8f7c1a52-0b4e-4d5e-9a61-1b2c3d4e5f01', 'product_updates',
   'Occasional emails about new PrivacyVault features. At most one per month.', '2026-12-01'),
  ('8f7c1a52-0b4e-4d5e-9a61-1b2c3d4e5f02', 'usage_analytics',
   'Aggregated, cookie-less usage statistics to improve the portal.', '2026-12-01'),
  ('8f7c1a52-0b4e-4d5e-9a61-1b2c3d4e5f03', 'research_contact',
   'Being contacted to take part in optional user research sessions.', '2026-12-01');

-- Every grant and every withdrawal is a new row; the current state is the latest row per purpose.
-- policy_version is copied from the purpose at the time of consent (proof of what the user agreed to, Art. 7(1)).
CREATE TABLE consent_records (
    id             UUID PRIMARY KEY,
    user_id        UUID        NOT NULL REFERENCES users (id),
    purpose_id     UUID        NOT NULL REFERENCES consent_purposes (id),
    policy_version VARCHAR(20) NOT NULL,
    granted        BOOLEAN     NOT NULL,
    source         VARCHAR(20) NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_consent_records_user ON consent_records (user_id, purpose_id, created_at DESC);

-- Insert-only, enforced by the database itself, not just by the application (GDPR rule, CLAUDE.md).
-- The single exception is erasure (Art. 17): the erasure transaction runs SET LOCAL pv.erasure = 'on'.
CREATE FUNCTION pv_forbid_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'table % is append-only', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
END;
$$;

CREATE FUNCTION pv_forbid_delete_except_erasure() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF current_setting('pv.erasure', true) = 'on' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'table % is append-only', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
END;
$$;

CREATE TRIGGER consent_records_no_update BEFORE UPDATE ON consent_records
    FOR EACH ROW EXECUTE FUNCTION pv_forbid_update();
CREATE TRIGGER consent_records_no_delete BEFORE DELETE ON consent_records
    FOR EACH ROW EXECUTE FUNCTION pv_forbid_delete_except_erasure();
CREATE TRIGGER consent_records_no_truncate BEFORE TRUNCATE ON consent_records
    FOR EACH STATEMENT EXECUTE FUNCTION pv_forbid_update();

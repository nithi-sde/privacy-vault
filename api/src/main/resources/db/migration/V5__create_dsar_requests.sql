-- FR-6.1, 6.2, 6.6. Data subject requests. No PII in this table: ids, enums, timestamps and the rejection
-- reason (admins are told not to put personal data in it).
-- user_id is SET NULL on erasure: the request record (proof that we handled it, and when) outlives the account.
CREATE TABLE dsar_requests (
    id            UUID PRIMARY KEY,
    user_id       UUID        REFERENCES users (id) ON DELETE SET NULL,
    type          VARCHAR(20) NOT NULL CHECK (type IN ('EXPORT', 'DELETION')),
    status        VARCHAR(20) NOT NULL
                  CHECK (status IN ('RECEIVED', 'VERIFIED', 'IN_PROGRESS', 'COMPLETED', 'REJECTED', 'CANCELLED')),
    received_at   TIMESTAMPTZ NOT NULL,
    due_at        TIMESTAMPTZ NOT NULL,            -- received_at + 30 days (Art. 12(3))
    verified_at   TIMESTAMPTZ,
    completed_at  TIMESTAMPTZ,
    execute_after TIMESTAMPTZ,                     -- deletion: end of the 7-day grace period (FR-6.5)
    reason        VARCHAR(500),                    -- shown to the user when REJECTED (FR-6.6)
    version       BIGINT      NOT NULL DEFAULT 0   -- optimistic locking: admin vs. job vs. user cancel
);
CREATE INDEX idx_dsar_user ON dsar_requests (user_id);
CREATE INDEX idx_dsar_status_due ON dsar_requests (status, due_at);

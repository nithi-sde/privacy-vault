-- FR-6.5. Proof that an erasure happened, without personal data. user_ref_hash = HMAC(PV_HMAC_KEY, github id):
-- not reversible without the key, but it lets us re-apply erasures if an old backup is ever restored
-- (restore -> for each tombstone, find and erase the matching github id again).
CREATE TABLE tombstones (
    request_id    UUID PRIMARY KEY REFERENCES dsar_requests (id),
    user_ref_hash VARCHAR(64) NOT NULL,
    deleted_at    TIMESTAMPTZ NOT NULL
);

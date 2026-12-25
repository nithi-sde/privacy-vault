-- FR-6.4. The export ZIP is stored ENCRYPTED with the user's own data key (not on the ephemeral container disk):
-- crypto-shredding the user therefore also destroys every export copy. One download, within 24 hours; the
-- content is wiped on download.
CREATE TABLE export_files (
    id            UUID PRIMARY KEY,
    request_id    UUID        NOT NULL UNIQUE REFERENCES dsar_requests (id),
    user_id       UUID        REFERENCES users (id) ON DELETE SET NULL,
    content_enc   BYTEA,
    size_bytes    INTEGER     NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL,
    expires_at    TIMESTAMPTZ NOT NULL,
    downloaded_at TIMESTAMPTZ
);
CREATE INDEX idx_export_files_expires ON export_files (expires_at);

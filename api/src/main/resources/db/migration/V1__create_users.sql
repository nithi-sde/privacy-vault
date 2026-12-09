CREATE TABLE users (
    id             UUID PRIMARY KEY,
    github_id      BIGINT       NOT NULL UNIQUE,
    email_hmac     VARCHAR(64),
    email_enc      TEXT,
    name_enc       TEXT,
    role           VARCHAR(20)  NOT NULL DEFAULT 'USER',
    status         VARCHAR(20)  NOT NULL DEFAULT 'ACTIVE',
    last_active_at TIMESTAMPTZ,
    created_at     TIMESTAMPTZ  NOT NULL DEFAULT now()
);
CREATE INDEX idx_users_email_hmac ON users (email_hmac);

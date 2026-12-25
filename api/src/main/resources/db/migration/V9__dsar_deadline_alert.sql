-- FR-7.1. The highest deadline level already alerted for a request (NULL = none yet), so the daily job raises
-- each alert once: a WARNING when 7 days or less are left, an OVERDUE once due_at has passed. The admin queue
-- still computes the flag live; this column only prevents duplicate alerts (and later, duplicate emails, v2).
ALTER TABLE dsar_requests
    ADD COLUMN deadline_alert VARCHAR(10) CHECK (deadline_alert IN ('WARNING', 'OVERDUE'));

# PrivacyVault — Requirements (v1 live 2027-01-01)

## Overview

GDPR privacy portal. Users sign in with GitHub, manage consents, export or delete their data; admins handle requests within the one-month deadline (GDPR Art. 12(3)).

- In scope: React frontend, Spring Boot API, user portal, admin portal, scheduled jobs, audit log.
- Out of scope: mobile app, payments, multi-language UI, legal advice, multi-tenant orgs.
- **v2 (after Jan 1):** FR-2.6, FR-3.4, FR-4.4, FR-7.4, FR-8.3, admin UIs for retention rules and consent purposes, deadline emails, Trivy/ZAP scans, WCAG pass, threat model write-up.

## Roles

| Role | Can do |
| --- | --- |
| USER | Own profile, consents, export/delete requests, own sessions and activity |
| PRIVACY_ADMIN | Process all requests, see deadlines, audit log, retention rules |
| SUPER_ADMIN | Everything + assign roles, manage consent purposes and policy versions |

## FR-1 Authentication
1. FR-1.1 GitHub OAuth2 Authorization Code + PKCE + state.
2. FR-1.2 First login creates the user; GitHub id stored, email and name encrypted.
3. FR-1.3 Access JWT RS256, 15 min, claims sub/role/sid, no PII.
4. FR-1.4 Refresh token 256-bit random, 7 days, HttpOnly/Secure/SameSite=Strict cookie, only hash stored.
5. FR-1.5 Rotate on every refresh; reuse revokes the family + security event.
6. FR-1.6 Rotatable signing keys, JWKS endpoint.

## FR-2 Sessions
1. FR-2.1 Session in Redis: id, user id, device, truncated IP, created, last seen.
2. FR-2.2 Every request checks the session exists.
3. FR-2.3 List sessions, log out one, log out all.
4. FR-2.4 Max 5 sessions; oldest revoked on the 6th.
5. FR-2.5 Idle timeout 30 min, absolute 7 days.
6. FR-2.6 (v2) Admin can revoke any user's sessions.

## FR-3 Rate limiting
1. FR-3.1 100 req/min per IP (Bucket4j + Redis).
2. FR-3.2 Login 10/min/IP, refresh 20/min/session, DSAR 3/day/user.
3. FR-3.3 HTTP 429 + Retry-After, logged.
4. FR-3.4 (v2) Block IP 15 min after 10 refresh failures in 10 min.

## FR-4 Consent
1. FR-4.1 Consent purposes with description and policy version (v1: seeded via Flyway).
2. FR-4.2 Grant/withdraw each purpose; withdrawing as easy as granting.
3. FR-4.3 Insert-only records: user, purpose, policy version, granted, source, timestamp.
4. FR-4.4 (v2) Re-consent on policy version change.
5. FR-4.5 Consent history for users/admins; current-state API.

## FR-5 Encryption
1. FR-5.1 AES-256-GCM for PII fields.
2. FR-5.2 Per-user data key wrapped by master key (env).
3. FR-5.3 HMAC email for lookup.
4. FR-5.4 No PII in logs, errors or JWTs.
5. FR-5.5 Erasure destroys the user's key (crypto-shredding).

## FR-6 Data subject requests
1. FR-6.1 Users submit export (Art. 15/20) or deletion (Art. 17).
2. FR-6.2 Statuses RECEIVED/VERIFIED/IN_PROGRESS/COMPLETED/REJECTED; due = received + 30 days.
3. FR-6.3 Step-up GitHub re-login before acceptance.
4. FR-6.4 Export ZIP of JSON; one-time link, 24 h expiry.
5. FR-6.5 Deletion: 7-day cancellable grace, then crypto-shred, delete, tombstone.
6. FR-6.6 Rejections need a reason shown to the user.

## FR-7 Deadlines and retention
1. FR-7.1 Daily job flags requests with ≤7 days left (warning) and overdue (critical) on the admin dashboard (emails in v2).
2. FR-7.2 Retention rules per data type (v1: config file).
3. FR-7.3 Nightly job deletes/anonymises expired data, logs counts only.
4. FR-7.4 (v2) Notify inactive users at 23 months, delete at 24.

## FR-8 Audit log
1. FR-8.1 Log logins, failures, token reuse, revocations, consent changes, DSAR changes, exports, deletions, role changes, admin data access.
2. FR-8.2 Entry: timestamp, actor, action, target, truncated IP, result; no PII values.
3. FR-8.3 (v2) Hash-chained, tamper-evident.
4. FR-8.4 Users see own events; admins search all.

## FR-9 Portals
1. FR-9.1 User: dashboard, profile, consents, my requests, sessions, activity.
2. FR-9.2 Admin: request queue by due date, request detail/actions, deadline badges, audit log.

## Security (OWASP Top 10, 2021)

| Risk | Control |
| --- | --- |
| A01 Access control | @PreAuthorize, user-scoped queries, deny by default, cross-user tests |
| A02 Crypto | AES-GCM PII, RS256 JWT, HTTPS + HSTS, env secrets |
| A03 Injection | Parameterised queries, Bean Validation, React output encoding |
| A04 Insecure design | Step-up auth for DSAR, deletion grace period, threat model |
| A05 Misconfiguration | Security headers, strict CORS, locked actuator, no stack traces |
| A06 Vulnerable components | Dependabot, OWASP Dependency-Check in CI |
| A07 AuthN failures | OAuth2+PKCE, short JWT, refresh rotation + reuse detection, rate limits |
| A08 Integrity | Signed JWTs, pinned deps, (v2) hash-chained audit |
| A09 Logging | JSON logs + request id, audit events, alert on 401/429 spikes |
| A10 SSRF | No user-supplied URLs fetched; outbound only to GitHub |

## Non-functional
- p95 < 300 ms warm; Render cold start ~30 s accepted.
- ≥80% coverage on service/security code; Testcontainers integration tests.
- CI on every push; deploy on merge to main.
- DB + Redis in an EU region.
- README: architecture, OWASP mapping, setup, OpenAPI, live demo link, demo video.

## Data model

| Store | Table / key | Fields |
| --- | --- | --- |
| PG | users | id, github_id, email_hmac, email_enc, name_enc, role, status, last_active_at, created_at |
| PG | user_keys | user_id, wrapped_data_key, created_at |
| PG | consent_purposes | id, code, description, policy_version, active |
| PG | consent_records | id, user_id, purpose_id, policy_version, granted, source, created_at |
| PG | dsar_requests | id, user_id, type, status, received_at, due_at, verified_at, completed_at, reason |
| PG | export_files | id, request_id, storage_path, expires_at, downloaded |
| PG | audit_log | id, ts, actor_id, action, target, ip_trunc, result |
| PG | tombstones | request_id, user_ref_hash, deleted_at |
| Redis | session:{id} | user_id, device, ip_trunc, created, last_seen (TTL idle) |
| Redis | user_sessions:{userId} | set of session ids |
| Redis | refresh:{hash} | session_id, family_id, used (TTL 7 d) |
| Redis | rl:{scope}:{key} | Bucket4j state |

## Acceptance criteria (v1)
- [ ] GitHub sign-in works; DB shows only ciphertext for email/name.
- [ ] Access token >15 min rejected; frontend refreshes silently.
- [ ] Replayed refresh token revokes the family + audit entry.
- [ ] Log out all devices works in one request.
- [ ] 101 req/min from one IP → 429 + Retry-After.
- [ ] Grant + withdraw consent → two history records with policy version.
- [ ] Export → one-time ZIP link, expires after 24 h.
- [ ] Deletion cancellable for 7 days; after that data can't be decrypted.
- [ ] 23-day-old request = warning; 31-day-old = overdue.
- [ ] Retention job removes expired data, logs counts only.
- [ ] User A cannot access user B's data anywhere.
- [ ] securityheaders.com grade A; CI blocks high/critical CVEs.
- [ ] README complete with demo link and video.

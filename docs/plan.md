# PrivacyVault — v1 Implementation Plan (Dec 8, 2026 → Jan 1, 2027)

25 days × 3 h ≈ 75 h. Every phase ends with a live deploy. Tick tasks as you finish them.

## Phase 0 — Setup and first deploy (Dec 8–9)
- [x] Day 1 (Dec 8): Repo layout (`/api`, `/web`, `/docs`), Spring Boot 3 + Java 21 (Maven), Neon + Upstash in EU, `docker-compose.yml` (Postgres + Redis), Flyway V1 `users`, env-var config, `.env.example`.
- [x] Day 2 (Dec 9): Multi-stage Dockerfile (non-root), GitHub Actions build + test, Dependabot, deploy to Render, global ProblemDetail error handler, JSON logs + request id.

## Phase 1 — GitHub OAuth2, JWT, refresh tokens (Dec 10–13)
- [x] Day 3: GitHub OAuth App; `oauth2Login` with PKCE + state; create/update user on success (FR-1.1, 1.2).
- [x] Day 4: RS256 access JWT (15 min), JWKS endpoint, resource-server validation, `@PreAuthorize`, deny by default (FR-1.3, 1.6).
- [x] Day 5: Refresh cookie (HttpOnly/Secure/SameSite=Strict), hash stored, rotation + reuse detection, CSRF (FR-1.4, 1.5).
- [x] Day 6: Logout; tests for expired, forged, reused tokens; deploy. *(code + tests Dec 25; deployed Dec 25)*

## Phase 2 — Redis sessions and rate limiting (Dec 14–16)
- [x] Day 7: Redis session store, session-check filter, idle + absolute timeouts (FR-2.1, 2.2, 2.5).
- [x] Day 8: List sessions, revoke one, revoke all, 5-session cap (FR-2.3, 2.4).
- [x] Day 9: Bucket4j limits, 429 + Retry-After, Testcontainers tests, deploy (FR-3.1–3.3). *(deployed Dec 25)*

## Phase 3 — PII encryption and consent (Dec 17–20)
- [x] Day 10: AES-256-GCM service, per-user key wrapped by master key (FR-5.1, 5.2).
- [x] Day 11: JPA AttributeConverter, HMAC email lookup, no PII in logs (FR-5.3, 5.4).
- [x] Day 12: Consent purposes (seeded) + insert-only records; grant, withdraw, state, history (FR-4.1–4.3, 4.5).
- [x] Day 13: Cross-user and ciphertext tests; deploy. *(deployed Dec 25)*

## Phase 4 — DSAR export/deletion, crypto-shredding (Dec 21–24)
- [x] Day 14: DSAR state machine, due_at = +30 days, step-up re-login (FR-6.2, 6.3).
- [x] Day 15: Export JSON/ZIP, one-time 24 h link (FR-6.4).
- [x] Day 16: Deletion with 7-day grace + cancel; crypto-shred, delete, tombstone (FR-6.5, 6.6, 5.5).
- [x] Day 17: Tests (export contents, cancel, decrypt fails after shred); deploy. *(deployed Dec 25)*

## Phase 5 — Deadlines, retention, audit (Dec 25–26)
- [x] Day 18: Append-only audit log wired into auth/sessions/consent/DSAR; activity endpoints (FR-8.1, 8.2, 8.4).
- [x] Day 19: Scheduled deadline flags + retention job (config rules), OpenAPI docs, deploy (FR-7.1–7.3).

## Phase 6 — React portals (Dec 27–30)
- [x] Day 20: Vite + React + TS + shadcn/ui on Vercel; login, in-memory token, silent refresh, logout; CORS. *(Vercel proxy: one origin, so SameSite=Strict + CSRF cookie work)*
- [x] Day 21: Dashboard, profile, consents + history. *(+ Activity page: FR-9.1 lists it and no other day had it)*
- [ ] Day 22: My requests (export/delete/cancel/download) + active sessions.
- [ ] Day 23: Admin queue with deadline badges, actions, audit list, demo data.

## Phase 7 — Hardening and launch (Dec 31–Jan 1)
- [ ] Day 24: Security headers, body limit, actuator lockdown, Dependency-Check in CI, run acceptance checks.
  - Real client IP through the Vercel proxy: today the API sees Vercel's IP, so per-IP rate limits (100/min global, login 10/min) are shared by all visitors. Fix: Vercel Routing Middleware adds `X-PV-Client-IP` + a shared-secret header (`PV_PROXY_SECRET`, env on both sides); the API uses that IP only when the secret matches (constant-time compare), otherwise the socket IP. Test: spoofed header without secret is ignored.
  - Security headers/CSP on Vercel too (vercel.json `headers`), not only on the API; CSP must allow Swagger UI on the API (`'self'`).
- [ ] Day 25: README, demo video, LinkedIn post, resume update. **Go live.**

## v2 backlog (January)
- Hash-chained audit log (FR-8.3) · deadline emails (FR-7.1) · admin UI for retention rules & consent purposes · re-consent (FR-4.4) · inactive-account deletion (FR-7.4) · IP block (FR-3.4) · admin session revoke (FR-2.6) · Trivy + ZAP · WCAG pass · threat model.

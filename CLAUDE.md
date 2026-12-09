# PrivacyVault — project context for Claude Code

PrivacyVault is a GDPR privacy portal: users sign in with GitHub, manage consents, and export or delete their personal data; admins process those requests within GDPR's one-month deadline. It is a portfolio project to show secure backend engineering + practical GDPR knowledge to European (Netherlands) employers, so code quality, tests and docs matter as much as features.

- Full requirements: `docs/requirements.md` (requirement IDs FR-x.y, NFR-x).
- Day-by-day plan: `docs/plan.md`. v1 goes live **2027-01-01**; work is ~3 h/day.
- Owner: Nithish Kumar (Java/Spring developer, ISO 27001/GDPR compliance background).

## Tech stack (do not swap without asking)

- Backend `/api`: Java 21, Spring Boot 3.x, Spring Security (oauth2-client + oauth2-resource-server), Spring Data JPA, Flyway, Bean Validation, Actuator, springdoc-openapi, Bucket4j (Redis), Lettuce. Build: Maven.
- Frontend `/web`: React + TypeScript (Vite), TanStack Query, React Router, shadcn/ui + Tailwind.
- Data: PostgreSQL 16 (Neon, EU region in prod), Redis (Upstash, EU region in prod). Local: `docker-compose.yml`.
- Hosting: API on Render (Docker), web on Vercel. CI/CD: GitHub Actions + Dependabot + OWASP Dependency-Check.
- Tests: JUnit 5, Spring Boot Test, Testcontainers (Postgres, Redis), MockMvc. Frontend: Vitest.

## Repository layout

```
/api        Spring Boot app (package root: dev.nithish.privacyvault)
  auth/       OAuth2 login, JWT issuing, refresh tokens, JWKS
  session/    Redis session store, session filter, session endpoints
  ratelimit/  Bucket4j filters
  crypto/     AES-GCM encryption service, key wrapping, JPA converters
  consent/    consent purposes and records
  dsar/       export/deletion requests, state machine, jobs
  audit/      audit log
  retention/  scheduled retention job
  common/     error handling, config, security headers, request-id
/web        React app
/docs       requirements.md, plan.md, threat-model.md, devlog.md
```

## Security rules (non-negotiable)

1. Access JWT: RS256, 15-minute expiry, claims = sub (user id), role, sid. **No PII in tokens.**
2. Refresh token: random 256-bit, stored only as SHA-256 hash, sent as `HttpOnly; Secure; SameSite=Strict` cookie, 7-day expiry, **rotated on every use**; reuse of an old token revokes the whole token family and writes an audit event.
3. Every authenticated request checks the session exists in Redis (`session:{id}`), so logout/revocation is instant. Max 5 sessions per user, idle timeout 30 min, absolute 7 days.
4. Rate limits (Bucket4j + Redis), run before Spring Security: 100 req/min per IP globally; login 10/min/IP; refresh 20/min/session; DSAR create 3/day/user. Return 429 + `Retry-After`.
5. PII fields (email, name, phone, address, notes) encrypted with AES-256-GCM (random 96-bit IV per value) via JPA `AttributeConverter`. Each user has a data key wrapped by a master key from env `PV_MASTER_KEY`. Email lookup via HMAC column. Deleting a user's key = crypto-shredding.
6. Never log PII, tokens or secrets. Generic error messages to clients; details only in server logs.
7. Authorization: deny by default; `@PreAuthorize` on every endpoint; every query scoped to the caller's user id unless role is PRIVACY_ADMIN/SUPER_ADMIN. Write a test proving user A cannot read user B's data for each new endpoint.
8. Only parameterised queries (Spring Data / JPQL params). Validate all input with Bean Validation.
9. CSRF double-submit token on cookie-based endpoints (`/auth/refresh`, `/auth/logout`). CORS allows only the frontend origin from env `PV_WEB_ORIGIN`.
10. Security headers: CSP, HSTS, X-Frame-Options DENY, X-Content-Type-Options nosniff, Referrer-Policy strict-origin-when-cross-origin.
11. Secrets only from environment variables; never commit them. Keep `.env.example` up to date.

## GDPR rules

- Consent records are insert-only (never update/delete); store purpose, policy version, granted/withdrawn, source, timestamp.
- DSAR (export/delete) statuses: RECEIVED → VERIFIED → IN_PROGRESS → COMPLETED | REJECTED. `due_at = received_at + 30 days`. Step-up re-login (GitHub, within 5 min) before accepting.
- Export = ZIP of JSON (profile, consents, sessions, audit about the user); one-time link, expires 24 h.
- Deletion = 7-day grace period (cancellable), then crypto-shred + delete rows + revoke sessions + write tombstone (no PII).
- Retention job nightly; logs counts only. Audit log is append-only.

## Coding conventions

- Constructor injection only; no field `@Autowired`. Records for DTOs. Never expose JPA entities from controllers.
- REST under `/api/v1/...`; errors as RFC 7807 `ProblemDetail`.
- Flyway migrations `V{n}__description.sql`; never edit an applied migration.
- Use an injectable `java.time.Clock` for anything time-based so tests can control time.
- Every feature ships with tests; keep CI green. Small commits referencing the FR id, e.g. `feat(auth): rotate refresh tokens (FR-1.5)`.
- Update `docs/devlog.md` (done / blocked / next) and tick tasks in `docs/plan.md` when a day's work is done.

## Environment variables

`DATABASE_URL`, `DATABASE_USER`, `DATABASE_PASSWORD`, `REDIS_URL`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `PV_MASTER_KEY` (base64 32 bytes), `PV_HMAC_KEY`, `PV_JWT_PRIVATE_KEY`, `PV_JWT_PUBLIC_KEY`, `PV_WEB_ORIGIN`, `PV_API_BASE_URL`.

## How to work with me

- Before a multi-file change, show a short plan (use Plan mode) and wait for my OK.
- Follow `docs/plan.md` day by day; tell me which day/task you're on.
- If a requirement is unclear or conflicts with these rules, ask instead of guessing.
- Explain security-relevant decisions briefly in the PR/commit message so I can talk about them in interviews.

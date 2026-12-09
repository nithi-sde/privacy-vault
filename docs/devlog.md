# Dev log

| Date | Done | Blocked | Next |
| --- | --- | --- | --- |
| 2026-12-07 | Repo layout, Spring Boot 3.5/Java 21 skeleton, deny-by-default SecurityConfig, Flyway V1 users, application.yml from env, docker-compose.yml, .env.example, Testcontainers smoke test. `mvn package` OK. | Docker not installed, so compose and the smoke test are unrun. Neon/Upstash EU accounts not created (manual). | Install Docker, run `mvn verify`; then Day 2 (Dockerfile, CI, Render, ProblemDetail, JSON logs). |
| 2026-12-09 | Multi-stage non-root Dockerfile, GitHub Actions CI (mvn verify), Dependabot, render.yaml blueprint, PORT binding, RFC 7807 global error handler, JSON (logstash) logs, X-Request-Id filter + tests (4 pass, no Docker needed). | Docker not installed: image never built, Testcontainers test unrun. Live deploy needs your GitHub repo, Neon, Upstash, Render accounts + env vars. | Push repo, confirm CI green, create Render service from render.yaml, verify /actuator/health live; then Day 3 (GitHub OAuth). |

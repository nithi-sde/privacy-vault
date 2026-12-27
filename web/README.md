# PrivacyVault web

React + TypeScript (Vite 8), Tailwind CSS v4, shadcn/ui, React Router, TanStack Query. Tests: Vitest + Testing Library.

```bash
npm ci
npm run dev      # http://localhost:5173 (API expected on :8080, override with PV_DEV_API)
npm test
npm run lint
npm run build
```

## One origin: the proxy

The browser only ever talks to the web app's origin. `/api/*`, `/oauth2/*` and `/login/oauth2/*` are forwarded
to the API: by the Vite dev server locally (`vite.config.ts`) and by Vercel in production (`vercel.json`).
Why: `vercel.app` and `onrender.com` are different sites. Without the proxy the `SameSite=Strict` refresh cookie
would never be sent and the SPA could not read the CSRF cookie. With it, every cookie is first-party.

Set `PV_WEB_ORIGIN` and `PV_API_BASE_URL` on the API to this app's origin, and point the GitHub OAuth App's
callback at `<origin>/login/oauth2/code/github`.

## Tokens

- Access token (15 min): kept in memory only (`src/auth/tokenStore.ts`), never in web storage.
- Refresh token: HttpOnly cookie that JavaScript cannot read; `src/auth/session.ts` renews 60 s before expiry and
  after every reload. Refreshes never race: callers share one request per tab, and the Web Locks API serialises
  tabs. That matters because the API rotates the token on every use and treats reuse of an old one as theft.
- `/auth/refresh` and `/auth/logout` send the `X-CSRF-Token` header (double-submit), never `Authorization`.

Theme: `docs/brand/logo.png`; dark carbon with neon green (`src/index.css`).

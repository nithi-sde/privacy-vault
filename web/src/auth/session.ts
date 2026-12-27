import { CSRF_COOKIE, CSRF_HEADER, readCookie } from './cookies'
import { tokenStore } from './tokenStore'

/** Renew this long before the 15-minute access token runs out. */
export const REFRESH_MARGIN_MS = 60_000
const LOCK = 'pv-refresh'

let inFlight: Promise<string | null> | null = null
let timer: ReturnType<typeof setTimeout> | undefined

/**
 * Get a new access token with the refresh cookie.
 *
 * The API rotates the refresh token on every use and treats a reused old token as theft (it revokes the whole
 * family and logs the user out). So two refreshes must never race:
 *   - within a tab, callers share one in-flight request;
 *   - across tabs, the Web Locks API serialises them: the second tab waits, and its request then carries the
 *     cookie the first tab just received.
 * Never sends the Authorization header: /auth endpoints are authenticated by the cookie + CSRF header only.
 */
export function refresh(): Promise<string | null> {
  if (!inFlight) {
    inFlight = withLock(doRefresh).finally(() => {
      inFlight = null
    })
  }
  return inFlight
}

async function withLock<T>(fn: () => Promise<T>): Promise<T> {
  if (typeof navigator !== 'undefined' && navigator.locks?.request) {
    return navigator.locks.request(LOCK, fn)
  }
  return fn()
}

async function doRefresh(): Promise<string | null> {
  const csrf = readCookie(CSRF_COOKIE)
  if (!csrf) {
    // The CSRF cookie is set together with the refresh cookie at login: without it there is no session.
    tokenStore.set(null)
    return null
  }
  try {
    const res = await fetch('/api/v1/auth/refresh', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { [CSRF_HEADER]: csrf },
    })
    if (!res.ok) {
      tokenStore.set(null)
      return null
    }
    const body = (await res.json()) as { accessToken: string; expiresIn: number }
    tokenStore.set({ value: body.accessToken, expiresAt: Date.now() + body.expiresIn * 1000 })
    schedule(body.expiresIn * 1000)
    return body.accessToken
  } catch {
    // Network error (e.g. the free API instance is waking up): keep whatever we have, the caller decides.
    return tokenStore.get()?.value ?? null
  }
}

function schedule(lifetimeMs: number) {
  clearTimeout(timer)
  timer = setTimeout(() => void refresh(), Math.max(lifetimeMs - REFRESH_MARGIN_MS, 5_000))
}

/** Ends the session on the server (revokes the token family, deletes the Redis session) and forgets the token. */
export async function logout(): Promise<void> {
  clearTimeout(timer)
  const csrf = readCookie(CSRF_COOKIE)
  try {
    await fetch('/api/v1/auth/logout', {
      method: 'POST',
      credentials: 'same-origin',
      headers: csrf ? { [CSRF_HEADER]: csrf } : {},
    })
  } finally {
    tokenStore.set(null)
  }
}

/** Full-page navigation: GitHub's consent screen, then back to "/" with the cookies set. */
export function startLogin(): void {
  window.location.assign('/oauth2/authorization/github')
}

/** For tests. */
export function _resetSession(): void {
  clearTimeout(timer)
  inFlight = null
  tokenStore.set(null)
}

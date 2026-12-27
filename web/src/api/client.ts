import { refresh } from '@/auth/session'
import { tokenStore } from '@/auth/tokenStore'

/** An RFC 7807 problem from the API. `detail` is safe to show: the API keeps it generic. */
export class ApiError extends Error {
  readonly status: number
  readonly type?: string
  readonly title?: string
  readonly detail?: string

  constructor(status: number, problem: { type?: string; title?: string; detail?: string } = {}) {
    super(problem.detail ?? problem.title ?? `Request failed (${status})`)
    this.status = status
    this.type = problem.type
    this.title = problem.title
    this.detail = problem.detail
  }
}

/** Called when the session is gone for good (the refresh failed too). Set by the AuthProvider. */
let onSessionLost: () => void = () => {}
export function setSessionLostHandler(handler: () => void) {
  onSessionLost = handler
}

/**
 * fetch for /api/v1 with the bearer token. On a 401 it refreshes once and retries once; if that also fails the
 * session is over and the app returns to the sign-in page.
 */
export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  let token = tokenStore.get()?.value ?? (await refresh())
  let res = await send(path, init, token)
  if (res.status === 401) {
    token = await refresh()
    if (token) res = await send(path, init, token)
    if (!token || res.status === 401) {
      onSessionLost()
      throw new ApiError(401, { title: 'Signed out' })
    }
  }
  if (!res.ok) {
    let problem = {}
    try {
      problem = await res.json()
    } catch {
      // not a problem+json body
    }
    throw new ApiError(res.status, problem)
  }
  if (res.status === 204) return undefined as T
  return (await res.json()) as T
}

function send(path: string, init: RequestInit, token: string | null): Promise<Response> {
  const headers = new Headers(init.headers)
  if (token) headers.set('Authorization', `Bearer ${token}`)
  if (init.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json')
  return fetch(path, { ...init, headers, credentials: 'same-origin' })
}

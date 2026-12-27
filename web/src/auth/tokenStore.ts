/**
 * The access token lives only in this module's memory: never in localStorage, sessionStorage or a readable
 * cookie, so an injected script cannot lift it from storage. A page reload loses it on purpose; the HttpOnly
 * refresh cookie (which JavaScript cannot read) gets a new one silently.
 */
export interface AccessToken {
  value: string
  /** epoch millis */
  expiresAt: number
}

let current: AccessToken | null = null
const listeners = new Set<(t: AccessToken | null) => void>()

export const tokenStore = {
  get: (): AccessToken | null => current,
  set(token: AccessToken | null) {
    current = token
    listeners.forEach((l) => l(token))
  },
  subscribe(listener: (t: AccessToken | null) => void): () => void {
    listeners.add(listener)
    return () => listeners.delete(listener)
  },
}

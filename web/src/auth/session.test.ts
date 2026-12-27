import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { apiFetch, setSessionLostHandler } from '@/api/client'
import { _resetSession, logout, refresh } from './session'
import { tokenStore } from './tokenStore'

const tokenResponse = (token: string) =>
  new Response(JSON.stringify({ accessToken: token, tokenType: 'Bearer', expiresIn: 900 }), { status: 200 })

function mockFetch(handler: (url: string, init: RequestInit) => Response | Promise<Response>) {
  const fn = vi.fn((input: RequestInfo | URL, init: RequestInit = {}) => Promise.resolve(handler(String(input), init)))
  vi.stubGlobal('fetch', fn)
  return fn
}

const headersOf = (init: RequestInit) => new Headers(init.headers)

beforeEach(() => {
  _resetSession()
  document.cookie = 'csrf_token=csrf-123; path=/'
})
afterEach(() => {
  vi.unstubAllGlobals()
  _resetSession()
})

describe('refresh()', () => {
  it('sends the CSRF header and the cookie, never an Authorization header', async () => {
    tokenStore.set({ value: 'old-access', expiresAt: Date.now() + 1000 })
    const fetch = mockFetch(() => tokenResponse('new-access'))

    await expect(refresh()).resolves.toBe('new-access')

    const [url, init] = fetch.mock.calls[0]
    expect(url).toBe('/api/v1/auth/refresh')
    expect(init?.method).toBe('POST')
    expect(init?.credentials).toBe('same-origin')
    expect(headersOf(init!).get('X-CSRF-Token')).toBe('csrf-123')
    expect(headersOf(init!).has('Authorization')).toBe(false)
    expect(tokenStore.get()?.value).toBe('new-access')
  })

  it('parallel callers share one request, so the rotating refresh token is never used twice', async () => {
    let release!: () => void
    const gate = new Promise<void>((r) => (release = r))
    const fetch = mockFetch(async () => {
      await gate
      return tokenResponse('t1')
    })

    const all = Promise.all([refresh(), refresh(), refresh()])
    release()

    expect(await all).toEqual(['t1', 't1', 't1'])
    expect(fetch).toHaveBeenCalledTimes(1)
  })

  it('without the CSRF cookie there is no session and no request is made', async () => {
    document.cookie = 'csrf_token=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/'
    const fetch = mockFetch(() => tokenResponse('x'))

    await expect(refresh()).resolves.toBeNull()
    expect(fetch).not.toHaveBeenCalled()
  })

  it('a rejected refresh clears the token', async () => {
    tokenStore.set({ value: 'old', expiresAt: Date.now() + 1000 })
    mockFetch(() => new Response(null, { status: 401 }))

    await expect(refresh()).resolves.toBeNull()
    expect(tokenStore.get()).toBeNull()
  })

  it('never writes the token to web storage', async () => {
    mockFetch(() => tokenResponse('secret-access'))
    await refresh()
    const stored = JSON.stringify({ ...localStorage }) + JSON.stringify({ ...sessionStorage })
    expect(stored).not.toContain('secret-access')
    expect(document.cookie).not.toContain('secret-access')
  })
})

describe('apiFetch()', () => {
  it('sends the bearer token', async () => {
    tokenStore.set({ value: 'a1', expiresAt: Date.now() + 60_000 })
    const fetch = mockFetch(() => new Response('{"id":"u","role":"USER"}', { status: 200 }))

    await apiFetch('/api/v1/me')

    expect(headersOf(fetch.mock.calls[0][1]!).get('Authorization')).toBe('Bearer a1')
  })

  it('on 401 refreshes once and retries once with the new token', async () => {
    tokenStore.set({ value: 'expired', expiresAt: Date.now() + 60_000 })
    const fetch = mockFetch((url, init) => {
      if (url === '/api/v1/auth/refresh') return tokenResponse('fresh')
      return headersOf(init).get('Authorization') === 'Bearer fresh'
        ? new Response('{"ok":true}', { status: 200 })
        : new Response(null, { status: 401 })
    })

    await expect(apiFetch('/api/v1/me')).resolves.toEqual({ ok: true })
    expect(fetch.mock.calls.map((c) => c[0])).toEqual(['/api/v1/me', '/api/v1/auth/refresh', '/api/v1/me'])
  })

  it('when the refresh fails too, the session is reported lost', async () => {
    tokenStore.set({ value: 'expired', expiresAt: Date.now() + 60_000 })
    mockFetch(() => new Response(null, { status: 401 }))
    const lost = vi.fn()
    setSessionLostHandler(lost)

    await expect(apiFetch('/api/v1/me')).rejects.toMatchObject({ status: 401 })
    expect(lost).toHaveBeenCalledTimes(1)
  })

  it('turns problem details into an ApiError with the safe detail', async () => {
    tokenStore.set({ value: 'a1', expiresAt: Date.now() + 60_000 })
    mockFetch(() => new Response(JSON.stringify({ title: 'Too Many Requests', detail: 'Slow down' }), { status: 429 }))

    await expect(apiFetch('/api/v1/dsar')).rejects.toMatchObject({ status: 429, detail: 'Slow down' })
  })
})

describe('logout()', () => {
  it('posts with the CSRF header and forgets the token even if the call fails', async () => {
    tokenStore.set({ value: 'a1', expiresAt: Date.now() + 60_000 })
    const fetch = mockFetch(() => {
      throw new TypeError('network down')
    })

    await expect(logout()).rejects.toThrow()
    expect(fetch.mock.calls[0][0]).toBe('/api/v1/auth/logout')
    expect(headersOf(fetch.mock.calls[0][1]!).get('X-CSRF-Token')).toBe('csrf-123')
    expect(tokenStore.get()).toBeNull()
  })
})

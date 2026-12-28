import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render } from '@testing-library/react'
import { createMemoryRouter, RouterProvider } from 'react-router'
import { vi } from 'vitest'
import { Toaster } from '@/components/ui/sonner'
import { AuthProvider } from '@/auth/AuthProvider'
import { routes } from '@/routes'

type Handler = (init: RequestInit, url: URL) => unknown
/** "GET /api/v1/profile" -> body (or a function returning one; return a Response for custom status). */
export type ApiMock = Record<string, unknown | Handler>

export const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })

/** Signed-in app at `path`, with the API answered from `api`. Returns the fetch mock for assertions. */
export function renderApp(path: string, api: ApiMock, role = 'USER') {
  document.cookie = 'csrf_token=c; path=/'
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const url = new URL(String(input), 'http://localhost')
    const method = (init.method ?? 'GET').toUpperCase()
    if (url.pathname === '/api/v1/auth/refresh') return json({ accessToken: 't', tokenType: 'Bearer', expiresIn: 900 })
    if (url.pathname === '/api/v1/me') return json({ id: 'u1', role })
    const key = `${method} ${url.pathname}`
    if (!(key in api)) return json({ title: 'Not mocked', detail: key }, 404)
    const entry = api[key]
    const body = typeof entry === 'function' ? await (entry as Handler)(init, url) : entry
    return body instanceof Response ? body : json(body)
  })
  vi.stubGlobal('fetch', fetchMock)
  const router = createMemoryRouter(routes, { initialEntries: [path] })
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <AuthProvider>
        <RouterProvider router={router} />
        <Toaster />
      </AuthProvider>
    </QueryClientProvider>,
  )
  return { fetchMock, router }
}

export const callsTo = (fetchMock: ReturnType<typeof vi.fn>, method: string, path: string) =>
  fetchMock.mock.calls.filter(([input, init]) => {
    const url = new URL(String(input), 'http://localhost')
    return url.pathname === path && ((init as RequestInit | undefined)?.method ?? 'GET').toUpperCase() === method
  })

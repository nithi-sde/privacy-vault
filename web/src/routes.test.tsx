import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import { createMemoryRouter, RouterProvider } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { routes } from './routes'
import { AuthProvider } from './auth/AuthProvider'
import { _resetSession } from './auth/session'

function renderAt(path: string) {
  const router = createMemoryRouter(routes, { initialEntries: [path] })
  render(
    <QueryClientProvider client={new QueryClient()}>
      <AuthProvider>
        <RouterProvider router={router} />
      </AuthProvider>
    </QueryClientProvider>,
  )
  return router
}

afterEach(() => {
  vi.unstubAllGlobals()
  _resetSession()
})

describe('routes', () => {
  it('sends anonymous visitors from a protected page to the sign-in page', async () => {
    const router = renderAt('/dashboard') // no csrf cookie: no session
    expect(await screen.findByRole('button', { name: /sign in with github/i })).toBeInTheDocument()
    expect(router.state.location.pathname).toBe('/')
  })

  it('explains a failed GitHub sign-in', async () => {
    renderAt('/?error=login_failed')
    expect(await screen.findByRole('alert')).toHaveTextContent(/did not complete/i)
  })

  it('restores the session silently and shows the dashboard with the role', async () => {
    document.cookie = 'csrf_token=c; path=/'
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL) =>
        Promise.resolve(
          String(input) === '/api/v1/auth/refresh'
            ? new Response(JSON.stringify({ accessToken: 'a', tokenType: 'Bearer', expiresIn: 900 }))
            : new Response(JSON.stringify({ id: 'u1', role: 'PRIVACY_ADMIN' })),
        ),
      ),
    )
    renderAt('/dashboard')
    expect(await screen.findByText(/you are signed in/i)).toBeInTheDocument()
    expect(screen.getByText('Privacy admin')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /admin/i })).toBeInTheDocument()
  })

  it('shows a 404 page for unknown routes', async () => {
    renderAt('/nope')
    expect(await screen.findByText(/page not found/i)).toBeInTheDocument()
  })
})

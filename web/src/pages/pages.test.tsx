import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { _resetSession } from '@/auth/session'
import { activity, consents, fullApi } from '@/test/fixtures'
import { callsTo, json, renderApp } from '@/test/renderApp'

afterEach(() => {
  vi.unstubAllGlobals()
  _resetSession()
})

describe('Dashboard', () => {
  it('summarises consents, open requests, sessions and recent activity, linking to each page', async () => {
    renderApp('/dashboard', fullApi())

    expect(await screen.findByRole('heading', { name: 'Welcome back, Ada' })).toBeInTheDocument()
    const consentsCard = await screen.findByRole('link', { name: /consents.*2 of 3/i })
    expect(consentsCard).toHaveAttribute('href', '/consents')
    expect(screen.getByRole('link', { name: /open requests\s*1/i })).toHaveAttribute('href', '/requests')
    expect(screen.getByRole('link', { name: /active sessions\s*2/i })).toHaveAttribute('href', '/sessions')
    const recent = await screen.findByRole('list', { name: 'Recent activity' })
    expect(within(recent).getAllByRole('listitem')).toHaveLength(3)
    expect(within(recent).getAllByText('Consent withdrawn').length).toBeGreaterThan(0)
  })
})

describe('Profile', () => {
  it('shows the decrypted profile fields', async () => {
    renderApp('/profile', fullApi())

    expect(await screen.findByText('Ada Lovelace')).toBeInTheDocument()
    expect(screen.getByText('ada@example.com')).toBeInTheDocument()
    expect(screen.getByText('4242')).toBeInTheDocument()
    expect(screen.getByText(/stored encrypted/i)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /export my data/i })).toHaveAttribute('href', '/requests?new=EXPORT')
  })

  it('shows the problem detail and a retry button when loading fails', async () => {
    renderApp('/profile', { ...fullApi(), 'GET /api/v1/profile': json({ title: 'Error', detail: 'Try again later' }, 500) })

    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('Try again later')
    expect(within(alert).getByRole('button', { name: /retry/i })).toBeInTheDocument()
  })
})

describe('Consents', () => {
  it('withdraws with one click: POST {granted:false}, no confirmation, then refreshes the state', async () => {
    let state = consents()
    const api = {
      ...fullApi(),
      'GET /api/v1/consents': () => state,
      'POST /api/v1/consents/product_updates': (init: RequestInit) => {
        const { granted } = JSON.parse(String(init.body))
        state = state.map((c) => (c.purpose === 'product_updates' ? { ...c, granted } : c))
        return json({ id: 'n', purpose: 'product_updates', policyVersion: '2026-12-01', granted, source: 'WEB', at: '2026-12-28T10:00:00Z' }, 201)
      },
    }
    const { fetchMock } = renderApp('/consents', api)
    const user = userEvent.setup()

    const toggle = await screen.findByRole('switch', { name: 'Product updates' })
    expect(toggle).toBeChecked()
    await user.click(toggle)

    await waitFor(() => expect(callsTo(fetchMock, 'POST', '/api/v1/consents/product_updates')).toHaveLength(1))
    const [, init] = callsTo(fetchMock, 'POST', '/api/v1/consents/product_updates')[0]
    expect(JSON.parse(String((init as RequestInit).body))).toEqual({ granted: false })
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    await waitFor(() => expect(screen.getByRole('switch', { name: 'Product updates' })).not.toBeChecked())
    expect(await screen.findByText('Consent withdrawn')).toBeInTheDocument()
    await waitFor(() => expect(callsTo(fetchMock, 'GET', '/api/v1/consents').length).toBeGreaterThan(1))
  })

  it('grants the same way', async () => {
    const api = {
      ...fullApi(),
      'POST /api/v1/consents/usage_analytics': (init: RequestInit) =>
        json({ id: 'n', purpose: 'usage_analytics', policyVersion: '2026-12-01', granted: JSON.parse(String(init.body)).granted, source: 'WEB', at: '2026-12-28T10:00:00Z' }, 201),
    }
    const { fetchMock } = renderApp('/consents', api)
    const user = userEvent.setup()

    await user.click(await screen.findByRole('switch', { name: 'Usage analytics' }))

    await waitFor(() => expect(callsTo(fetchMock, 'POST', '/api/v1/consents/usage_analytics')).toHaveLength(1))
    expect(JSON.parse(String((callsTo(fetchMock, 'POST', '/api/v1/consents/usage_analytics')[0][1] as RequestInit).body))).toEqual({ granted: true })
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })

  it('rolls the switch back and explains when the change is refused', async () => {
    const api = {
      ...fullApi(),
      'POST /api/v1/consents/product_updates': json({ title: 'Too Many Requests', detail: 'Please slow down' }, 429),
    }
    renderApp('/consents', api)
    const user = userEvent.setup()

    const toggle = await screen.findByRole('switch', { name: 'Product updates' })
    await user.click(toggle)

    expect(await screen.findByText('Please slow down')).toBeInTheDocument()
    await waitFor(() => expect(screen.getByRole('switch', { name: 'Product updates' })).toBeChecked())
  })

  it('lists the history newest first', async () => {
    renderApp('/consents', fullApi())
    const user = userEvent.setup()

    await user.click(await screen.findByRole('tab', { name: 'History' }))

    const rows = (await screen.findAllByRole('row')).slice(1) // skip header
    expect(rows).toHaveLength(3)
    expect(rows[0]).toHaveTextContent('Withdrawn')
    expect(rows[0]).toHaveTextContent('Product updates')
    expect(rows[2]).toHaveTextContent('Granted')
    expect(screen.getByText(/never changed or deleted/i)).toBeInTheDocument()
  })
})

describe('Activity', () => {
  it('shows readable actions and loads the next page on demand', async () => {
    const api = {
      ...fullApi(),
      'GET /api/v1/activity': (_init: RequestInit, url: URL) =>
        url.searchParams.get('page') === '0' ? activity(50) : activity(2, 50),
    }
    const { fetchMock } = renderApp('/activity', api)
    const user = userEvent.setup()

    expect((await screen.findAllByText('Signed in')).length).toBeGreaterThan(0)
    expect(screen.getAllByRole('row')).toHaveLength(51)

    await user.click(screen.getByRole('button', { name: 'Load more' }))

    await waitFor(() => expect(screen.getAllByRole('row')).toHaveLength(53))
    const pages = callsTo(fetchMock, 'GET', '/api/v1/activity').map(([input]) => new URL(String(input), 'http://x').searchParams.get('page'))
    expect(pages).toEqual(['0', '1'])
    expect(screen.queryByRole('button', { name: 'Load more' })).not.toBeInTheDocument()
  })
})


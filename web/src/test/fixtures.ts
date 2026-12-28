import type { ActivityEntry, ConsentHistoryEntry, ConsentState, DsarRequest, Profile, SessionEntry } from '@/api/types'

export const profile: Profile = {
  id: 'u1',
  githubId: 4242,
  email: 'ada@example.com',
  name: 'Ada Lovelace',
  role: 'USER',
  createdAt: '2026-12-01T10:00:00Z',
  lastActiveAt: '2026-12-27T09:30:00Z',
}

export const consents = (): ConsentState[] => [
  { purpose: 'product_updates', description: 'Occasional emails.', currentPolicyVersion: '2026-12-01', granted: true, grantedPolicyVersion: '2026-12-01', since: '2026-12-02T10:00:00Z' },
  { purpose: 'usage_analytics', description: 'Cookie-less statistics.', currentPolicyVersion: '2026-12-01', granted: false, grantedPolicyVersion: null, since: null },
  { purpose: 'research_contact', description: 'User research.', currentPolicyVersion: '2026-12-01', granted: true, grantedPolicyVersion: '2026-12-01', since: '2026-12-03T10:00:00Z' },
]

export const history: ConsentHistoryEntry[] = [
  { id: 'h1', purpose: 'product_updates', policyVersion: '2026-12-01', granted: true, source: 'WEB', at: '2026-12-02T10:00:00Z' },
  { id: 'h3', purpose: 'product_updates', policyVersion: '2026-12-01', granted: false, source: 'WEB', at: '2026-12-20T10:00:00Z' },
  { id: 'h2', purpose: 'research_contact', policyVersion: '2026-12-01', granted: true, source: 'WEB', at: '2026-12-03T10:00:00Z' },
]

export const requests: DsarRequest[] = [
  { id: 'd1', type: 'EXPORT', status: 'VERIFIED', receivedAt: '2026-12-20T10:00:00Z', dueAt: '2027-01-19T10:00:00Z', verifiedAt: '2026-12-20T10:00:00Z', completedAt: null, executeAfter: null, reason: null, downloadAvailable: false, downloadExpiresAt: null },
  { id: 'd2', type: 'EXPORT', status: 'COMPLETED', receivedAt: '2026-11-20T10:00:00Z', dueAt: '2026-12-20T10:00:00Z', verifiedAt: null, completedAt: '2026-11-21T10:00:00Z', executeAfter: null, reason: null, downloadAvailable: false, downloadExpiresAt: null },
]

export const sessions: SessionEntry[] = [
  { id: 's1', device: 'Chrome on macOS', ipTrunc: '203.0.113.0', createdAt: '2026-12-27T09:00:00Z', lastSeenAt: '2026-12-27T09:30:00Z', current: true },
  { id: 's2', device: 'Safari on iOS', ipTrunc: '198.51.100.0', createdAt: '2026-12-26T09:00:00Z', lastSeenAt: '2026-12-26T19:30:00Z', current: false },
]

export const activity = (n = 3, offset = 0): ActivityEntry[] =>
  Array.from({ length: n }, (_, i) => ({
    at: new Date(Date.UTC(2026, 11, 27, 9, 0, 0) - (i + offset) * 60_000).toISOString(),
    action: i % 2 === 0 ? 'CONSENT_WITHDRAWN' : 'LOGIN_SUCCESS',
    target: null,
    ipTrunc: '203.0.113.0',
    result: 'SUCCESS' as const,
    by: 'you' as const,
  }))

export const fullApi = () => ({
  'GET /api/v1/profile': profile,
  'GET /api/v1/consents': consents(),
  'GET /api/v1/consents/history': history,
  'GET /api/v1/dsar': requests,
  'GET /api/v1/sessions': sessions,
  'GET /api/v1/activity': activity(),
})

// Mirrors of the API's response records (Java records in /api). Instants arrive as ISO-8601 strings.

export interface Profile {
  id: string
  githubId: number
  email: string | null
  name: string | null
  role: string
  createdAt: string
  lastActiveAt: string | null
}

export interface ConsentPurpose {
  code: string
  description: string
  policyVersion: string
}

export interface ConsentState {
  purpose: string
  description: string
  currentPolicyVersion: string
  granted: boolean
  grantedPolicyVersion: string | null
  since: string | null
}

export type ConsentSource = 'WEB'

export interface ConsentHistoryEntry {
  id: string
  purpose: string
  policyVersion: string
  granted: boolean
  source: ConsentSource
  at: string
}

export interface ActivityEntry {
  at: string
  action: string
  target: string | null
  ipTrunc: string | null
  result: 'SUCCESS' | 'FAILURE' | 'DENIED'
  by: 'you' | 'administrator' | 'system'
}

export type DsarStatus = 'RECEIVED' | 'VERIFIED' | 'IN_PROGRESS' | 'COMPLETED' | 'REJECTED' | 'CANCELLED'

export interface DsarRequest {
  id: string
  type: 'EXPORT' | 'DELETION'
  status: DsarStatus
  receivedAt: string
  dueAt: string
  verifiedAt: string | null
  completedAt: string | null
  executeAfter: string | null
  reason: string | null
  downloadAvailable: boolean | null
  downloadExpiresAt: string | null
}

export interface SessionEntry {
  id: string
  device: string
  ipTrunc: string
  createdAt: string
  lastSeenAt: string
  current: boolean
}

export const OPEN_STATUSES: DsarStatus[] = ['RECEIVED', 'VERIFIED', 'IN_PROGRESS']

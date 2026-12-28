/** Readable names for audit action codes (FR-8.1). Unknown codes fall back to a tidied version of the code. */
const ACTIONS: Record<string, string> = {
  LOGIN_SUCCESS: 'Signed in',
  LOGIN_FAILURE: 'Sign-in failed',
  STEP_UP_SUCCESS: 'Identity re-confirmed with GitHub',
  STEP_UP_FAILURE: 'Identity re-confirmation failed',
  LOGOUT: 'Signed out',
  REFRESH_TOKEN_REUSE: 'Suspicious token reuse blocked',
  SESSION_REVOKED: 'Session ended',
  SESSIONS_REVOKED_ALL: 'All sessions ended',
  SESSION_EVICTED: 'Oldest session ended (limit of 5)',
  CONSENT_GRANTED: 'Consent granted',
  CONSENT_WITHDRAWN: 'Consent withdrawn',
  DSAR_CREATED: 'Request submitted',
  DSAR_CANCELLED: 'Request cancelled',
  DSAR_STARTED: 'Request being processed',
  DSAR_REJECTED: 'Request rejected',
  DSAR_COMPLETED: 'Request completed',
  EXPORT_GENERATED: 'Data export ready',
  EXPORT_DOWNLOADED: 'Data export downloaded',
  ACCOUNT_ERASED: 'Account erased',
  ROLE_CHANGED: 'Role changed',
  ADMIN_DATA_ACCESS: 'An administrator viewed your data',
  DSAR_DEADLINE_WARNING: 'Request deadline approaching',
  DSAR_DEADLINE_OVERDUE: 'Request deadline passed',
  RETENTION_RUN: 'Retention clean-up',
}

export const actionLabel = (code: string) => ACTIONS[code] ?? tidy(code)

/** "product_updates" -> "Product updates" */
export const purposeLabel = (code: string) => tidy(code)

const BY: Record<string, string> = { you: 'You', administrator: 'An administrator', system: 'PrivacyVault' }
export const byLabel = (by: string) => BY[by] ?? by

function tidy(code: string): string {
  const s = code.toLowerCase().replaceAll('_', ' ')
  return s.charAt(0).toUpperCase() + s.slice(1)
}

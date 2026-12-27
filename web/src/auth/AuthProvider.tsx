import { useQueryClient } from '@tanstack/react-query'
import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react'
import { apiFetch, setSessionLostHandler } from '@/api/client'
import { logout as endSession, refresh, startLogin } from './session'
import { AuthContext, type AuthContextValue, type AuthState, type Me } from './authContext'
import { tokenStore } from './tokenStore'

export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<AuthState>({ status: 'loading' })
  const queryClient = useQueryClient()

  const signedOut = useCallback(() => {
    queryClient.clear() // no cached personal data survives the session
    setState({ status: 'anonymous' })
  }, [queryClient])

  useEffect(() => {
    setSessionLostHandler(signedOut)
    let cancelled = false
    // Restore the session after a reload or the GitHub redirect: the refresh cookie is the only credential.
    refresh()
      .then(async (token) => {
        if (!token) return signedOut()
        const me = await apiFetch<Me>('/api/v1/me')
        if (!cancelled) setState({ status: 'authenticated', me })
      })
      .catch(() => !cancelled && signedOut())
    // If a background refresh fails (session revoked elsewhere), the token store empties: follow it.
    const unsubscribe = tokenStore.subscribe((t) => {
      if (t === null) setState((s) => (s.status === 'authenticated' ? { status: 'anonymous' } : s))
    })
    return () => {
      cancelled = true
      unsubscribe()
    }
  }, [signedOut])

  const value = useMemo<AuthContextValue>(
    () => ({
      state,
      login: startLogin,
      logout: async () => {
        await endSession()
        signedOut()
      },
    }),
    [state, signedOut],
  )

  return <AuthContext value={value}>{children}</AuthContext>
}

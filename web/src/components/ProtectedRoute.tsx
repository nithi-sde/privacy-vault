import { Navigate, Outlet } from 'react-router'
import { Skeleton } from '@/components/ui/skeleton'
import { useAuth } from '@/auth/useAuth'

/** Everything below needs a session. While it is being restored (silent refresh), show a placeholder. */
export function ProtectedRoute() {
  const { state } = useAuth()
  if (state.status === 'loading') {
    return (
      <div className="mx-auto max-w-5xl space-y-4 p-8" aria-busy="true" aria-label="Restoring your session">
        <Skeleton className="h-10 w-48" />
        <Skeleton className="h-40 w-full" />
      </div>
    )
  }
  if (state.status === 'anonymous') return <Navigate to="/" replace />
  return <Outlet />
}

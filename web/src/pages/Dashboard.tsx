import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { useAuth } from '@/auth/useAuth'

export function Dashboard() {
  const { state } = useAuth()
  if (state.status !== 'authenticated') return null
  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-semibold">Dashboard</h1>
      <Card>
        <CardHeader>
          <CardTitle>You are signed in</CardTitle>
          <CardDescription>
            Your session is protected by a 15-minute token kept only in this tab's memory and renewed silently.
          </CardDescription>
        </CardHeader>
        <CardContent className="text-sm text-muted-foreground">
          Profile, consents, requests and sessions arrive here next.
        </CardContent>
      </Card>
    </div>
  )
}

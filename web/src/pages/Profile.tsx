import { FileDown, Lock, Trash2 } from 'lucide-react'
import { Link } from 'react-router'
import { useProfile } from '@/api/queries'
import { ErrorCard, LoadingRows } from '@/components/QueryState'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from '@/components/ui/card'
import { formatDateTime } from '@/lib/format'

const ROLE: Record<string, string> = { USER: 'User', PRIVACY_ADMIN: 'Privacy admin', SUPER_ADMIN: 'Super admin' }

export function Profile() {
  const profile = useProfile()

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-semibold">Your profile</h1>
      {profile.isPending ? (
        <LoadingRows rows={4} label="Loading your profile" />
      ) : profile.error ? (
        <ErrorCard error={profile.error} onRetry={() => profile.refetch()} />
      ) : (
        <Card>
          <CardHeader>
            <CardTitle>{profile.data.name ?? 'No name on your GitHub account'}</CardTitle>
            <CardDescription className="flex items-start gap-2">
              <Lock className="mt-0.5 size-4 shrink-0 text-brand-text" aria-hidden />
              Comes from your GitHub account and is stored encrypted (AES-256-GCM, with a key only for you). To
              change it, update GitHub and sign in again.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <dl className="grid gap-x-8 gap-y-4 sm:grid-cols-2">
              <Field label="Email" value={profile.data.email ?? 'Not shared by GitHub'} />
              <Field label="GitHub user id" value={String(profile.data.githubId)} />
              <Field label="Role" value={ROLE[profile.data.role] ?? profile.data.role} />
              <Field label="Member since" value={formatDateTime(profile.data.createdAt)} />
              <Field label="Last active" value={formatDateTime(profile.data.lastActiveAt)} />
            </dl>
          </CardContent>
          <CardFooter className="flex flex-wrap gap-3 border-t pt-6">
            <Button asChild variant="outline">
              <Link to="/requests?new=EXPORT">
                <FileDown className="size-4" aria-hidden />
                Export my data
              </Link>
            </Button>
            <Button asChild variant="outline" className="text-destructive">
              <Link to="/requests?new=DELETION">
                <Trash2 className="size-4" aria-hidden />
                Delete my account
              </Link>
            </Button>
          </CardFooter>
        </Card>
      )}
    </div>
  )
}

function Field({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <dt className="text-sm text-muted-foreground">{label}</dt>
      <dd className="font-medium break-all">{value}</dd>
    </div>
  )
}

import { ArrowRight, ListChecks, MonitorSmartphone, ScrollText, Activity as ActivityIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import { Link } from 'react-router'
import { useActivity, useConsents, useMyRequests, useProfile, useSessions } from '@/api/queries'
import { OPEN_STATUSES } from '@/api/types'
import { ErrorCard } from '@/components/QueryState'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import { formatDate, formatRelative } from '@/lib/format'
import { actionLabel } from '@/lib/labels'

function StatCard(props: {
  to: string
  title: string
  icon: ReactNode
  loading: boolean
  error?: unknown
  value?: ReactNode
  hint?: ReactNode
}) {
  return (
    <Link to={props.to} className="group rounded-xl focus-visible:ring-2 focus-visible:ring-ring">
      <Card className="h-full transition-colors group-hover:border-primary/50">
        <CardHeader className="flex flex-row items-center justify-between">
          <CardTitle className="text-sm font-medium text-muted-foreground">{props.title}</CardTitle>
          <span className="text-brand-text">{props.icon}</span>
        </CardHeader>
        <CardContent>
          {props.loading ? (
            <Skeleton className="h-8 w-24" />
          ) : props.error ? (
            <p className="text-sm text-destructive">Unavailable</p>
          ) : (
            <>
              <p className="text-3xl font-semibold">{props.value}</p>
              {props.hint && <p className="mt-1 text-sm text-muted-foreground">{props.hint}</p>}
            </>
          )}
        </CardContent>
      </Card>
    </Link>
  )
}

export function Dashboard() {
  const profile = useProfile()
  const consents = useConsents()
  const requests = useMyRequests()
  const sessions = useSessions()
  const activity = useActivity()

  const granted = consents.data?.filter((c) => c.granted).length ?? 0
  const open = requests.data?.filter((r) => OPEN_STATUSES.includes(r.status)) ?? []
  const nextDue = [...open].sort((a, b) => a.dueAt.localeCompare(b.dueAt))[0]
  const recent = activity.data?.pages[0]?.slice(0, 5) ?? []
  const firstName = profile.data?.name?.split(' ')[0]

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-semibold">{firstName ? `Welcome back, ${firstName}` : 'Dashboard'}</h1>
        <p className="text-muted-foreground">Your data, your consents and your requests at a glance.</p>
      </div>

      <div className="grid gap-4 sm:grid-cols-3">
        <StatCard
          to="/consents"
          title="Consents"
          icon={<ListChecks className="size-5" aria-hidden />}
          loading={consents.isPending}
          error={consents.error}
          value={`${granted} of ${consents.data?.length ?? 0}`}
          hint="purposes granted"
        />
        <StatCard
          to="/requests"
          title="Open requests"
          icon={<ScrollText className="size-5" aria-hidden />}
          loading={requests.isPending}
          error={requests.error}
          value={open.length}
          hint={nextDue ? `next answer due ${formatDate(nextDue.dueAt)}` : 'nothing pending'}
        />
        <StatCard
          to="/sessions"
          title="Active sessions"
          icon={<MonitorSmartphone className="size-5" aria-hidden />}
          loading={sessions.isPending}
          error={sessions.error}
          value={sessions.data?.length ?? 0}
          hint="signed-in devices (max 5)"
        />
      </div>

      <Card>
        <CardHeader className="flex flex-row items-center justify-between">
          <div>
            <CardTitle className="flex items-center gap-2">
              <ActivityIcon className="size-4 text-brand-text" aria-hidden />
              Recent activity
            </CardTitle>
            <CardDescription>Everything that happens with your account is logged.</CardDescription>
          </div>
          <Link to="/activity" className="flex items-center gap-1 text-sm text-brand-text hover:underline">
            All activity <ArrowRight className="size-3.5" aria-hidden />
          </Link>
        </CardHeader>
        <CardContent>
          {activity.isPending ? (
            <Skeleton className="h-24 w-full" />
          ) : activity.error ? (
            <ErrorCard error={activity.error} onRetry={() => activity.refetch()} />
          ) : recent.length === 0 ? (
            <p className="text-sm text-muted-foreground">No activity yet.</p>
          ) : (
            <ul className="divide-y" aria-label="Recent activity">
              {recent.map((e, i) => (
                <li key={`${e.at}-${i}`} className="flex items-center justify-between py-2 text-sm">
                  <span>{actionLabel(e.action)}</span>
                  <time dateTime={e.at} className="text-muted-foreground">
                    {formatRelative(e.at)}
                  </time>
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>
    </div>
  )
}

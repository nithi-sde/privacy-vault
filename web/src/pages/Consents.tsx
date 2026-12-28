import { toast } from 'sonner'
import { ApiError } from '@/api/client'
import { useChangeConsent, useConsentHistory, useConsents } from '@/api/queries'
import { ErrorCard, LoadingRows } from '@/components/QueryState'
import { Badge } from '@/components/ui/badge'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Switch } from '@/components/ui/switch'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { formatDateTime } from '@/lib/format'
import { purposeLabel } from '@/lib/labels'

export function Consents() {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold">Consents</h1>
        <p className="text-muted-foreground">
          You decide what we may do. Withdrawing is as easy as granting, and takes effect immediately.
        </p>
      </div>
      <Tabs defaultValue="current">
        <TabsList>
          <TabsTrigger value="current">Current</TabsTrigger>
          <TabsTrigger value="history">History</TabsTrigger>
        </TabsList>
        <TabsContent value="current" className="mt-4">
          <CurrentConsents />
        </TabsContent>
        <TabsContent value="history" className="mt-4">
          <ConsentHistory />
        </TabsContent>
      </Tabs>
    </div>
  )
}

function CurrentConsents() {
  const consents = useConsents()
  const change = useChangeConsent()

  if (consents.isPending) return <LoadingRows label="Loading your consents" />
  if (consents.error) return <ErrorCard error={consents.error} onRetry={() => consents.refetch()} />

  // FR-4.2: one click either way, no confirmation in either direction.
  const toggle = (purpose: string, granted: boolean) =>
    change.mutate(
      { purpose, granted },
      {
        onSuccess: () => toast.success(granted ? 'Consent granted' : 'Consent withdrawn'),
        onError: (e) =>
          toast.error('Your choice was not saved', {
            description: e instanceof ApiError ? (e.detail ?? e.title) : 'The server could not be reached.',
          }),
      },
    )

  return (
    <div className="grid gap-4">
      {consents.data.map((c) => {
        const saving = change.isPending && change.variables?.purpose === c.purpose
        const id = `consent-${c.purpose}`
        return (
          <Card key={c.purpose}>
            <CardHeader className="flex flex-row items-start justify-between gap-6">
              <div className="space-y-1.5">
                <CardTitle className="flex flex-wrap items-center gap-2">
                  <label htmlFor={id}>{purposeLabel(c.purpose)}</label>
                  {c.granted ? (
                    <Badge className="bg-primary/15 text-brand-text">Granted</Badge>
                  ) : (
                    <Badge variant="secondary">Not granted</Badge>
                  )}
                </CardTitle>
                <CardDescription>{c.description}</CardDescription>
                <p className="text-xs text-muted-foreground">
                  Policy version {c.currentPolicyVersion}
                  {c.since && ` · ${c.granted ? 'granted' : 'withdrawn'} ${formatDateTime(c.since)}`}
                </p>
              </div>
              <Switch
                id={id}
                checked={c.granted}
                disabled={saving}
                onCheckedChange={(next) => toggle(c.purpose, next)}
                aria-describedby={`${id}-hint`}
              />
              <span id={`${id}-hint`} className="sr-only">
                {c.granted ? 'Switch off to withdraw consent' : 'Switch on to grant consent'}
              </span>
            </CardHeader>
          </Card>
        )
      })}
    </div>
  )
}

function ConsentHistory() {
  const history = useConsentHistory()

  if (history.isPending) return <LoadingRows label="Loading consent history" />
  if (history.error) return <ErrorCard error={history.error} onRetry={() => history.refetch()} />

  return (
    <Card>
      <CardHeader>
        <CardTitle>Every decision you made</CardTitle>
        <CardDescription>
          Records are never changed or deleted (insert-only), so this is your proof of what you agreed to and when.
        </CardDescription>
      </CardHeader>
      <CardContent>
        {history.data.length === 0 ? (
          <p className="text-sm text-muted-foreground">No consent decisions yet.</p>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>When</TableHead>
                <TableHead>Purpose</TableHead>
                <TableHead>Decision</TableHead>
                <TableHead>Policy version</TableHead>
                <TableHead>Where</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {history.data.map((h) => (
                <TableRow key={h.id}>
                  <TableCell>
                    <time dateTime={h.at}>{formatDateTime(h.at)}</time>
                  </TableCell>
                  <TableCell>{purposeLabel(h.purpose)}</TableCell>
                  <TableCell className={h.granted ? 'text-brand-text' : 'text-muted-foreground'}>
                    {h.granted ? 'Granted' : 'Withdrawn'}
                  </TableCell>
                  <TableCell>{h.policyVersion}</TableCell>
                  <TableCell>{h.source === 'WEB' ? 'This portal' : h.source}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </CardContent>
    </Card>
  )
}

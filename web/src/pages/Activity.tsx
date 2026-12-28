import { useActivity } from '@/api/queries'
import { ErrorCard, LoadingRows } from '@/components/QueryState'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { formatDateTime } from '@/lib/format'
import { actionLabel, byLabel } from '@/lib/labels'

export function Activity() {
  const activity = useActivity()

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold">Activity</h1>
        <p className="text-muted-foreground">
          Sign-ins, consent changes, requests and anything an administrator did with your data. IP addresses are
          shortened before they are stored.
        </p>
      </div>
      {activity.isPending ? (
        <LoadingRows rows={6} label="Loading activity" />
      ) : activity.error ? (
        <ErrorCard error={activity.error} onRetry={() => activity.refetch()} />
      ) : (
        <Card>
          <CardHeader>
            <CardTitle>Your audit log</CardTitle>
            <CardDescription>Append-only: entries cannot be edited, newest first.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>When</TableHead>
                  <TableHead>What</TableHead>
                  <TableHead>By</TableHead>
                  <TableHead>IP (shortened)</TableHead>
                  <TableHead>Result</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {activity.data.pages.flat().map((e, i) => (
                  <TableRow key={`${e.at}-${i}`}>
                    <TableCell>
                      <time dateTime={e.at}>{formatDateTime(e.at)}</time>
                    </TableCell>
                    <TableCell>{actionLabel(e.action)}</TableCell>
                    <TableCell>{byLabel(e.by)}</TableCell>
                    <TableCell className="font-mono text-xs">{e.ipTrunc ?? '—'}</TableCell>
                    <TableCell>
                      {e.result === 'SUCCESS' ? (
                        <Badge className="bg-primary/15 text-brand-text">OK</Badge>
                      ) : (
                        <Badge variant="destructive">{e.result === 'DENIED' ? 'Denied' : 'Failed'}</Badge>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            {activity.hasNextPage && (
              <Button variant="outline" onClick={() => activity.fetchNextPage()} disabled={activity.isFetchingNextPage}>
                {activity.isFetchingNextPage ? 'Loading…' : 'Load more'}
              </Button>
            )}
          </CardContent>
        </Card>
      )}
    </div>
  )
}

import { Card, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'

export function ComingSoon({ title }: { title: string }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>{title}</CardTitle>
        <CardDescription>This page is being built.</CardDescription>
      </CardHeader>
    </Card>
  )
}

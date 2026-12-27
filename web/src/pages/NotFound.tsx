import { Link } from 'react-router'
import { Button } from '@/components/ui/button'
import { Logo } from '@/components/Logo'

export function NotFound() {
  return (
    <main className="flex min-h-svh flex-col items-center justify-center gap-6 px-6 text-center">
      <Logo size={96} className="opacity-70" />
      <h1 className="text-3xl font-semibold">Page not found</h1>
      <Button asChild variant="outline">
        <Link to="/">Back to start</Link>
      </Button>
    </main>
  )
}

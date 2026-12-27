import { FileDown, KeyRound, ListChecks, Trash2 } from 'lucide-react'
import { Navigate, useSearchParams } from 'react-router'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Logo } from '@/components/Logo'
import { useAuth } from '@/auth/useAuth'

const ERRORS: Record<string, string> = {
  login_failed: 'Sign-in with GitHub did not complete. Please try again.',
  stepup_failed: 'The extra GitHub confirmation did not complete, so your request was not sent. Please try again.',
}

const FEATURES = [
  { icon: ListChecks, title: 'Your consents', text: 'Grant or withdraw each purpose at any time, with a full history.' },
  { icon: FileDown, title: 'Your data, exported', text: 'Download everything we hold about you as a ZIP of JSON (GDPR Art. 15 and 20).' },
  { icon: Trash2, title: 'Right to erasure', text: 'Ask us to delete your account. Your encryption key is destroyed, so the data is gone for good (Art. 17).' },
]

export function Landing() {
  const { state, login } = useAuth()
  const [params] = useSearchParams()
  if (state.status === 'authenticated') return <Navigate to="/dashboard" replace />
  const error = ERRORS[params.get('error') ?? '']

  return (
    <main className="mx-auto flex min-h-svh max-w-4xl flex-col items-center justify-center gap-10 px-6 py-16 text-center">
      <Logo size={220} className="animate-in fade-in zoom-in-95 duration-700" />
      <div className="space-y-4">
        <h1 className="text-4xl font-bold tracking-tight sm:text-5xl">
          Privacy<span className="text-brand-text">Vault</span>
        </h1>
        <p className="mx-auto max-w-xl text-lg text-muted-foreground">
          See and control what happens with your personal data. Every field is encrypted, every action is logged,
          and every request is answered within the GDPR's one-month deadline.
        </p>
      </div>

      {error && (
        <Alert variant="destructive" className="max-w-md text-left" role="alert">
          <AlertTitle>Something went wrong</AlertTitle>
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}

      <Button
        size="lg"
        className="shadow-glow h-12 px-8 text-base font-semibold"
        onClick={login}
        disabled={state.status === 'loading'}
      >
        <KeyRound className="size-5" aria-hidden />
        Sign in with GitHub
      </Button>

      <ul className="grid w-full gap-4 text-left sm:grid-cols-3">
        {FEATURES.map(({ icon: Icon, title, text }) => (
          <li key={title} className="rounded-xl border bg-card/70 p-5">
            <Icon className="mb-3 size-6 text-brand-text" aria-hidden />
            <h2 className="font-semibold">{title}</h2>
            <p className="mt-1 text-sm text-muted-foreground">{text}</p>
          </li>
        ))}
      </ul>
    </main>
  )
}

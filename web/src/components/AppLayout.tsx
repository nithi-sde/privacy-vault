import {
  Activity,
  LayoutDashboard,
  ListChecks,
  LogOut,
  MonitorSmartphone,
  ScrollText,
  ShieldCheck,
  UserRound,
} from 'lucide-react'
import { NavLink, Outlet, useNavigate } from 'react-router'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Logo } from '@/components/Logo'
import { useAuth } from '@/auth/useAuth'
import { cn } from '@/lib/utils'

const ROLE_LABEL = { USER: 'User', PRIVACY_ADMIN: 'Privacy admin', SUPER_ADMIN: 'Super admin' } as const

export function AppLayout() {
  const { state, logout } = useAuth()
  const navigate = useNavigate()
  if (state.status !== 'authenticated') return null
  const isAdmin = state.me.role !== 'USER'

  const nav = [
    { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
    { to: '/profile', label: 'Profile', icon: UserRound },
    { to: '/consents', label: 'Consents', icon: ListChecks },
    { to: '/requests', label: 'My requests', icon: ScrollText },
    { to: '/sessions', label: 'Sessions', icon: MonitorSmartphone },
    { to: '/activity', label: 'Activity', icon: Activity },
    ...(isAdmin ? [{ to: '/admin', label: 'Admin', icon: ShieldCheck }] : []),
  ]

  return (
    <div className="min-h-svh">
      <header className="sticky top-0 z-10 border-b bg-background/85 backdrop-blur">
        <div className="mx-auto flex max-w-6xl items-center gap-4 px-4 py-3">
          <NavLink to="/dashboard" className="flex items-center gap-2 font-semibold tracking-wide">
            <Logo size={32} />
            <span>
              Privacy<span className="text-brand-text">Vault</span>
            </span>
          </NavLink>
          <nav aria-label="Main" className="flex flex-1 flex-wrap gap-1">
            {nav.map(({ to, label, icon: Icon }) => (
              <NavLink
                key={to}
                to={to}
                className={({ isActive }) =>
                  cn(
                    'flex items-center gap-1.5 rounded-md px-3 py-1.5 text-sm text-muted-foreground transition-colors hover:text-foreground',
                    isActive && 'bg-accent text-brand-text',
                  )
                }
              >
                <Icon className="size-4" aria-hidden />
                {label}
              </NavLink>
            ))}
          </nav>
          <Badge variant="outline" className="border-primary/40 text-brand-text">
            {ROLE_LABEL[state.me.role]}
          </Badge>
          <Button
            variant="ghost"
            size="sm"
            onClick={async () => {
              await logout()
              navigate('/', { replace: true })
            }}
          >
            <LogOut className="size-4" aria-hidden />
            Sign out
          </Button>
        </div>
      </header>
      <main className="mx-auto max-w-6xl px-4 py-8">
        <Outlet />
      </main>
    </div>
  )
}

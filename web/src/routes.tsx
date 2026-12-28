import type { RouteObject } from 'react-router'
import { AppLayout } from '@/components/AppLayout'
import { ProtectedRoute } from '@/components/ProtectedRoute'
import { ComingSoon } from '@/pages/ComingSoon'
import { Activity } from '@/pages/Activity'
import { Consents } from '@/pages/Consents'
import { Dashboard } from '@/pages/Dashboard'
import { Landing } from '@/pages/Landing'
import { NotFound } from '@/pages/NotFound'
import { Profile } from '@/pages/Profile'

export const routes: RouteObject[] = [
  { path: '/', element: <Landing /> },
  {
    element: <ProtectedRoute />,
    children: [
      {
        element: <AppLayout />,
        children: [
          { path: '/dashboard', element: <Dashboard /> },
          { path: '/profile', element: <Profile /> },
          { path: '/consents', element: <Consents /> },
          { path: '/requests', element: <ComingSoon title="My requests" /> },
          { path: '/sessions', element: <ComingSoon title="Sessions" /> },
          { path: '/activity', element: <Activity /> },
          { path: '/admin', element: <ComingSoon title="Admin" /> },
        ],
      },
    ],
  },
  { path: '*', element: <NotFound /> },
]

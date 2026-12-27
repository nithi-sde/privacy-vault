import type { RouteObject } from 'react-router'
import { AppLayout } from '@/components/AppLayout'
import { ProtectedRoute } from '@/components/ProtectedRoute'
import { ComingSoon } from '@/pages/ComingSoon'
import { Dashboard } from '@/pages/Dashboard'
import { Landing } from '@/pages/Landing'
import { NotFound } from '@/pages/NotFound'

export const routes: RouteObject[] = [
  { path: '/', element: <Landing /> },
  {
    element: <ProtectedRoute />,
    children: [
      {
        element: <AppLayout />,
        children: [
          { path: '/dashboard', element: <Dashboard /> },
          { path: '/consents', element: <ComingSoon title="Consents" /> },
          { path: '/requests', element: <ComingSoon title="My requests" /> },
          { path: '/sessions', element: <ComingSoon title="Sessions" /> },
          { path: '/admin', element: <ComingSoon title="Admin" /> },
        ],
      },
    ],
  },
  { path: '*', element: <NotFound /> },
]

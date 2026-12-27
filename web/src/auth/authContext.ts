import { createContext } from 'react'

export type Role = 'USER' | 'PRIVACY_ADMIN' | 'SUPER_ADMIN'
export interface Me {
  id: string
  role: Role
}
export type AuthState =
  | { status: 'loading' }
  | { status: 'anonymous' }
  | { status: 'authenticated'; me: Me }

export interface AuthContextValue {
  state: AuthState
  login: () => void
  logout: () => Promise<void>
}

export const AuthContext = createContext<AuthContextValue | null>(null)

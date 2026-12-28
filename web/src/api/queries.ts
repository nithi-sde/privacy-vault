import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { apiFetch } from './client'
import type {
  ActivityEntry,
  ConsentHistoryEntry,
  ConsentPurpose,
  ConsentState,
  DsarRequest,
  Profile,
  SessionEntry,
} from './types'

export const keys = {
  profile: ['profile'] as const,
  purposes: ['consent-purposes'] as const,
  consents: ['consents'] as const,
  consentHistory: ['consents', 'history'] as const,
  activity: ['activity'] as const,
  requests: ['dsar'] as const,
  sessions: ['sessions'] as const,
}

export const ACTIVITY_PAGE_SIZE = 50

export const useProfile = () => useQuery({ queryKey: keys.profile, queryFn: () => apiFetch<Profile>('/api/v1/profile') })

export const usePurposes = () =>
  useQuery({ queryKey: keys.purposes, queryFn: () => apiFetch<ConsentPurpose[]>('/api/v1/consent-purposes') })

export const useConsents = () =>
  useQuery({ queryKey: keys.consents, queryFn: () => apiFetch<ConsentState[]>('/api/v1/consents') })

export const useConsentHistory = () =>
  useQuery({
    queryKey: keys.consentHistory,
    queryFn: () => apiFetch<ConsentHistoryEntry[]>('/api/v1/consents/history'),
    // newest first, whatever order the API uses
    select: (entries) => [...entries].sort((a, b) => b.at.localeCompare(a.at)),
  })

export const useMyRequests = () =>
  useQuery({ queryKey: keys.requests, queryFn: () => apiFetch<DsarRequest[]>('/api/v1/dsar') })

export const useSessions = () =>
  useQuery({ queryKey: keys.sessions, queryFn: () => apiFetch<SessionEntry[]>('/api/v1/sessions') })

export const useActivity = () =>
  useInfiniteQuery({
    queryKey: keys.activity,
    initialPageParam: 0,
    queryFn: ({ pageParam }) =>
      apiFetch<ActivityEntry[]>(`/api/v1/activity?page=${pageParam}&size=${ACTIVITY_PAGE_SIZE}`),
    getNextPageParam: (last, _all, lastParam) => (last.length === ACTIVITY_PAGE_SIZE ? lastParam + 1 : undefined),
  })

/**
 * Grant or withdraw one purpose (FR-4.2): the same call either way. The switch flips immediately (optimistic)
 * and rolls back if the API refuses; afterwards state, history and activity are refetched.
 */
export function useChangeConsent() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ purpose, granted }: { purpose: string; granted: boolean }) =>
      apiFetch<ConsentHistoryEntry>(`/api/v1/consents/${encodeURIComponent(purpose)}`, {
        method: 'POST',
        body: JSON.stringify({ granted }),
      }),
    onMutate: async ({ purpose, granted }) => {
      await qc.cancelQueries({ queryKey: keys.consents, exact: true })
      const previous = qc.getQueryData<ConsentState[]>(keys.consents)
      qc.setQueryData<ConsentState[]>(keys.consents, (list) =>
        list?.map((c) => (c.purpose === purpose ? { ...c, granted } : c)),
      )
      return { previous }
    },
    onError: (_err, _vars, ctx) => {
      if (ctx?.previous) qc.setQueryData(keys.consents, ctx.previous)
    },
    onSettled: () =>
      Promise.all([
        qc.invalidateQueries({ queryKey: keys.consents }),
        qc.invalidateQueries({ queryKey: keys.activity }),
      ]),
  })
}

import { useQuery } from '@tanstack/react-query'
import { api } from '../api/client'

// The server says which edition it is (GET /api/v1/edition). Hub-synced
// installs show a first-sync notice and their own label.
export function useEdition() {
  const q = useQuery({ queryKey: ['edition'], queryFn: api.edition, staleTime: Infinity, retry: 1 })
  return { edition: q.data?.edition, isFree: q.data?.edition === 'free', version: q.data?.version, loaded: q.isSuccess }
}

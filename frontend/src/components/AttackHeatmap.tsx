import { useQuery } from '@tanstack/react-query'
import { useMemo } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import { useAttackDomain } from '../lib/attack'
import type { AttackTechnique } from '../api/types'
import { Card, Spinner } from '../components/ui'

// AttackHeatmap renders the ATT&CK Enterprise matrix (tactics × techniques) with
// a given set of techniques highlighted — the MITRE ATT&CK Navigator view. Used
// on entity pages to show, at a glance, which parts of the matrix a group /
// software / mitigation / campaign touches. A base technique lights up when the
// entity uses it or any of its sub-techniques.

export function AttackHeatmap({ highlight, caption }: { highlight: string[]; caption?: string }) {
  const { base, domain } = useAttackDomain()
  const matrix = useQuery({ queryKey: ['attack-matrix', domain], queryFn: () => api.attackMatrix(domain) })

  const on = useMemo(() => new Set(highlight), [highlight])
  const isOn = (id: string) => on.has(id) || highlight.some((h) => h.startsWith(id + '.'))

  const byTactic = useMemo(() => {
    const m = new Map<string, AttackTechnique[]>()
    for (const t of matrix.data?.techniques ?? []) {
      if (t.is_sub) continue
      for (const tac of t.tactics) {
        if (!m.has(tac)) m.set(tac, [])
        m.get(tac)!.push(t)
      }
    }
    for (const list of m.values()) list.sort((a, b) => a.name.localeCompare(b.name))
    return m
  }, [matrix.data])

  const hitCount = useMemo(() => {
    let n = 0
    for (const t of matrix.data?.techniques ?? []) if (!t.is_sub && isOn(t.id)) n++
    return n
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [matrix.data, on])

  if (matrix.isPending) return <Card title="ATT&CK matrix"><Spinner /></Card>
  if (!matrix.data || matrix.data.tactics.length === 0) return null

  const tactics = matrix.data.tactics

  return (
    <Card title={caption ?? 'ATT&CK matrix coverage'} actions={<span className="text-xs text-zinc-500">{hitCount} techniques highlighted</span>}>
      <div className="overflow-x-auto pb-1">
        <div className="flex gap-1" style={{ minWidth: 'max-content' }}>
          {tactics.map((tac) => {
            const techs = byTactic.get(tac.shortname) ?? []
            return (
              <div key={tac.id} className="w-36 shrink-0">
                <Link to={`${base}/tactics/${tac.id}`} className="block truncate px-1 pb-1 text-[10px] font-semibold tracking-wide text-zinc-500 uppercase hover:text-zinc-300" title={tac.name}>{tac.name}</Link>
                <div className="space-y-px">
                  {techs.map((t) => {
                    const hot = isOn(t.id)
                    return (
                      <Link
                        key={t.id}
                        to={`${base}/techniques/${t.id}`}
                        title={`${t.id} ${t.name}`}
                        className={`block truncate rounded-sm px-1 py-0.5 text-[10px] leading-tight ${hot ? 'bg-cyan-500/30 text-cyan-100 ring-1 ring-cyan-400/40' : 'bg-zinc-900 text-zinc-600 hover:bg-zinc-800'}`}
                      >
                        {t.name}
                      </Link>
                    )
                  })}
                </div>
              </div>
            )
          })}
        </div>
      </div>
    </Card>
  )
}

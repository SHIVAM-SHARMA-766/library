import { useQuery } from '@tanstack/react-query'
import { ArrowRight, Grid3x3, LayoutGrid } from 'lucide-react'
import { useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { api } from '../api/client'
import type { AttackTechnique } from '../api/types'
import { AttackShell, Empty, ErrorPanel, FilterSelect, IconTile, Loading, StatCard, Toolbar } from '../components/AttackKit'
import { ENTITY, TONE, tacticMeta, useAttackDomain } from '../lib/attack'

// AttackTacticsPage lists a matrix's tactics (<base>/tactics) as cards in
// kill-chain order, with a full tactic × technique matrix as the second view.

type Sort = '' | 'name' | 'count'

export function AttackTacticsPage() {
  const { base, domain, label } = useAttackDomain()
  const matrix = useQuery({ queryKey: ['attack-matrix', domain], queryFn: () => api.attackMatrix(domain) })
  const [params, setParams] = useSearchParams()
  const view = params.get('view') === 'matrix' ? 'matrix' : 'cards'
  const [q, setQ] = useState('')
  const [sort, setSort] = useState<Sort>('')

  const byTactic = useMemo(() => {
    const m = new Map<string, AttackTechnique[]>()
    for (const t of matrix.data?.techniques ?? []) {
      if (t.is_sub) continue
      for (const s of t.tactics) {
        if (!m.has(s)) m.set(s, [])
        m.get(s)!.push(t)
      }
    }
    for (const l of m.values()) l.sort((a, b) => a.name.localeCompare(b.name))
    return m
  }, [matrix.data])

  const tactics = useMemo(() => {
    const s = q.trim().toLowerCase()
    const list = (matrix.data?.tactics ?? []).filter((t) => !s || t.name.toLowerCase().includes(s) || t.id.toLowerCase().includes(s))
    if (sort === 'name') return [...list].sort((a, b) => a.name.localeCompare(b.name))
    if (sort === 'count') return [...list].sort((a, b) => (byTactic.get(b.shortname)?.length ?? 0) - (byTactic.get(a.shortname)?.length ?? 0))
    return list
  }, [matrix.data, q, sort, byTactic])

  const baseCount = (matrix.data?.techniques ?? []).filter((t) => !t.is_sub).length
  const setView = (v: string) => setParams(v === 'matrix' ? { view: 'matrix' } : {}, { replace: true })

  return (
    <AttackShell title="MITRE ATT&CK — Tactics" subtitle="The tactics are the adversary's goals — the stages of an intrusion from reconnaissance to impact." url={`https://attack.mitre.org/tactics/${domain}/`} crumbs={[{ label: 'Tactics' }]}>
      <Toolbar query={q} onQuery={setQ} placeholder="Search tactics by name or ID…" onClear={() => { setQ(''); setSort('') }} canClear={!!q || !!sort}>
        <FilterSelect label="Sort" value={sort} onChange={(v) => setSort(v as Sort)} options={[{ value: 'name', label: 'Name (A–Z)' }, { value: 'count', label: 'Most techniques' }]} />
        <div className="ml-auto flex rounded-lg border border-zinc-800 bg-zinc-900/70 p-0.5">
          {[{ k: 'cards', label: 'Cards', icon: LayoutGrid }, { k: 'matrix', label: 'Matrix', icon: Grid3x3 }].map(({ k, label, icon: Icon }) => (
            <button key={k} type="button" onClick={() => setView(k)} aria-pressed={view === k} className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 text-sm transition-colors ${view === k ? 'bg-sky-500/15 text-sky-200' : 'text-zinc-400 hover:text-zinc-200'}`}>
              <Icon className="h-4 w-4" />{label}
            </button>
          ))}
        </div>
      </Toolbar>

      <div className="grid gap-3 sm:grid-cols-3">
        <StatCard icon={ENTITY.tactic.icon} tone="red" value={matrix.data?.tactics.length ?? '—'} label="Tactics" />
        <StatCard icon={ENTITY.technique.icon} tone="sky" value={baseCount || '—'} label="Techniques" to={`${base}/techniques`} />
        <StatCard icon={Grid3x3} tone="indigo" value={label} label="Matrix domain" />
      </div>

      {matrix.isPending ? <Loading /> : matrix.isError ? <ErrorPanel error={matrix.error} /> : tactics.length === 0 ? <Empty>No tactics match.</Empty> : view === 'cards' ? (
        <section>
          <h2 className="mb-3 flex items-center gap-2.5 text-[15px] font-semibold text-zinc-100"><span className="h-4 w-1 rounded-full bg-sky-500" />All Tactics ({tactics.length})</h2>
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-4">
            {tactics.map((t) => {
              const m = tacticMeta(t.shortname)
              const count = byTactic.get(t.shortname)?.length ?? 0
              return (
                <Link key={t.id} to={`${base}/tactics/${t.id}`} className="group relative flex items-start gap-4 overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/50 p-4 pl-5 transition-colors hover:border-zinc-700 hover:bg-zinc-900">
                  <span className={`absolute inset-y-0 left-0 w-1 ${TONE[m.tone].bar}`} />
                  <IconTile icon={m.icon} tone={m.tone} size="lg" />
                  <div className="min-w-0 flex-1">
                    <div className="leading-snug font-semibold text-zinc-100 group-hover:text-white">{t.name}</div>
                    <span className="mt-1 inline-block rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-[11px] text-zinc-300">{t.id}</span>
                    <div className="mt-1 text-sm font-medium text-sky-400">{count} techniques</div>
                    <div className="text-sm text-zinc-400">{m.blurb}</div>
                  </div>
                  <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-zinc-700 text-zinc-400 transition-colors group-hover:border-sky-500/50 group-hover:text-sky-300"><ArrowRight className="h-4 w-4" /></span>
                </Link>
              )
            })}
          </div>
        </section>
      ) : (
        <div className="overflow-x-auto rounded-xl border border-zinc-800 bg-zinc-900/30 p-3">
          <div className="flex gap-2" style={{ minWidth: 'max-content' }}>
            {tactics.map((t) => {
              const m = tacticMeta(t.shortname)
              const techs = byTactic.get(t.shortname) ?? []
              const Icon = m.icon
              return (
                <div key={t.id} className="w-48 shrink-0">
                  <Link to={`${base}/tactics/${t.id}`} className={`relative mb-1.5 block overflow-hidden rounded-lg bg-zinc-900 px-3 py-2 ring-1 ring-zinc-800 hover:ring-zinc-700`}>
                    <span className={`absolute inset-x-0 top-0 h-0.5 ${TONE[m.tone].bar}`} />
                    <div className="flex items-center gap-1.5">
                      <Icon className={`h-3.5 w-3.5 ${TONE[m.tone].text}`} />
                      <span className="truncate text-xs font-semibold text-zinc-100">{t.name}</span>
                    </div>
                    <div className="text-[11px] text-zinc-500">{techs.length} techniques</div>
                  </Link>
                  <div className="max-h-[32rem] space-y-1 overflow-y-auto pr-0.5">
                    {techs.map((x) => (
                      <Link key={x.id} to={`${base}/techniques/${x.id}`} title={`${x.id} ${x.name}`} className="block rounded-md bg-zinc-900/60 px-2 py-1.5 text-xs leading-snug text-zinc-300 ring-1 ring-zinc-800/60 transition-colors hover:bg-zinc-800 hover:text-sky-200">
                        {x.name}
                      </Link>
                    ))}
                  </div>
                </div>
              )
            })}
          </div>
        </div>
      )}
    </AttackShell>
  )
}

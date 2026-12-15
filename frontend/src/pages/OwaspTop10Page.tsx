import { ArrowRight, Bug, Calendar, ListOrdered } from 'lucide-react'
import { Link, useSearchParams } from 'react-router'
import { AboutCard, StatCard } from '../components/AttackKit'
import { OwaspShell } from '../components/KbShells'
import { OWASP_LISTS } from '../lib/owasp'

// OwaspTop10Page shows one OWASP Top 10 list (/owasp/top10?list=web) with a
// switch across the six domains; each risk opens its own page.

export function OwaspTop10Page() {
  const [params, setParams] = useSearchParams()
  const list = OWASP_LISTS.find((l) => l.id === params.get('list')) ?? OWASP_LISTS[0]
  const cwes = new Set(list.risks.flatMap((r) => r.cwes))

  return (
    <OwaspShell title={`OWASP Top 10 — ${list.name}${list.year ? ` ${list.year}` : ''}`} subtitle="The most critical security risks developers and testers should know, by domain." url={list.url} crumbs={[{ label: 'Top 10' }, { label: list.name }]}>
      <div className="flex flex-wrap gap-2" role="tablist" aria-label="Top 10 list">
        {OWASP_LISTS.map((l) => {
          const on = l.id === list.id
          return (
            <button key={l.id} type="button" role="tab" aria-selected={on} onClick={() => setParams(l.id === 'web' ? {} : { list: l.id }, { replace: true })}
              className={`rounded-lg px-4 py-2 text-left text-sm transition-colors ${on ? 'bg-sky-500/15 text-white ring-1 ring-sky-400/50' : 'bg-zinc-900/60 text-zinc-400 ring-1 ring-zinc-800 hover:text-zinc-200'}`}>
              <span className="font-medium">{l.name}</span>{l.year && <span className="ml-1.5 text-xs opacity-70">{l.year}</span>}
            </button>
          )
        })}
      </div>

      <div className="grid gap-3 lg:grid-cols-[1fr_1fr_1fr_2fr]">
        <StatCard icon={ListOrdered} tone="rose" value={list.risks.length} label="Risks" />
        <StatCard icon={Bug} tone="sky" value={cwes.size} label="Mapped CWE weaknesses" />
        <StatCard icon={Calendar} tone="violet" value={list.year || '—'} label="Edition" />
        <AboutCard title={`About the ${list.name} list`} href={list.url}>{list.blurb}</AboutCard>
      </div>

      <div className="grid gap-3 lg:grid-cols-2">
        {list.risks.map((r, i) => (
          <Link key={r.slug} to={`/owasp/${list.id}/${r.slug}`} className="group relative flex items-start gap-4 overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/50 p-4 pl-5 transition-colors hover:border-zinc-700 hover:bg-zinc-900">
            <span className="absolute inset-y-0 left-0 w-1 bg-rose-500" style={{ opacity: 1 - i * 0.07 }} />
            <span className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl bg-rose-500/10 font-mono text-lg font-bold text-rose-300 ring-1 ring-rose-500/25">{i + 1}</span>
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-semibold text-zinc-100 group-hover:text-white">{r.name}</span>
                <span className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-[11px] text-zinc-400">{r.code}</span>
              </div>
              <p className="mt-1 text-sm text-zinc-400">{r.summary}</p>
              {r.cwes.length > 0 && <p className="mt-1.5 text-xs text-sky-400">{r.cwes.length} mapped CWE{r.cwes.length === 1 ? '' : 's'}</p>}
            </div>
            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-zinc-700 text-zinc-400 transition-colors group-hover:border-sky-500/50 group-hover:text-sky-300"><ArrowRight className="h-4 w-4" /></span>
          </Link>
        ))}
      </div>
    </OwaspShell>
  )
}

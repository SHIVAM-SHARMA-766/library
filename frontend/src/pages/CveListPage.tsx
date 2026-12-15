import { keepPreviousData, useQueries, useQuery } from '@tanstack/react-query'
import { AlertTriangle, Database, Filter, Flame, Info, ListFilter, Lock, Search, SlidersHorizontal, TrendingUp } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { useSearchParams } from 'react-router'
import { api } from '../api/client'
import { ErrorPanel, Loading } from '../components/AttackKit'
import { CveTable, type SortKey } from '../components/CveTable'
import { CveShell } from '../components/KbShells'
import { QueryBar } from '../components/QueryBar'
import { TONE } from '../lib/attack'
import type { Tone } from '../lib/attack'
import { fmtNumber } from '../lib/format'
import { useOrigin } from '../lib/origin'
import { parseQuery } from '../lib/query'
import { severityFill } from '../lib/severity'

const PAGE_SIZES = [50, 100, 250]
const DEFAULT_PAGE_SIZE = 50

export const VIEWS = [
  { key: 'all', label: 'All CVEs', sub: 'Published', query: '', sort: null, hint: 'Every published CVE in the CVE List, newest first. Rejected IDs: is:rejected.' },
  { key: 'kev', label: 'Known exploited', sub: 'CISA KEV', query: 'is:kev', sort: 'kev_added', hint: 'In the CISA Known Exploited Vulnerabilities catalog: attackers are using these now.' },
  { key: 'likely', label: 'Likely exploited', sub: 'EPSS > 10%', query: 'epss:>10 -is:kev', sort: 'epss', hint: 'Not yet in KEV but EPSS above 10%: likely to see exploitation in the next 30 days.' },
  { key: 'ransomware', label: 'Ransomware', sub: 'Campaigns', query: 'is:kev has:ransomware', sort: 'kev_added', hint: 'KEV entries CISA links to ransomware campaigns.' },
  { key: 'critical', label: 'Critical · 7d', sub: 'Recent high-risk', query: 'severity:critical age:<7', sort: null, hint: 'Critical CVEs published in the last week.' },
] as const

const VIEW_STYLE: Record<string, { icon: LucideIcon; tone: Tone }> = {
  all: { icon: Database, tone: 'amber' },
  kev: { icon: AlertTriangle, tone: 'red' },
  likely: { icon: TrendingUp, tone: 'orange' },
  ransomware: { icon: Lock, tone: 'rose' },
  critical: { icon: Flame, tone: 'fuchsia' },
}

export function CveListPage() {
  const [params, setParams] = useSearchParams()
  useOrigin('CVE explorer')
  const query = params.get('query') ?? ''
  const parsed = parseQuery(query)
  const view = VIEWS.find((v) => v.query === query)

  // One facet count per view, so each card shows how many CVEs it holds.
  const counts = useQueries({
    queries: VIEWS.map((v) => ({ queryKey: ['cve-facets', parseQuery(v.query).api.toString()], queryFn: () => api.cveFacets(parseQuery(v.query).api), staleTime: 5 * 60_000 })),
  })

  const pickView = (v: (typeof VIEWS)[number]) => {
    const next = new URLSearchParams()
    if (v.query) next.set('query', v.query)
    if (v.sort) next.set('sort', v.sort)
    const size = params.get('page_size')
    if (size) next.set('page_size', size)
    setParams(next)
  }

  const submit = (q: string) => {
    const next = new URLSearchParams(params)
    if (q) next.set('query', q)
    else next.delete('query')
    next.delete('page')
    setParams(next)
  }

  return (
    <CveShell title="CVE Explorer" subtitle="Search every CVE in the CVE List — enriched with NVD, CISA KEV, EPSS, public exploits, and mapped to the weaknesses and techniques behind them.">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 2xl:grid-cols-5" role="tablist" aria-label="Saved views">
        {VIEWS.map((v, i) => {
          const s = VIEW_STYLE[v.key]
          const Icon = s.icon
          const on = view?.key === v.key
          const n = counts[i].data?.total
          return (
            <button
              key={v.key}
              role="tab"
              aria-selected={on}
              onClick={() => pickView(v)}
              title={v.hint}
              className={`group relative flex items-center gap-3.5 overflow-hidden rounded-xl border p-4 text-left transition-colors ${on ? `border-transparent ring-2 ${TONE[s.tone].tile}` : 'border-zinc-800 bg-zinc-900/50 hover:border-zinc-700 hover:bg-zinc-900'}`}
            >
              <span className={`absolute inset-x-0 top-0 h-0.5 ${TONE[s.tone].bar} ${on ? '' : 'opacity-40'}`} />
              <span className={`flex h-11 w-11 shrink-0 items-center justify-center rounded-xl ring-1 ${TONE[s.tone].tile}`}><Icon className={`h-5 w-5 ${TONE[s.tone].text}`} /></span>
              <span className="min-w-0">
                <span className="block text-2xl leading-tight font-bold tracking-tight text-white tabular-nums">{n === undefined ? '—' : fmtNumber(n)}</span>
                <span className={`block truncate text-sm font-medium ${on ? 'text-white' : 'text-zinc-300'}`}>{v.label}</span>
                <span className="block truncate text-[11px] text-zinc-500">{v.sub}</span>
              </span>
            </button>
          )
        })}
      </div>

      <section className="rounded-xl border border-zinc-800 bg-zinc-900/40">
        <div className="flex flex-wrap items-center gap-2.5 border-b border-zinc-800/70 px-5 py-3.5">
          <Search className="h-[18px] w-[18px] text-amber-400" />
          <h2 className="text-[15px] font-semibold text-zinc-100">Search</h2>
          {view ? (
            <span className="ml-auto flex items-center gap-1.5 text-xs text-zinc-500"><Info className="h-3.5 w-3.5" />{view.hint}</span>
          ) : (
            <span className="ml-auto inline-flex items-center gap-1.5 rounded-full bg-amber-500/10 px-2.5 py-0.5 text-xs font-medium text-amber-200 ring-1 ring-amber-500/30"><SlidersHorizontal className="h-3 w-3" />Custom search</span>
          )}
        </div>
        <div className="p-5">
          <QueryBar value={query} onSubmit={submit} errors={parsed.errors} />
        </div>
      </section>

      <CveFacetBar filters={parsed.api} />
      <CveResults filters={parsed.api} view={params} onView={setParams} defaultSort={parsed.text ? 'relevance' : 'published'} />
    </CveShell>
  )
}

export function CveResults({ filters, view, onView, defaultSort = 'published', title }: {
  filters: URLSearchParams
  view: URLSearchParams
  onView: (next: URLSearchParams) => void
  defaultSort?: string
  title?: string
}) {
  const page = Math.max(1, Number(view.get('page') ?? '1') || 1)
  const pageSize = PAGE_SIZES.includes(Number(view.get('page_size'))) ? Number(view.get('page_size')) : DEFAULT_PAGE_SIZE
  const sort = view.get('sort') ?? defaultSort
  const desc = view.get('order') !== 'asc'

  const apiParams = new URLSearchParams(filters)
  apiParams.set('sort', sort)
  if (!desc) apiParams.set('order', 'asc')
  apiParams.set('page', String(page))
  apiParams.set('page_size', String(pageSize))

  const result = useQuery({
    queryKey: ['cves', apiParams.toString()],
    queryFn: () => api.listCves(apiParams),
    placeholderData: keepPreviousData,
  })

  const update = (changes: Record<string, string | null>, resetPage = true) => {
    const next = new URLSearchParams(view)
    for (const [k, v] of Object.entries(changes)) {
      if (v == null) next.delete(k)
      else next.set(k, v)
    }
    if (resetPage) next.delete('page')
    onView(next)
  }
  const onSort = (k: SortKey) =>
    k === sort ? update({ order: desc ? 'asc' : null }) : update({ sort: k, order: null })
  const goto = (p: number) => {
    update({ page: p > 1 ? String(p) : null }, false)
    window.scrollTo({ top: 0 })
  }

  const total = result.data?.total ?? 0
  const lastPage = Math.max(1, Math.min(Math.ceil(total / pageSize), Math.floor(10000 / pageSize) + 1))

  return (
    <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
      <div className="flex flex-wrap items-center gap-3 border-b border-zinc-800/70 px-5 py-3.5">
        <ListFilter className="h-[18px] w-[18px] text-amber-400" />
        <h2 className="text-[15px] font-semibold text-zinc-100">{title ?? 'Results'}</h2>
        {result.data && (
          <span className="text-sm text-zinc-400">
            <span className="font-semibold text-zinc-200 tabular-nums">{fmtNumber(total)}</span> CVE{total === 1 ? '' : 's'}
            <span className="mx-1.5 text-zinc-700">·</span>page <span className="tabular-nums">{fmtNumber(page)}</span> of <span className="tabular-nums">{fmtNumber(lastPage)}</span>
          </span>
        )}
        <div className="ml-auto flex items-center gap-2">
          <span className="text-xs text-zinc-500">Rows</span>
          <div className="flex rounded-lg border border-zinc-800 bg-zinc-950/60 p-0.5">
            {PAGE_SIZES.map((n) => (
              <button
                key={n}
                onClick={() => update({ page_size: n === DEFAULT_PAGE_SIZE ? null : String(n) })}
                className={`rounded-md px-2.5 py-1 text-xs tabular-nums transition-colors ${n === pageSize ? 'bg-amber-500/15 text-amber-200 ring-1 ring-amber-400/40' : 'text-zinc-400 hover:text-zinc-200'}`}
              >
                {n}
              </button>
            ))}
          </div>
        </div>
      </div>

      {result.isPending ? <div className="p-5"><Loading /></div> : result.isError ? <div className="p-5"><ErrorPanel error={result.error} /></div> : (
        <div className={result.isPlaceholderData ? 'opacity-60 transition-opacity' : 'transition-opacity'}>
          <div className="max-md:px-4 max-md:py-2"><CveTable items={result.data.items} sort={{ sort, desc, onSort }} /></div>
          {lastPage > 1 && <Pager page={page} lastPage={lastPage} onPage={goto} />}
        </div>
      )}
    </section>
  )
}

function pageWindow(page: number, last: number): (number | '...')[] {
  const pages = new Set([1, last, page - 2, page - 1, page, page + 1, page + 2])
  const sorted = [...pages].filter((p) => p >= 1 && p <= last).sort((a, b) => a - b)
  const out: (number | '...')[] = []
  sorted.forEach((p, i) => {
    if (i > 0 && p - sorted[i - 1] > 1) out.push('...')
    out.push(p)
  })
  return out
}

function Pager({ page, lastPage, onPage }: { page: number; lastPage: number; onPage: (p: number) => void }) {
  const btn = 'flex h-8 min-w-8 items-center justify-center rounded-lg border px-2.5 text-xs tabular-nums transition-colors'
  return (
    <nav className="flex flex-wrap items-center justify-center gap-1.5 border-t border-zinc-800/70 px-4 py-3" aria-label="Pagination">
      <button className={`${btn} border-zinc-800 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200 disabled:opacity-30`} disabled={page <= 1} onClick={() => onPage(page - 1)}>Previous</button>
      {pageWindow(page, lastPage).map((p, i) =>
        p === '...' ? <span key={`gap-${i}`} className="px-1 text-xs text-zinc-600">…</span> : (
          <button key={p} onClick={() => onPage(p)} aria-current={p === page ? 'page' : undefined}
            className={`${btn} ${p === page ? 'border-amber-500 bg-amber-500 font-semibold text-zinc-950' : 'border-zinc-800 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200'}`}>
            {p.toLocaleString()}
          </button>
        ),
      )}
      <button className={`${btn} border-zinc-800 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200 disabled:opacity-30`} disabled={page >= lastPage} onClick={() => onPage(page + 1)}>Next</button>
    </nav>
  )
}

const SEVERITY_SEGMENTS: { key: string; label: string; fill: string }[] = [
  { key: 'CRITICAL', label: 'Critical', fill: severityFill.CRITICAL },
  { key: 'HIGH', label: 'High', fill: severityFill.HIGH },
  { key: 'MEDIUM', label: 'Medium', fill: severityFill.MEDIUM },
  { key: 'LOW', label: 'Low', fill: severityFill.LOW },
  { key: 'OTHER', label: 'Unscored', fill: 'var(--sev-other)' },
]

// CveFacetBar: how the current results split by severity, and how many are
// known exploited.
function CveFacetBar({ filters }: { filters: URLSearchParams }) {
  const key = filters.toString()
  const q = useQuery({ queryKey: ['cve-facets', key], queryFn: () => api.cveFacets(filters), placeholderData: keepPreviousData, staleTime: 60_000 })
  const f = q.data
  if (q.isError) return null
  const total = f?.total ?? 0
  const segments = f ? SEVERITY_SEGMENTS.map((s) => ({ ...s, n: f.severity[s.key] ?? 0 })) : []
  const kev = f?.kev ?? 0

  return (
    <section className={`grid overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40 lg:grid-cols-[minmax(0,1fr)_16rem] ${q.isPlaceholderData ? 'opacity-60' : ''}`}>
      <div className="p-5">
        <div className="flex items-center gap-2.5">
          <Filter className="h-[18px] w-[18px] text-amber-400" />
          <h2 className="text-[15px] font-semibold text-zinc-100">Matching CVEs</h2>
          <span className="ml-auto font-mono text-2xl font-bold tracking-tight text-white tabular-nums">{f ? fmtNumber(total) : '—'}</span>
        </div>
        {total > 0 ? (
          <>
            <div className="mt-4 flex h-3 gap-0.5 overflow-hidden rounded-full bg-zinc-800/60">
              {segments.filter((s) => s.n > 0).map((s) => <div key={s.key} className="h-full transition-all duration-300" style={{ width: `${(s.n / total) * 100}%`, background: s.fill }} title={`${s.label}: ${fmtNumber(s.n)}`} />)}
            </div>
            <div className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-5">
              {segments.map((s) => (
                <div key={s.key} className="rounded-lg bg-zinc-950/40 px-3 py-2 ring-1 ring-zinc-800">
                  <div className="flex items-center gap-1.5 text-xs text-zinc-500"><span className="h-2 w-2 rounded-sm" style={{ background: s.fill }} />{s.label}</div>
                  <div className="text-lg font-semibold text-zinc-100 tabular-nums">{fmtNumber(s.n)}</div>
                  <div className="text-[11px] text-zinc-500 tabular-nums">{total ? `${((s.n / total) * 100).toFixed(1)}%` : ''}</div>
                </div>
              ))}
            </div>
          </>
        ) : <p className="mt-3 text-sm text-zinc-500">{q.isPending ? 'Summarising…' : 'No CVEs match this query.'}</p>}
      </div>
      <div className="flex flex-col justify-center gap-1 border-t border-zinc-800 bg-red-500/[0.05] p-5 lg:border-t-0 lg:border-l">
        <div className="flex items-center gap-2 text-xs font-semibold tracking-wider text-red-300/80 uppercase"><AlertTriangle className="h-4 w-4" />Known exploited</div>
        <div className="font-mono text-3xl font-bold text-red-300 tabular-nums">{f ? fmtNumber(kev) : '—'}</div>
        <div className="text-xs text-red-300/60">{total && kev ? `${((kev / total) * 100).toFixed(1)}% of these are in CISA KEV` : 'in CISA KEV'}</div>
      </div>
    </section>
  )
}

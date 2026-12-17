import { useQuery } from '@tanstack/react-query'
import { BookOpen, Bug, ExternalLink, Layers, Lock, Newspaper, Radar, RefreshCw, Rss, ScrollText, ShieldCheck } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { api } from '../api/client'
import type { FeedInfo } from '../api/types'
import { ErrorPanel, Loading, MitreShell } from '../components/AttackKit'
import type { NavItem } from '../components/AttackKit'
import { SourceMark } from '../components/NewsKit'
import { health, SOURCE_META, SourcesPanel, useSources } from '../components/SourcesPanel'
import type { SourceGroup } from '../components/SourcesPanel'
import { SOURCES as IOC_FEEDS } from '../components/ThreatKit'
import { TONE } from '../lib/attack'
import type { Tone } from '../lib/attack'
import { useAuth } from '../lib/auth'
import { fmtNumber, relativeTime } from '../lib/format'

// SyncPage (/sync) is the one place for Pahredar's data sources, split by
// the section each source feeds. ?section= picks the tab; the overview tab
// shows every section's health at a glance.

// optional hides a section on installs that have none of its sources.
export const SECTIONS: { key: string; label: string; icon: LucideIcon; groups: SourceGroup[]; intro: string; optional?: boolean }[] = [
  { key: 'cve', label: 'CVE & exploits', icon: Bug, groups: ['cve', 'exploits', 'derived'], intro: 'CVE records, scores, exploitation status, package advisories and public exploits — what the CVE explorer, vendor and product pages are built from.' },
  { key: 'detection', label: 'Detection', icon: ShieldCheck, groups: ['detection'], intro: 'Rule and check repositories behind the Detection tab on every CVE.' },
  { key: 'threat', label: 'Threat intel', icon: Radar, groups: ['threat'], intro: 'The abuse.ch feeds behind the threat-intelligence indicators.' },
  { key: 'news', label: 'News & advisories', icon: Newspaper, groups: ['feeds'], intro: 'All news, research, vendor and government feeds are read in one sync, hourly; articles are tagged and mapped after each run.' },
  { key: 'library', label: 'Knowledge base', icon: BookOpen, groups: ['kb'], intro: 'ATT&CK, CWE, CAPEC, D3FEND, CAR and the mappings between them.' },
  { key: 'standards', label: 'Standards', icon: ScrollText, groups: ['standards'], intro: 'Frameworks, catalogues and control mappings behind Standards & compliance.' },
]

export function SyncPage() {
  const { isAuthenticated, openLogin } = useAuth()
  const [params] = useSearchParams()
  const key = params.get('section') ?? ''
  const sections = useSections()
  const section = sections.find((s) => s.key === key)
  const nav: NavItem[] = [
    { to: '/sync', label: 'Overview', icon: Layers, active: !section },
    ...sections.map((s) => ({ to: `/sync?section=${s.key}`, label: s.label, icon: s.icon, active: section?.key === s.key })),
  ]
  return (
    <MitreShell
      brand="command"
      art="bars"
      mark={<span className="flex h-14 w-14 items-center justify-center rounded-2xl bg-cyan-500/10 ring-1 ring-cyan-500/30 sm:h-16 sm:w-16"><RefreshCw className="h-8 w-8 text-cyan-400" /></span>}
      title={section ? `${section.label} sources` : 'Data sync'}
      subtitle={section?.intro ?? 'Where the data comes from, grouped by the section each source feeds — what each one adds, how fresh it is, and what goes stale if it stops.'}
      nav={isAuthenticated ? nav : undefined}
      root={{ label: 'Data sync', to: '/sync' }}
      crumbs={section ? [{ label: section.label }] : undefined}
    >
      {!isAuthenticated ? (
        <section className="flex flex-col items-center gap-3 rounded-xl border border-zinc-800 bg-zinc-900/40 px-6 py-14 text-center">
          <Lock className="h-7 w-7 text-sky-400" />
          <h2 className="text-lg font-semibold text-white">Sign in to see data sources</h2>
          <p className="max-w-md text-sm text-zinc-400">Source health, sync history and feed activity are available to signed-in users.</p>
          <button onClick={openLogin} className="mt-1 rounded-lg bg-sky-500/15 px-4 py-2 text-sm font-medium text-sky-100 ring-1 ring-sky-400/40 hover:bg-sky-500/25">Sign in</button>
        </section>
      ) : !section ? <Overview /> : (
        <>
          <SourcesPanel groups={section.groups} title={`${section.label} sources`} intro={section.intro} />
          {section.key === 'threat' && <IocFeeds />}
          {section.key === 'news' && (
            <>
              <FeedTable kinds={['news', 'research']} title="News & research outlets" accent="blue" />
              <FeedTable kinds={['vendor', 'government']} title="Vendor & government publishers" accent="teal" />
            </>
          )}
        </>
      )}
    </MitreShell>
  )
}

// Overview: one tile per section with its health, then every source that
// needs attention across all sections.
// useSections is SECTIONS less the ones this install does not have.
function useSections() {
  const { isAuthenticated } = useAuth()
  const q = useSources(isAuthenticated)
  const present = new Set((q.data?.sources ?? []).map((s) => SOURCE_META[s.source]?.group))
  return SECTIONS.filter((s) => s.groups.some((g) => present.has(g)))
}

function Overview() {
  const sections = useSections()
  const q = useSources()
  if (q.isPending) return <Loading />
  if (q.isError) return <ErrorPanel error={q.error} />
  return (
    <>
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
        {sections.map((sec) => {
          const list = q.data.sources.filter((s) => sec.groups.includes(SOURCE_META[s.source]?.group))
          const hs = list.map(health)
          const failing = hs.filter((h) => h === 'failing').length
          const stale = hs.filter((h) => h === 'stale').length
          const paused = hs.filter((h) => h === 'paused').length
          const ok = list.length - failing - stale - paused
          const tone: Tone = failing ? 'red' : stale ? 'amber' : 'emerald'
          const latest = list.map((s) => s.last_success_at).filter(Boolean).sort().at(-1)
          const records = list.reduce((n, s) => n + (s.records ?? 0), 0)
          return (
            <Link key={sec.key} to={`/sync?section=${sec.key}`} className="group rounded-xl border border-zinc-800 bg-zinc-900/40 p-4 transition-colors hover:border-zinc-700 hover:bg-zinc-900/70">
              <div className="flex items-center gap-3">
                <span className={`flex h-9 w-9 items-center justify-center rounded-lg ring-1 ${TONE[tone].tile}`}><sec.icon className={`h-4 w-4 ${TONE[tone].text}`} /></span>
                <div className="min-w-0 flex-1">
                  <h3 className="text-sm font-semibold text-zinc-100 group-hover:text-white">{sec.label}</h3>
                  <p className="text-[11px] text-zinc-500">{list.length} sources · {fmtNumber(records)} records</p>
                </div>
              </div>
              <div className="mt-3 flex h-1.5 overflow-hidden rounded-full bg-zinc-800">
                {[[ok, 'bg-emerald-500'], [paused, 'bg-violet-500'], [stale, 'bg-amber-500'], [failing, 'bg-red-500']].map(([n, c], i) => (n as number) > 0 && <span key={i} className={c as string} style={{ width: `${((n as number) / list.length) * 100}%` }} />)}
              </div>
              <p className="mt-2 text-[11px] text-zinc-400">
                {ok} healthy{failing ? <span className="text-red-300"> · {failing} failing</span> : ''}{stale ? <span className="text-amber-300"> · {stale} stale</span> : ''}{paused ? <span className="text-violet-300"> · {paused} paused</span> : ''}
                {latest && <span className="text-zinc-500"> · last update {relativeTime(latest)}</span>}
              </p>
            </Link>
          )
        })}
      </div>
      <SourcesPanel groups={[]} title="All sources" intro="Sources that are failing, overdue or paused, across every section. Open a section for each source’s details." attentionOnly />
    </>
  )
}

function IocFeeds() {
  const facets = useQuery({ queryKey: ['threat-facets', ''], queryFn: () => api.threatFacets(''), staleTime: 60_000 })
  return (
    <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
      <div className="flex items-center gap-2.5 border-b border-zinc-800/70 px-5 py-3.5">
        <Rss className="h-[18px] w-[18px] text-rose-400" />
        <h2 className="text-[15px] font-semibold text-zinc-100">Feeds</h2>
        <span className="text-xs text-zinc-500">indicators held per feed</span>
      </div>
      <ul className="divide-y divide-zinc-800/70">
        {Object.entries(IOC_FEEDS).map(([key, f]) => {
          const n = facets.data?.sources.find((s) => s.name === key)?.count
          return (
            <li key={key} className="flex items-center gap-4 px-5 py-3">
              <span className={`h-2 w-2 shrink-0 rounded-full ${n ? 'bg-emerald-400' : 'bg-zinc-600'}`} />
              <div className="min-w-0 flex-1">
                <a href={f.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1.5 text-sm font-medium text-zinc-100 hover:text-rose-200">{f.name}<ExternalLink className="h-3 w-3 text-zinc-600" /></a>
                <p className="text-xs text-zinc-500">{f.blurb}</p>
              </div>
              <span className="text-sm text-zinc-300 tabular-nums">{n != null ? fmtNumber(n) : '0'}</span>
            </li>
          )
        })}
      </ul>
    </section>
  )
}

// FeedTable: every feed of some kinds with how active it is — a feed whose
// newest item is weeks old has probably moved or broken.
function FeedTable({ kinds, title, accent }: { kinds: string[]; title: string; accent: Tone }) {
  const q = useQuery({ queryKey: ['feeds'], queryFn: api.feeds, staleTime: 5 * 60_000 })
  const [sort, setSort] = useState<'name' | 'articles' | 'latest'>('latest')
  if (q.isPending) return <Loading />
  if (q.isError) return <ErrorPanel error={q.error} />
  const items = q.data.items.filter((f) => kinds.includes(f.kind)).sort((a, b) =>
    sort === 'name' ? a.name.localeCompare(b.name) : sort === 'articles' ? b.articles - a.articles : (b.latest ?? '').localeCompare(a.latest ?? ''))
  const state = (f: FeedInfo): [string, Tone] => {
    if (!f.latest) return ['no items', 'zinc']
    const days = (Date.now() - new Date(f.latest).getTime()) / 86_400_000
    return days < 3 ? ['active', 'emerald'] : days < 21 ? ['quiet', 'amber'] : ['silent', 'red']
  }
  const counts = items.reduce<Record<string, number>>((m, f) => { const s = state(f)[0]; m[s] = (m[s] ?? 0) + 1; return m }, {})
  return (
    <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
      <div className="flex flex-wrap items-center gap-2.5 border-b border-zinc-800/70 px-5 py-3.5">
        <Rss className={`h-[18px] w-[18px] ${TONE[accent].text}`} />
        <h2 className="text-[15px] font-semibold text-zinc-100">{title}</h2>
        <span className="text-xs text-zinc-500">{items.length} feeds · {counts.active ?? 0} active · {counts.quiet ?? 0} quiet · {counts.silent ?? 0} silent{counts['no items'] ? ` · ${counts['no items']} with no items` : ''}</span>
        <div className="ml-auto inline-flex rounded-lg border border-zinc-800 p-0.5 text-xs">
          {(['latest', 'articles', 'name'] as const).map((k) => <button key={k} onClick={() => setSort(k)} className={`rounded-md px-2.5 py-1 ${sort === k ? `${TONE[accent].pill} ring-1` : 'text-zinc-400 hover:text-zinc-200'}`}>{k === 'latest' ? 'Newest item' : k === 'articles' ? 'Articles' : 'Name'}</button>)}
        </div>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead>
            <tr className="border-b border-zinc-800 text-[11px] tracking-wider text-zinc-500 uppercase">
              <th className="px-5 py-2.5 font-medium">Feed</th>
              <th className="px-3 py-2.5 font-medium">Status</th>
              <th className="px-3 py-2.5 text-right font-medium">Articles</th>
              <th className="hidden px-3 py-2.5 text-right font-medium sm:table-cell">Name a CVE</th>
              <th className="px-3 py-2.5 font-medium">Newest item</th>
              <th className="px-5 py-2.5" />
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-800/60">
            {items.map((f) => {
              const [label, tone] = state(f)
              const pct = f.articles ? Math.round((f.with_cve / f.articles) * 100) : 0
              return (
                <tr key={f.key} className="hover:bg-zinc-800/20">
                  <td className="px-5 py-2.5"><div className="flex items-center gap-2.5"><SourceMark name={f.name} kind={f.kind} size="sm" /><span className="text-zinc-200">{f.name}</span></div></td>
                  <td className="px-3 py-2.5"><span className={`rounded-full px-2 py-px text-[11px] font-medium ring-1 ring-inset ${TONE[tone].pill}`}>{label}</span></td>
                  <td className="px-3 py-2.5 text-right text-zinc-200 tabular-nums">{fmtNumber(f.articles)}</td>
                  <td className="hidden px-3 py-2.5 text-right text-zinc-400 tabular-nums sm:table-cell">{fmtNumber(f.with_cve)} <span className="text-zinc-600">{pct}%</span></td>
                  <td className="px-3 py-2.5 text-xs text-zinc-400">{f.latest ? relativeTime(f.latest) : '—'}</td>
                  <td className="px-5 py-2.5 text-right"><a href={f.url} target="_blank" rel="noreferrer" title="Open the feed" className="text-zinc-600 hover:text-zinc-200"><ExternalLink className="inline h-3.5 w-3.5" /></a></td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </section>
  )
}

import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { AlertTriangle, ArrowRight, Boxes, Bug, Building2, ExternalLink, Fingerprint, Landmark, Layers, PackageOpen, ScrollText, ShieldCheck, Workflow } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import { useDeferredValue, useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { api } from '../api/client'
import type { Advisory, CveBadge, FacetCount, NewsArticle, Severity } from '../api/types'
import { AboutCard, Empty, ErrorPanel, FilterSelect, Loading, MitreShell, Pager, StatCard, Toolbar } from '../components/AttackKit'
import { EntityChips, RangeTabs, SourceMark } from '../components/NewsKit'
import { SeverityBadge } from '../components/ui'
import { TONE } from '../lib/attack'
import type { Tone } from '../lib/attack'
import { fmtNumber, relativeTime, vendorPath } from '../lib/format'
import { useOrigin } from '../lib/origin'

// AdvisoriesPage (/advisories) is the bulletin board: vendor PSIRT, national
// CERT and open-source package advisories. Each advisory is mapped
// automatically to what it touches in Pahredar — CVEs (and whether they are
// exploited), vendors, threat actors, techniques and indicators.

const PAGE_SIZE = 30
const COUNTRY: Record<string, string> = {
  cisa: 'US', 'cisa-ics': 'US', certcc: 'US', 'cert-in': 'IN', jvn: 'JP', cccs: 'CA', 'cert-eu': 'EU', 'cert-fr': 'FR', 'cert-fr-alerts': 'FR',
  'ncsc-nl': 'NL', 'cert-pl': 'PL', hkcert: 'HK', 'bsi-cert-bund': 'DE', 'ncsc-uk': 'GB', 'cert-br': 'BR',
}
const SEV_RANK: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 }

type View = 'all' | 'vendor' | 'government' | 'oss'

export function AdvisoryShell({ view, crumbs, children }: { view?: View; crumbs?: { label: string; to?: string }[]; children: ReactNode }) {
  return (
    <MitreShell
      brand="advisory"
      art="shield"
      mark={<span className="flex h-14 w-14 items-center justify-center rounded-2xl bg-teal-500/10 ring-1 ring-teal-500/30 sm:h-16 sm:w-16"><ScrollText className="h-8 w-8 text-teal-400" /></span>}
      title="Security advisories"
      subtitle="Bulletins from vendor PSIRTs, national CERTs and open-source projects — each mapped automatically to the CVEs, products, threat actors and indicators it concerns."
      nav={[
        { to: '/advisories', label: 'All advisories', icon: Layers, active: view === 'all' },
        { to: '/advisories?view=vendor', label: 'Vendor PSIRTs', icon: Building2, active: view === 'vendor' },
        { to: '/advisories?view=government', label: 'Government & CERTs', icon: Landmark, active: view === 'government' },
        { to: '/advisories?view=oss', label: 'Open-source packages', icon: PackageOpen, active: view === 'oss' },
      ]}
      root={{ label: 'Advisories', to: '/advisories' }}
      crumbs={crumbs}
    >
      {children}
    </MitreShell>
  )
}

export function AdvisoriesPage() {
  const [params] = useSearchParams()
  useOrigin('Advisories')
  const view = (['vendor', 'government', 'oss'].includes(params.get('view') ?? '') ? params.get('view') : 'all') as View
  return <AdvisoryShell view={view}>{view === 'oss' ? <OssAdvisories /> : <Bulletins view={view} />}</AdvisoryShell>
}

function Bulletins({ view }: { view: View }) {
  const [params, setParams] = useSearchParams()
  const kind = view === 'all' ? 'advisories' : view
  const q = params.get('q') ?? ''
  const feed = params.get('feed') ?? ''
  const vendor = params.get('vendor') ?? ''
  const actor = params.get('actor') ?? ''
  const has = (params.get('has') ?? '') as '' | 'iocs' | 'cves' | 'kev'
  const days = params.has('days') ? Number(params.get('days')) : 30
  const page = Math.max(1, Number(params.get('page')) || 1)
  const deferredQ = useDeferredValue(q.trim())
  const filtered = !!(q || feed || vendor || actor || has)

  const set = (changes: Record<string, string>) => {
    const next = new URLSearchParams(params)
    for (const [k, v] of Object.entries(changes)) v ? next.set(k, v) : next.delete(k)
    if (!('page' in changes)) next.delete('page')
    setParams(next, { replace: true })
  }
  const toggle = (k: string, v: string) => set({ [k]: params.get(k) === v ? '' : v })

  const facets = useQuery({ queryKey: ['news-facets', kind, days], queryFn: () => api.newsFacets(kind, days || 3650), staleTime: 5 * 60_000 })
  const list = useQuery({
    queryKey: ['news', kind, feed, deferredQ, days, has, vendor, actor, page],
    queryFn: () => api.news({ kind: kind as 'vendor', feed: feed || undefined, q: deferredQ, days, has, vendor, actor, sort: 'newest', page, limit: PAGE_SIZE }),
    placeholderData: keepPreviousData,
  })
  const f = facets.data
  const vendorFeeds = (f?.feeds ?? []).filter((x) => x.kind === 'vendor')
  const govFeeds = (f?.feeds ?? []).filter((x) => x.kind === 'government')

  return (
    <>
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-[1fr_1fr_1fr_1fr_2fr]">
        <StatCard icon={ScrollText} tone="teal" value={f ? fmtNumber(f.total) : '—'} label={`Advisories · ${days ? `${days} days` : 'all stored'}`} />
        <StatCard icon={Bug} tone="amber" value={f ? fmtNumber(f.with_cves) : '—'} label="Name a CVE" />
        <StatCard icon={AlertTriangle} tone="red" value={f ? fmtNumber(f.with_kev) : '—'} label="Cover an exploited CVE" />
        {f && f.with_iocs > 0
          ? <StatCard icon={Fingerprint} tone="emerald" value={fmtNumber(f.with_iocs)} label="Carry indicators" />
          : <StatCard icon={Building2} tone="sky" value={f ? fmtNumber(f.feeds.length) : '—'} label="Publishers" />}
        <AboutCard title="Mapped automatically" icon={Workflow}>CVEs, affected vendors and products, threat actors, techniques and IOCs are pulled from each bulletin and linked to Pahredar.</AboutCard>
      </div>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_21rem]">
        <section className="min-w-0 overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
          <div className="border-b border-zinc-800/70 p-4">
            <Toolbar query={q} onQuery={(v) => set({ q: v })} placeholder="Search advisory titles and summaries…" onClear={() => setParams(view === 'all' ? {} : { view }, { replace: true })} canClear={filtered}>
              <RangeTabs tone="teal" value={days} options={[[7, '7 days'], [30, '30 days'], [60, '60 days'], [0, 'All stored']]} onChange={(v) => set({ days: v === 30 ? '' : String(v) })} />
              <FilterSelect label="Maps to" value={has} onChange={(v) => set({ has: v })} options={[{ value: 'cves', label: 'CVEs' }, { value: 'kev', label: 'Exploited CVEs' }, { value: 'iocs', label: 'Indicators' }]} />
              <FilterSelect label="Publisher" value={feed} onChange={(v) => set({ feed: v })} options={(f?.feeds ?? []).map((x) => ({ value: x.id!, label: x.name }))} />
              {vendor && <Pill label="Vendor" value={f?.vendors.find((v) => v.id === vendor)?.name ?? vendor} onClear={() => set({ vendor: '' })} />}
              {actor && <Pill label="Actor" value={f?.actors.find((a) => a.id === actor)?.name ?? actor} onClear={() => set({ actor: '' })} />}
            </Toolbar>
          </div>
          {list.isPending ? <div className="p-5"><Loading /></div> : list.isError ? <div className="p-5"><ErrorPanel error={list.error} /></div> : list.data.items.length === 0 ? <Empty>No advisories match.</Empty> : (
            <div className={list.isPlaceholderData ? 'opacity-60' : ''}>
              <ul className="divide-y divide-zinc-800/70">{list.data.items.map((a) => <Bulletin key={a.url} a={a} badges={list.data.cves} />)}</ul>
              <Pager page={page} pages={Math.max(1, Math.ceil(list.data.total / PAGE_SIZE))} size={PAGE_SIZE} total={list.data.total} noun="advisories" setPage={(n) => { set({ page: n > 1 ? String(n) : '' }); window.scrollTo({ top: 0 }) }} setSize={() => {}} />
            </div>
          )}
        </section>

        <aside className="min-w-0 space-y-4">
          {view !== 'government' && vendorFeeds.length > 0 && <PublisherList icon={Building2} tone="amber" title="Vendor PSIRTs" items={vendorFeeds} active={feed} onPick={(id) => toggle('feed', id)} />}
          {view !== 'vendor' && govFeeds.length > 0 && <PublisherList icon={Landmark} tone="teal" title="Government & CERTs" items={govFeeds} active={feed} onPick={(id) => toggle('feed', id)} country />}
          <Facet icon={Boxes} tone="sky" title="Vendors concerned" items={(f?.vendors ?? []).slice(0, 10)} active={vendor} keyOf={(x) => x.id!} onPick={(x) => toggle('vendor', x.id!)} link={(x) => vendorPath(x.id!)} />
          {(f?.actors.length ?? 0) > 0 && <Facet icon={ShieldCheck} tone="violet" title="Threat actors named" items={f!.actors} active={actor} keyOf={(x) => x.id!} onPick={(x) => toggle('actor', x.id!)} link={(x) => `/attack/groups/${x.id}`} />}
        </aside>
      </div>
    </>
  )
}

function worst(ids: string[], badges: Record<string, CveBadge>): { tone: Tone; label: string } | null {
  let best = 0
  let exploited = false
  for (const id of ids) {
    const b = badges[id]
    if (!b) continue
    exploited ||= b.exploited
    best = Math.max(best, SEV_RANK[b.severity] ?? 0)
  }
  if (exploited) return { tone: 'red', label: 'Exploited' }
  return best === 4 ? { tone: 'red', label: 'Critical' } : best === 3 ? { tone: 'orange', label: 'High' } : best === 2 ? { tone: 'amber', label: 'Medium' } : best === 1 ? { tone: 'sky', label: 'Low' } : null
}

function Bulletin({ a, badges }: { a: NewsArticle; badges: Record<string, CveBadge> }) {
  const w = worst(a.cve_ids, badges)
  const country = COUNTRY[a.feed]
  return (
    <li className="relative flex gap-4 px-5 py-4 transition-colors hover:bg-zinc-800/20">
      {w && <span className={`absolute inset-y-0 left-0 w-1 ${TONE[w.tone].bar}`} />}
      <SourceMark name={a.feed_name} kind={a.feed_kind} />
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[11px]">
          <span className="font-semibold text-zinc-300">{a.feed_name}</span>
          <span className={`rounded px-1.5 py-px font-medium ring-1 ring-inset ${a.feed_kind === 'government' ? TONE.teal.pill : TONE.amber.pill}`}>{a.feed_kind === 'government' ? 'Government' : 'Vendor'}</span>
          {country && <span className="rounded bg-zinc-800 px-1.5 py-px font-mono text-zinc-400">{country}</span>}
          <span className="text-zinc-500 tabular-nums">{relativeTime(a.published)}</span>
          {w && <span className={`ml-auto rounded-full px-2 py-px font-semibold ring-1 ring-inset ${TONE[w.tone].pill}`}>{w.label}</span>}
        </div>
        <Link to={`/advisories/${a.id}`} className="mt-1 block text-[15px] leading-snug font-semibold text-zinc-100 hover:text-teal-200">{a.title}</Link>
        {a.summary && <p className="mt-1 line-clamp-2 text-sm text-zinc-400">{a.summary}</p>}
        <div className="mt-2"><EntityChips cveIds={a.cve_ids} badges={badges} entities={a.entities} max={9} /></div>
      </div>
      <div className="flex shrink-0 flex-col items-end gap-1">
        <Link to={`/advisories/${a.id}`} title="What this maps to" className="rounded-md p-1.5 text-zinc-500 hover:bg-zinc-800 hover:text-teal-200"><ArrowRight className="h-4 w-4" /></Link>
        <a href={a.url} target="_blank" rel="noreferrer" title={`Open at ${a.feed_name}`} className="rounded-md p-1.5 text-zinc-500 hover:bg-zinc-800 hover:text-zinc-200"><ExternalLink className="h-4 w-4" /></a>
      </div>
    </li>
  )
}

function Pill({ label, value, onClear }: { label: string; value: string; onClear: () => void }) {
  return (
    <span className="inline-flex items-center gap-1.5 rounded-lg border border-teal-500/40 bg-teal-500/10 py-1.5 pr-2 pl-3 text-sm text-teal-200">
      <span className="text-teal-300/60">{label}:</span>{value}
      <button onClick={onClear} className="ml-0.5 text-teal-300/70 hover:text-white" aria-label={`Clear ${label}`}>×</button>
    </span>
  )
}

function PublisherList({ icon: Icon, tone, title, items, active, onPick, country }: { icon: LucideIcon; tone: Tone; title: string; items: (FacetCount & { kind: string })[]; active: string; onPick: (id: string) => void; country?: boolean }) {
  return (
    <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
      <div className="flex items-center gap-2 border-b border-zinc-800/70 px-4 py-3"><Icon className={`h-4 w-4 ${TONE[tone].text}`} /><h3 className="text-sm font-semibold text-zinc-100">{title}</h3><span className="ml-auto text-[11px] text-zinc-500">{items.length}</span></div>
      <ul className="max-h-80 divide-y divide-zinc-800/60 overflow-y-auto">
        {items.map((x) => (
          <li key={x.id}>
            <button onClick={() => onPick(x.id!)} className={`flex w-full items-center gap-2.5 px-4 py-2 text-left hover:bg-zinc-800/40 ${active === x.id ? 'bg-teal-500/[0.08]' : ''}`}>
              <SourceMark name={x.name} kind={x.kind} size="sm" />
              <span className="min-w-0 flex-1 truncate text-xs text-zinc-300">{x.name}</span>
              {country && COUNTRY[x.id!] && <span className="font-mono text-[10px] text-zinc-500">{COUNTRY[x.id!]}</span>}
              <span className="text-[11px] text-zinc-500 tabular-nums">{x.count}</span>
            </button>
          </li>
        ))}
      </ul>
    </section>
  )
}

function Facet({ icon: Icon, tone, title, items, active, keyOf, onPick, link }: { icon: LucideIcon; tone: Tone; title: string; items: FacetCount[]; active: string; keyOf: (x: FacetCount) => string; onPick: (x: FacetCount) => void; link: (x: FacetCount) => string }) {
  const max = Math.max(1, ...items.map((i) => i.count))
  return (
    <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
      <div className="flex items-center gap-2 border-b border-zinc-800/70 px-4 py-3"><Icon className={`h-4 w-4 ${TONE[tone].text}`} /><h3 className="text-sm font-semibold text-zinc-100">{title}</h3></div>
      {items.length === 0 ? <p className="px-4 py-3 text-xs text-zinc-500">None yet.</p> : (
        <ul className="py-1">
          {items.map((x) => (
            <li key={keyOf(x)} className={`group flex items-center gap-2 px-4 py-1.5 ${active === keyOf(x) ? 'bg-teal-500/[0.08]' : ''}`}>
              <button onClick={() => onPick(x)} className="min-w-0 flex-1 text-left">
                <div className="flex items-baseline justify-between gap-2"><span className="truncate text-sm text-zinc-300">{x.name}</span><span className="text-[11px] text-zinc-500 tabular-nums">{x.count}</span></div>
                <div className="mt-1 h-1 overflow-hidden rounded-full bg-zinc-800"><div className={`h-full rounded-full ${TONE[tone].bar}`} style={{ width: `${(x.count / max) * 100}%`, opacity: 0.75 }} /></div>
              </button>
              <Link to={link(x)} title="Open in Pahredar" className="shrink-0 text-zinc-600 opacity-0 group-hover:opacity-100 hover:text-zinc-200"><ArrowRight className="h-3.5 w-3.5" /></Link>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}

// --- open-source package advisories (GitHub Advisory Database) ---------------

const SEVS = [{ value: 'critical', label: 'Critical' }, { value: 'high', label: 'High' }, { value: 'medium', label: 'Medium' }, { value: 'low', label: 'Low' }]

function OssAdvisories() {
  const [params, setParams] = useSearchParams()
  const severity = params.get('severity') ?? ''
  const ecosystem = params.get('ecosystem') ?? ''
  const q = params.get('q') ?? ''
  const query = useDeferredValue(q.trim())
  const [page, setPage] = useState(1)
  const [size, setSize] = useState(25)
  const set = (changes: Record<string, string>) => {
    const next = new URLSearchParams(params)
    for (const [k, v] of Object.entries(changes)) v ? next.set(k, v) : next.delete(k)
    setParams(next, { replace: true })
    setPage(1)
  }
  const list = useQuery({
    queryKey: ['advisories', severity, ecosystem, query, page, size],
    queryFn: () => api.advisories({ severity, ecosystem, q: query, limit: size, offset: (page - 1) * size }),
    placeholderData: keepPreviousData,
  })
  return (
    <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
      <div className="flex flex-wrap items-center gap-2.5 border-b border-zinc-800/70 px-5 py-3.5">
        <PackageOpen className="h-[18px] w-[18px] text-teal-400" />
        <h2 className="text-[15px] font-semibold text-zinc-100">Open-source package advisories</h2>
        {list.data && <span className="text-sm text-zinc-400"><span className="font-semibold text-zinc-200 tabular-nums">{fmtNumber(list.data.total)}</span> from the GitHub Advisory Database</span>}
      </div>
      <div className="border-b border-zinc-800/70 p-4">
        <Toolbar query={q} onQuery={(v) => set({ q: v })} placeholder="Search summary, GHSA / CVE id or package…" onClear={() => setParams({ view: 'oss' }, { replace: true })} canClear={!!(q || severity || ecosystem)}>
          <FilterSelect label="Severity" value={severity} onChange={(v) => set({ severity: v })} options={SEVS} />
          <FilterSelect label="Ecosystem" value={ecosystem} onChange={(v) => set({ ecosystem: v })} options={['npm', 'pip', 'maven', 'go', 'rust', 'composer', 'nuget', 'rubygems', 'actions', 'pub', 'swift', 'erlang'].map((e) => ({ value: e, label: e }))} />
        </Toolbar>
      </div>
      {list.isPending ? <div className="p-5"><Loading /></div> : list.isError ? <div className="p-5"><ErrorPanel error={list.error} /></div> : list.data.items.length === 0 ? <Empty>No package advisories match.</Empty> : (
        <div className={list.isPlaceholderData ? 'opacity-60' : ''}>
          <ul className="divide-y divide-zinc-800/70">{list.data.items.map((a) => <OssRow key={a.ghsa_id} a={a} />)}</ul>
          <Pager page={page} pages={Math.max(1, Math.ceil(list.data.total / size))} size={size} total={list.data.total} noun="advisories" setPage={(n) => { setPage(n); window.scrollTo({ top: 0 }) }} setSize={(n) => { setSize(n); setPage(1) }} />
        </div>
      )}
    </section>
  )
}

function OssRow({ a }: { a: Advisory }) {
  return (
    <li className="flex gap-4 px-5 py-3.5 hover:bg-zinc-800/20">
      <span className="mt-0.5 w-20 shrink-0"><SeverityBadge severity={(a.severity || 'none').toUpperCase() as Severity} /></span>
      <div className="min-w-0 flex-1">
        <p className="text-sm font-medium text-zinc-100">{a.summary}</p>
        <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[11px]">
          {a.url ? <a href={a.url} target="_blank" rel="noreferrer" className="font-mono text-zinc-400 hover:text-teal-200">{a.ghsa_id}</a> : <span className="font-mono text-zinc-400">{a.ghsa_id}</span>}
          {a.cve_id && <Link to={`/cves/${a.cve_id}`} className="rounded-md bg-amber-500/[0.07] px-1.5 py-0.5 font-mono text-amber-200 ring-1 ring-amber-500/20 hover:brightness-125">{a.cve_id}</Link>}
          {a.ecosystems.map((e) => <span key={e} className={`rounded-md px-1.5 py-0.5 ring-1 ring-inset ${TONE.teal.pill}`}>{e}</span>)}
          {a.packages.slice(0, 4).map((p) => <span key={p} className="rounded-md bg-zinc-800 px-1.5 py-0.5 font-mono text-zinc-300">{p}</span>)}
          {a.packages.length > 4 && <span className="text-zinc-500">+{a.packages.length - 4}</span>}
          {a.cwe_ids.slice(0, 2).map((w) => <Link key={w} to={`/cwe/${w}`} className="rounded-md bg-rose-500/10 px-1.5 py-0.5 font-mono text-rose-300 ring-1 ring-rose-500/20">{w}</Link>)}
        </div>
      </div>
      <span className="shrink-0 text-xs text-zinc-500 tabular-nums">{a.published ? relativeTime(a.published) : ''}</span>
    </li>
  )
}


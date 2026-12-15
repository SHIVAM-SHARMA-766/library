import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { AlertTriangle, ArrowRight, Bomb, Bookmark, Bug, Building2, ExternalLink, Fingerprint, Flame, Layers, Newspaper, Rss, Sparkles, Star, Users } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import { useDeferredValue } from 'react'
import { Link, useSearchParams } from 'react-router'
import { api } from '../api/client'
import type { CveBadge, FacetCount, NewsArticle } from '../api/types'
import { Empty, ErrorPanel, FilterSelect, Loading, MitreShell, Pager, Toolbar } from '../components/AttackKit'
import { BookmarkButton, EntityChips, KIND_TEXT, RangeTabs, SourceMark, TopicTags, malwarePath, topicMeta } from '../components/NewsKit'
import { TONE } from '../lib/attack'
import { fmtNumber, relativeTime, vendorPath } from '../lib/format'
import { useOrigin } from '../lib/origin'

// NewsPage (/news) is the newsroom: security news and research from public
// feeds — every cyber story, not only CVE ones — each tagged with its topics
// and linked to what Pahredar knows (CVEs, threat actors, malware, vendors,
// indicators). Filters live in the URL.

const PAGE_SIZE = 25
const RANGES: [number, string][] = [[1, '24 h'], [7, '7 days'], [30, '30 days'], [0, 'All stored']]

export function NewsShell({ children, crumbs, view = 'top' }: { children: ReactNode; crumbs?: { label: string; to?: string }[]; view?: string }) {
  return (
    <MitreShell
      brand="news"
      art="broadcast"
      mark={<span className="flex h-14 w-14 items-center justify-center rounded-2xl bg-blue-500/10 ring-1 ring-blue-500/30 sm:h-16 sm:w-16"><Newspaper className="h-8 w-8 text-blue-400" /></span>}
      title="Security news"
      subtitle="Every cyber story from news sites and research labs — tagged by topic and linked to the CVEs, threat actors, malware, vendors and indicators Pahredar tracks."
      nav={[
        { to: '/news', label: 'Top stories', icon: Star, active: view === 'top' },
        { to: '/news?sort=newest', label: 'Latest', icon: Sparkles, active: view === 'newest' },
        { to: '/news?saved=1', label: 'Saved', icon: Bookmark, active: view === 'saved' },
      ]}
      root={{ label: 'Security news', to: '/news' }}
      crumbs={crumbs}
    >
      {children}
    </MitreShell>
  )
}

export function NewsPage() {
  const [params, setParams] = useSearchParams()
  useOrigin('Security news')
  const q = params.get('q') ?? ''
  const topic = params.get('topic') ?? ''
  const actor = params.get('actor') ?? ''
  const malware = params.get('malware') ?? ''
  const vendor = params.get('vendor') ?? ''
  const feed = params.get('feed') ?? ''
  const kind = params.get('kind') ?? ''
  const has = (params.get('has') ?? '') as '' | 'iocs' | 'cves' | 'kev'
  const days = params.has('days') ? Number(params.get('days')) : 7
  const saved = params.get('saved') === '1'
  const sort = params.get('sort') === 'newest' ? 'newest' : 'top'
  const page = Math.max(1, Number(params.get('page')) || 1)
  const deferredQ = useDeferredValue(q.trim())
  const filtered = !!(q || topic || actor || malware || vendor || feed || kind || has)

  const set = (changes: Record<string, string>) => {
    const next = new URLSearchParams(params)
    for (const [k, v] of Object.entries(changes)) v ? next.set(k, v) : next.delete(k)
    if (!('page' in changes)) next.delete('page')
    setParams(next, { replace: true })
  }
  const toggle = (k: string, v: string) => set({ [k]: params.get(k) === v ? '' : v })

  const facets = useQuery({ queryKey: ['news-facets', 'newsroom', days], queryFn: () => api.newsFacets('newsroom', days || 3650), staleTime: 5 * 60_000 })
  const trending = useQuery({ queryKey: ['trending', 7, 8], queryFn: () => api.trending(7, 8), staleTime: 5 * 60_000 })
  const news = useQuery({
    queryKey: ['news', 'newsroom', kind, feed, deferredQ, saved ? 0 : days, has, topic, actor, malware, vendor, saved, sort, page],
    queryFn: () => api.news({ kind: (kind || 'newsroom') as 'news', feed: feed || undefined, q: deferredQ, days: saved ? 0 : days, has, topic, actor, malware, vendor, bookmarked: saved, sort, page, limit: PAGE_SIZE }),
    placeholderData: keepPreviousData,
    refetchInterval: 10 * 60_000,
  })
  const f = facets.data
  const items = news.data?.items ?? []
  const badges = news.data?.cves ?? {}
  const lead = page === 1 && !filtered && !saved ? items[0] : undefined
  const rest = lead ? items.slice(1) : items
  const view = saved ? 'saved' : sort

  return (
    <NewsShell view={view}>
      {/* Topic strip */}
      <div className="no-scrollbar -mx-1 flex gap-2 overflow-x-auto px-1 pb-1">
        <TopicButton active={!topic} onClick={() => set({ topic: '' })} icon={Layers} tone="blue" label="All topics" count={f?.total} />
        {(f?.topics ?? []).map((t) => {
          const m = topicMeta(t.name)
          return <TopicButton key={t.name} active={topic === t.name} onClick={() => toggle('topic', t.name)} icon={m.icon} tone={m.tone} label={m.label} count={t.count} />
        })}
      </div>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_22rem]">
        <div className="min-w-0 space-y-4">
          <Toolbar query={q} onQuery={(v) => set({ q: v })} placeholder="Search headlines and summaries…" onClear={() => setParams(saved ? { saved: '1' } : sort === 'newest' ? { sort: 'newest' } : {}, { replace: true })} canClear={filtered}>
            {!saved && <RangeTabs value={days} options={RANGES} onChange={(v) => set({ days: v === 7 ? '' : String(v) })} />}
            <FilterSelect label="Type" value={kind} onChange={(v) => set({ kind: v })} options={[{ value: 'news', label: 'News' }, { value: 'research', label: 'Research' }]} />
            <FilterSelect label="Mentions" value={has} onChange={(v) => set({ has: v })} options={[{ value: 'cves', label: 'CVEs' }, { value: 'kev', label: 'Exploited CVEs' }, { value: 'iocs', label: 'Indicators' }]} />
            <FilterSelect label="Source" value={feed} onChange={(v) => set({ feed: v })} options={(f?.feeds ?? []).map((x) => ({ value: x.id!, label: x.name }))} />
            {actor && <Active label="Actor" value={f?.actors.find((a) => a.id === actor)?.name ?? actor} onClear={() => set({ actor: '' })} />}
            {malware && <Active label="Malware" value={malware} onClear={() => set({ malware: '' })} />}
            {vendor && <Active label="Vendor" value={f?.vendors.find((v) => v.id === vendor)?.name ?? vendor} onClear={() => set({ vendor: '' })} />}
          </Toolbar>

          {news.isPending ? <Loading /> : news.isError ? <ErrorPanel error={news.error} /> : items.length === 0 ? (
            <section className="rounded-xl border border-zinc-800 bg-zinc-900/40"><Empty>{saved ? 'No saved articles yet — use the bookmark on any story.' : 'No stories match these filters.'}</Empty></section>
          ) : (
            <div className={news.isPlaceholderData ? 'space-y-3 opacity-60' : 'space-y-3'}>
              {lead && <LeadStory a={lead} badges={badges} />}
              <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
                <div className="flex items-center gap-2.5 border-b border-zinc-800/70 px-5 py-3.5">
                  <Newspaper className="h-[18px] w-[18px] text-blue-400" />
                  <h2 className="text-[15px] font-semibold text-zinc-100">{saved ? 'Saved stories' : sort === 'top' ? 'Top stories' : 'Latest stories'}</h2>
                  <span className="text-sm text-zinc-400"><span className="font-semibold text-zinc-200 tabular-nums">{fmtNumber(news.data!.total)}</span>{filtered && ' matching'}</span>
                  {sort === 'top' && !saved && <span className="ml-auto hidden text-xs text-zinc-500 sm:block">ranked by exploited and critical CVEs and how many outlets cover them</span>}
                </div>
                <ul className="divide-y divide-zinc-800/70">{rest.map((a) => <StoryRow key={a.url} a={a} badges={badges} />)}</ul>
                <Pager page={page} pages={Math.max(1, Math.ceil(news.data!.total / PAGE_SIZE))} size={PAGE_SIZE} total={news.data!.total} noun="stories" setPage={(n) => { set({ page: n > 1 ? String(n) : '' }); window.scrollTo({ top: 0 }) }} setSize={() => {}} />
              </section>
            </div>
          )}
        </div>

        {/* Right rail */}
        <aside className="min-w-0 space-y-4">
          <section className="grid grid-cols-2 gap-2">
            <Mini icon={Newspaper} tone="blue" value={f?.total} label="stories" />
            <Mini icon={Bug} tone="amber" value={f?.with_cves} label="name a CVE" onClick={() => toggle('has', 'cves')} active={has === 'cves'} />
            <Mini icon={AlertTriangle} tone="red" value={f?.with_kev} label="exploited CVE" onClick={() => toggle('has', 'kev')} active={has === 'kev'} />
            <Mini icon={Fingerprint} tone="emerald" value={f?.with_iocs} label="carry IOCs" onClick={() => toggle('has', 'iocs')} active={has === 'iocs'} />
          </section>
          <RailList icon={Users} tone="violet" title="Threat actors in the news" items={f?.actors ?? []} active={actor} keyOf={(x) => x.id!} onPick={(x) => toggle('actor', x.id!)} link={(x) => `/attack/groups/${x.id}`} empty="No known actor named this week." />
          <RailList icon={Bomb} tone="rose" title="Malware in the news" items={f?.malware ?? []} active={malware} keyOf={(x) => x.name} onPick={(x) => toggle('malware', x.name)} link={(x) => malwarePath(x)} empty="No known malware named this week." />
          <RailList icon={Building2} tone="sky" title="Vendors in the headlines" items={(f?.vendors ?? []).slice(0, 8)} active={vendor} keyOf={(x) => x.id!} onPick={(x) => toggle('vendor', x.id!)} link={(x) => vendorPath(x.id!)} empty="No vendor named." />
          <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
            <div className="flex items-center gap-2 border-b border-zinc-800/70 px-4 py-3"><Flame className="h-4 w-4 text-orange-400" /><h3 className="text-sm font-semibold text-zinc-100">Trending CVEs</h3><span className="ml-auto text-[11px] text-zinc-500">by outlets covering</span></div>
            {trending.isPending ? <div className="p-4"><Loading /></div> : (trending.data?.items.length ?? 0) === 0 ? <p className="p-4 text-sm text-zinc-500">Nothing trending.</p> : (
              <ul className="divide-y divide-zinc-800/60">
                {trending.data!.items.map((t) => (
                  <li key={t.id}>
                    <Link to={`/cves/${t.id}`} className="block px-4 py-2.5 hover:bg-zinc-800/40">
                      <div className="flex items-center justify-between gap-2"><span className="font-mono text-xs font-semibold text-amber-300">{t.id}</span><span className="text-[11px] text-zinc-500 tabular-nums">{t.sources} sources</span></div>
                      <div className="mt-0.5 line-clamp-2 text-xs text-zinc-400">{t.headline}</div>
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </section>
          <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
            <div className="flex items-center gap-2 border-b border-zinc-800/70 px-4 py-3"><Rss className="h-4 w-4 text-blue-400" /><h3 className="text-sm font-semibold text-zinc-100">Sources</h3><span className="ml-auto text-[11px] text-zinc-500">{f?.feeds.length ?? 0} outlets</span></div>
            <ul className="max-h-72 divide-y divide-zinc-800/60 overflow-y-auto">
              {(f?.feeds ?? []).map((x) => (
                <li key={x.id}>
                  <button onClick={() => toggle('feed', x.id!)} className={`flex w-full items-center gap-2.5 px-4 py-2 text-left hover:bg-zinc-800/40 ${feed === x.id ? 'bg-blue-500/[0.08]' : ''}`}>
                    <SourceMark name={x.name} kind={x.kind} size="sm" />
                    <span className="min-w-0 flex-1 truncate text-xs text-zinc-300">{x.name}</span>
                    <span className="text-[11px] text-zinc-500 tabular-nums">{x.count}</span>
                  </button>
                </li>
              ))}
            </ul>
          </section>
        </aside>
      </div>
    </NewsShell>
  )
}

function TopicButton({ active, onClick, icon: Icon, tone, label, count }: { active: boolean; onClick: () => void; icon: LucideIcon; tone: keyof typeof TONE; label: string; count?: number }) {
  return (
    <button onClick={onClick} className={`flex shrink-0 items-center gap-2 rounded-xl border px-3 py-2 text-sm transition-colors ${active ? `border-transparent ring-2 ${TONE[tone].tile} text-white` : 'border-zinc-800 bg-zinc-900/50 text-zinc-300 hover:border-zinc-700'}`}>
      <Icon className={`h-4 w-4 ${TONE[tone].text}`} />
      {label}
      {count !== undefined && <span className="text-xs text-zinc-500 tabular-nums">{count}</span>}
    </button>
  )
}

function Active({ label, value, onClear }: { label: string; value: string; onClear: () => void }) {
  return (
    <span className="inline-flex items-center gap-1.5 rounded-lg border border-blue-500/40 bg-blue-500/10 py-1.5 pr-2 pl-3 text-sm text-blue-200">
      <span className="text-blue-300/60">{label}:</span>{value}
      <button onClick={onClear} className="ml-0.5 text-blue-300/70 hover:text-white" aria-label={`Clear ${label}`}>×</button>
    </span>
  )
}

function Mini({ icon: Icon, tone, value, label, onClick, active }: { icon: LucideIcon; tone: keyof typeof TONE; value?: number; label: string; onClick?: () => void; active?: boolean }) {
  const body = (
    <>
      <Icon className={`h-4 w-4 ${TONE[tone].text}`} />
      <div className="mt-1.5 text-xl font-bold text-white tabular-nums">{value === undefined ? '—' : fmtNumber(value)}</div>
      <div className="text-[11px] text-zinc-500">{label}</div>
    </>
  )
  const cls = `rounded-xl border p-3 text-left ${active ? `border-transparent ring-2 ${TONE[tone].tile}` : 'border-zinc-800 bg-zinc-900/50'}`
  return onClick ? <button onClick={onClick} className={`${cls} hover:border-zinc-700`}>{body}</button> : <div className={cls}>{body}</div>
}

function RailList({ icon: Icon, tone, title, items, active, keyOf, onPick, link, empty }: {
  icon: LucideIcon; tone: keyof typeof TONE; title: string; items: FacetCount[]; active: string; keyOf: (x: FacetCount) => string; onPick: (x: FacetCount) => void; link: (x: FacetCount) => string; empty: string
}) {
  const max = Math.max(1, ...items.map((i) => i.count))
  return (
    <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
      <div className="flex items-center gap-2 border-b border-zinc-800/70 px-4 py-3"><Icon className={`h-4 w-4 ${TONE[tone].text}`} /><h3 className="text-sm font-semibold text-zinc-100">{title}</h3></div>
      {items.length === 0 ? <p className="px-4 py-3 text-xs text-zinc-500">{empty}</p> : (
        <ul className="py-1">
          {items.map((x) => {
            const on = active === keyOf(x)
            return (
              <li key={keyOf(x)} className={`group flex items-center gap-2 px-4 py-1.5 ${on ? 'bg-blue-500/[0.08]' : ''}`}>
                <button onClick={() => onPick(x)} className="min-w-0 flex-1 text-left">
                  <div className="flex items-baseline justify-between gap-2"><span className={`truncate text-sm ${on ? 'font-medium text-white' : 'text-zinc-300'}`}>{x.name}</span><span className="text-[11px] text-zinc-500 tabular-nums">{x.count}</span></div>
                  <div className="mt-1 h-1 overflow-hidden rounded-full bg-zinc-800"><div className={`h-full rounded-full ${TONE[tone].bar}`} style={{ width: `${(x.count / max) * 100}%`, opacity: 0.75 }} /></div>
                </button>
                <Link to={link(x)} title="Open in Pahredar" className="shrink-0 text-zinc-600 opacity-0 group-hover:opacity-100 hover:text-zinc-200"><ArrowRight className="h-3.5 w-3.5" /></Link>
              </li>
            )
          })}
        </ul>
      )}
    </section>
  )
}

function LeadStory({ a, badges }: { a: NewsArticle; badges: Record<string, CveBadge> }) {
  return (
    <article className="relative overflow-hidden rounded-xl border border-zinc-800 bg-gradient-to-br from-blue-500/[0.08] via-zinc-900/80 to-zinc-950 p-6">
      <div className="flex items-center gap-2.5 text-xs">
        <span className="rounded-full bg-blue-500/15 px-2 py-0.5 font-semibold tracking-wide text-blue-200 uppercase ring-1 ring-blue-500/30">Top story</span>
        <SourceMark name={a.feed_name} kind={a.feed_kind} size="sm" />
        <span className="font-medium text-zinc-300">{a.feed_name}</span>
        <span className="text-zinc-500">{relativeTime(a.published)}</span>
        <span className="ml-auto"><BookmarkButton url={a.url} on={a.bookmarked} /></span>
      </div>
      <Link to={`/news/${a.id}`} className="mt-3 block text-2xl leading-snug font-bold tracking-tight text-white hover:text-blue-100">{a.title}</Link>
      {a.summary && <p className="mt-2 line-clamp-3 max-w-4xl text-sm leading-relaxed text-zinc-400">{a.summary}</p>}
      <div className="mt-3 flex flex-wrap items-center gap-3"><TopicTags topics={a.entities?.topics} max={4} /></div>
      <div className="mt-3"><EntityChips cveIds={a.cve_ids} badges={badges} entities={a.entities} max={10} /></div>
      <div className="mt-4 flex flex-wrap gap-2">
        <Link to={`/news/${a.id}`} className="inline-flex items-center gap-1.5 rounded-lg bg-blue-500/15 px-3 py-1.5 text-sm font-medium text-blue-100 ring-1 ring-blue-500/30 hover:bg-blue-500/25">What it means for you <ArrowRight className="h-3.5 w-3.5" /></Link>
        <a href={a.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm text-zinc-300 ring-1 ring-zinc-700 hover:text-white">Read at {a.feed_name} <ExternalLink className="h-3.5 w-3.5" /></a>
      </div>
    </article>
  )
}

function StoryRow({ a, badges }: { a: NewsArticle; badges: Record<string, CveBadge> }) {
  return (
    <li className="flex gap-4 px-5 py-4 transition-colors hover:bg-zinc-800/20">
      <SourceMark name={a.feed_name} kind={a.feed_kind} />
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-zinc-500">
          <span className="font-medium text-zinc-400">{a.feed_name}</span>
          <span>{KIND_TEXT[a.feed_kind] ?? ''}</span>
          <span className="tabular-nums">{relativeTime(a.published)}</span>
          <TopicTags topics={a.entities?.topics} />
        </div>
        <Link to={`/news/${a.id}`} className="mt-1 block text-[15px] leading-snug font-semibold text-zinc-100 hover:text-blue-200">{a.title}</Link>
        {a.summary && <p className="mt-1 line-clamp-3 text-sm leading-relaxed text-zinc-400">{a.summary}</p>}
        <div className="mt-2"><EntityChips cveIds={a.cve_ids} badges={badges} entities={a.entities} compact /></div>
      </div>
      <div className="flex shrink-0 flex-col items-end gap-1">
        <BookmarkButton url={a.url} on={a.bookmarked} />
        <a href={a.url} target="_blank" rel="noreferrer" title={`Read at ${a.feed_name}`} className="rounded-md p-1.5 text-zinc-500 hover:bg-zinc-800 hover:text-zinc-200"><ExternalLink className="h-4 w-4" /></a>
      </div>
    </li>
  )
}


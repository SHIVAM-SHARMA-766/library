import { useQuery } from '@tanstack/react-query'
import { Activity, AlertTriangle, ArrowDownRight, ArrowRight, ArrowUpRight, Bomb, CalendarDays, Flame, Gauge, LayoutDashboard, Megaphone, PieChart, Radar, ScrollText, ShieldAlert, Skull, Sparkles, TrendingUp, Users } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import type { CveBadge, CveSummary, DailyCount, Dashboard, SeverityMix } from '../api/types'
import { ErrorPanel, Loading, MitreShell } from '../components/AttackKit'
import { EntityChips, SourceMark, malwarePath, topicMeta } from '../components/NewsKit'
import { ExploitTag, KevTag, RansomwareTag, SeverityBadge } from '../components/ui'
import { TONE } from '../lib/attack'
import type { Tone } from '../lib/attack'
import { useAuth } from '../lib/auth'
import { fmtDate, fmtEpss, fmtNumber, relativeTime } from '../lib/format'
import { useOrigin } from '../lib/origin'
import { explorerLink } from '../lib/query'
import { bestScore, chartSeries, severityText } from '../lib/severity'

// DashboardPage (/) is the public command center: one page of public data
// — the vulnerability pulse, the week's threat landscape, trending CVEs and
// advisories, and the CVE lists that need attention — every block linking
// into its own section. Personal posture and analysis live on /dashboard.

export function DashboardPage() {
  useOrigin('Dashboard')
  const query = useQuery({ queryKey: ['dashboard'], queryFn: api.dashboard, refetchInterval: 5 * 60_000 })
  const d = query.data

  return (
    <MitreShell
      brand="command"
      art="pulse"
      mark={<span className="flex h-14 w-14 items-center justify-center rounded-2xl bg-cyan-500/10 ring-1 ring-cyan-500/30 sm:h-16 sm:w-16"><LayoutDashboard className="h-8 w-8 text-cyan-400" /></span>}
      title="Command center"
      subtitle={d ? `Today's security picture from public data — vulnerabilities, threats, news and advisories. Updated ${relativeTime(d.generated_at)} · counts use UTC days.` : "Today's security picture from public data."}
      root={{ label: 'Command center', to: '/' }}
    >
      {query.isPending ? <Loading /> : query.isError ? <ErrorPanel error={query.error} /> : (
        <>
          <Pulse d={query.data} />

          <div className="grid gap-5 xl:grid-cols-3">
            <Landscape />
            <Panel icon={PieChart} tone="amber" title="Severity mix · last 30 days"><SeverityRows mix={query.data.severity_30d} /></Panel>
            <EpssPanel d={query.data} />
          </div>

          <div className="grid gap-5 xl:grid-cols-2">
            <TrendingPanel />
            <AdvisoriesPanel />
          </div>

          <div className="grid gap-5 xl:grid-cols-3">
            <CveListPanel icon={Flame} tone="red" title="Newest critical" params={{ severity: 'CRITICAL', page_size: '7' }} more={explorerLink('severity:critical')} meta={(c) => fmtDate(c.date_published)} />
            <CveListPanel icon={AlertTriangle} tone="orange" title="Recently added to CISA KEV" params={{ kev: 'true', sort: 'kev_added', page_size: '7' }} more={explorerLink('is:kev', 'kev_added')} meta={(c) => fmtDate(c.kev_date_added)} metaTitle="Date CISA added the CVE to KEV" />
            <CveListPanel icon={TrendingUp} tone="violet" title="Likely exploited, not in KEV" params={{ kev: 'false', sort: 'epss', published_from: daysAgo(89), page_size: '7' }} more={explorerLink('age:<90 -is:kev', 'epss')} meta={(c) => `EPSS ${fmtEpss(c.epss_score)}`} metaTitle="Probability of exploitation in the next 30 days (published in the last 90 days)" />
          </div>
        </>
      )}
    </MitreShell>
  )
}

// YYYY-MM-DD (UTC) n days before today.
function daysAgo(n: number): string {
  const d = new Date()
  d.setUTCDate(d.getUTCDate() - n)
  return d.toISOString().slice(0, 10)
}

// Sums a field over the n days ending `back` days before the last day.
function window(daily: DailyCount[], n: number, back: number, pick: (d: DailyCount) => number): number {
  const end = daily.length - back
  return daily.slice(Math.max(0, end - n), end).reduce((a, d) => a + pick(d), 0)
}

const all = (d: DailyCount) => d.critical + d.high + d.medium + d.low + d.other

function Panel({ icon: Icon, tone, title, action, children, flush }: { icon: LucideIcon; tone: Tone; title: string; action?: ReactNode; children: ReactNode; flush?: boolean }) {
  return (
    <section className="flex min-w-0 flex-col overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
      <div className="flex items-center gap-2.5 border-b border-zinc-800/70 px-5 py-3.5">
        <Icon className={`h-[18px] w-[18px] shrink-0 ${TONE[tone].text}`} />
        <h2 className="min-w-0 flex-1 truncate text-[15px] font-semibold text-zinc-100">{title}</h2>
        {action}
      </div>
      <div className={`flex-1 ${flush ? '' : 'p-5'}`}>{children}</div>
    </section>
  )
}

function More({ to, children = 'View all' }: { to: string; children?: ReactNode }) {
  return <Link to={to} className="inline-flex shrink-0 items-center gap-1 text-xs text-zinc-400 hover:text-white">{children}<ArrowRight className="h-3 w-3" /></Link>
}

// Pulse: the vulnerability headline numbers, each with its change against
// the previous period and a link into the explorer.
function Pulse({ d }: { d: Dashboard }) {
  const crit7Prev = window(d.daily, 7, 7, (x) => x.critical)
  const pub7Prev = window(d.daily, 7, 7, all)
  const pub30Prev = window(d.daily, 30, 30, all)
  const spark = d.daily.slice(-30).map(all)
  return (
    <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-[1.4fr_1fr_1fr_1fr_1fr]">
      <Link to={explorerLink('severity:critical age:<7')} className="group relative overflow-hidden rounded-xl border border-red-500/25 bg-gradient-to-br from-red-500/[0.09] to-zinc-950 p-5 transition-colors hover:border-red-500/40">
        <div className="flex items-center gap-2 text-xs font-medium text-red-200/80"><Flame className="h-4 w-4 text-red-400" />Critical CVEs · last 7 days</div>
        <div className="mt-2 text-5xl font-bold tracking-tight text-white tabular-nums">{fmtNumber(d.critical_7d)}</div>
        <Delta now={d.critical_7d} prev={crit7Prev} label="vs previous 7 days" />
        <Spark values={d.daily.slice(-30).map((x) => x.critical)} color="#f87171" />
      </Link>
      <PulseCard to={explorerLink('age:<1')} icon={CalendarDays} tone="sky" label="Published today" value={d.published_today} foot="UTC day so far" />
      <PulseCard to={explorerLink('age:<7')} icon={Sparkles} tone="amber" label="Published · 7 days" value={d.published_7d} delta={<Delta now={d.published_7d} prev={pub7Prev} label="vs prev." />} />
      <PulseCard to={explorerLink('age:<30')} icon={Activity} tone="violet" label="Published · 30 days" value={d.published_30d} delta={<Delta now={d.published_30d} prev={pub30Prev} label="vs prev." />} spark={spark} />
      <PulseCard to={explorerLink('is:kev', 'kev_added')} icon={ShieldAlert} tone="orange" label="Added to KEV · 30 days" value={d.kev_added_30d} foot={`${fmtNumber(d.kev_total)} in catalog · ${fmtNumber(d.total_published)} CVEs tracked`} />
    </div>
  )
}

function PulseCard({ to, icon: Icon, tone, label, value, delta, foot, spark }: { to: string; icon: LucideIcon; tone: Tone; label: string; value: number; delta?: ReactNode; foot?: string; spark?: number[] }) {
  return (
    <Link to={to} className="relative flex flex-col overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/50 p-4 transition-colors hover:border-zinc-700 hover:bg-zinc-900">
      <div className="flex items-center gap-3">
        <span className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg ring-1 ${TONE[tone].tile}`}><Icon className={`h-4 w-4 ${TONE[tone].text}`} /></span>
        <span className="text-xs text-zinc-400">{label}</span>
      </div>
      <div className="mt-3 text-3xl font-bold tracking-tight text-white tabular-nums">{fmtNumber(value)}</div>
      {delta}
      {foot && <div className="mt-0.5 text-[11px] text-zinc-500">{foot}</div>}
      {spark && <Spark values={spark} color="#a78bfa" />}
    </Link>
  )
}

// Spark: a faint area line of the last 30 days along the card's bottom.
function Spark({ values, color }: { values: number[]; color: string }) {
  if (values.length < 2) return null
  const max = Math.max(1, ...values)
  const pts = values.map((v, i) => `${(i / (values.length - 1)) * 100},${30 - (v / max) * 26}`).join(' ')
  return (
    <svg aria-hidden viewBox="0 0 100 30" preserveAspectRatio="none" className="pointer-events-none absolute inset-x-0 bottom-0 h-10 w-full opacity-60">
      <polygon points={`0,30 ${pts} 100,30`} fill={color} fillOpacity="0.12" />
      <polyline points={pts} fill="none" stroke={color} strokeWidth="1" vectorEffect="non-scaling-stroke" />
    </svg>
  )
}

// Change against the previous period, in neutral ink: more CVEs is neither
// good nor bad news by itself.
function Delta({ now, prev, label }: { now: number; prev: number; label: string }) {
  if (!prev) return <div className="text-xs text-zinc-500">{label}: n/a</div>
  const pct = Math.round(((now - prev) / prev) * 100)
  const Icon = pct > 0 ? ArrowUpRight : pct < 0 ? ArrowDownRight : ArrowRight
  return (
    <div className="mt-0.5 flex items-center gap-1 text-xs text-zinc-400" title={`${fmtNumber(prev)} in the previous period`}>
      <Icon className="h-3.5 w-3.5" />
      <span className="font-medium text-zinc-200">{pct > 0 ? '+' : ''}{pct}%</span>
      <span className="text-zinc-500">{label}</span>
    </div>
  )
}

// Landscape: who and what is in the news this week (from the article
// mapping), plus the threat-intel feed when signed in.
function Landscape() {
  const { isAuthenticated } = useAuth()
  const f = useQuery({ queryKey: ['news-facets', 'newsroom', 7], queryFn: () => api.newsFacets('newsroom', 7), staleTime: 5 * 60_000 })
  const ti = useQuery({ queryKey: ['threat-facets', ''], queryFn: () => api.threatFacets(''), staleTime: 5 * 60_000, enabled: isAuthenticated })
  // Threat-intel numbers need sign-in; public visitors get the link only.
  const data = f.data
  return (
    <Panel icon={Radar} tone="rose" title="Threat landscape · this week" action={<More to="/news">News</More>}>
      {f.isPending ? <Loading /> : !data ? <p className="text-sm text-zinc-500">Unavailable.</p> : (
        <div className="space-y-4">
          <div className="flex flex-wrap gap-1.5">
            {data.topics.slice(0, 6).map((t) => {
              const m = topicMeta(t.name)
              return <Link key={t.name} to={`/news?topic=${t.name}`} className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-xs ring-1 ring-inset hover:brightness-125 ${TONE[m.tone].pill}`}><m.icon className="h-3 w-3" />{m.label}<span className="opacity-60 tabular-nums">{t.count}</span></Link>
            })}
          </div>
          <LandRow icon={Users} tone="violet" label="Threat actors" items={data.actors.slice(0, 4).map((a) => ({ k: a.id!, name: a.name, n: a.count, to: `/attack/groups/${a.id}` }))} />
          <LandRow icon={Bomb} tone="rose" label="Malware" items={data.malware.slice(0, 4).map((m) => ({ k: m.name, name: m.name, n: m.count, to: malwarePath(m) }))} />
          {!isAuthenticated && (
            <Link to="/threats" className="flex items-center gap-3 rounded-lg bg-zinc-950/50 px-3 py-2.5 text-sm text-zinc-400 ring-1 ring-zinc-800 hover:text-zinc-200 hover:ring-zinc-700">
              <Skull className="h-4 w-4 shrink-0 text-rose-400" />Indicators of compromise · threat intelligence<ArrowRight className="ml-auto h-3.5 w-3.5 text-zinc-500" />
            </Link>
          )}
          {ti.data && (
            <Link to="/threats" className="flex items-center gap-3 rounded-lg bg-zinc-950/50 px-3 py-2.5 ring-1 ring-zinc-800 hover:ring-zinc-700">
              <Skull className="h-4 w-4 shrink-0 text-rose-400" />
              <span className="text-sm text-zinc-300"><span className="font-semibold text-white tabular-nums">{fmtNumber(ti.data.new_7d)}</span> new indicators this week · {fmtNumber(ti.data.total)} tracked</span>
              <ArrowRight className="ml-auto h-3.5 w-3.5 text-zinc-500" />
            </Link>
          )}
        </div>
      )}
    </Panel>
  )
}

function LandRow({ icon: Icon, tone, label, items }: { icon: LucideIcon; tone: Tone; label: string; items: { k: string; name: string; n: number; to: string }[] }) {
  return (
    <div>
      <div className={`mb-1.5 flex items-center gap-1.5 text-[11px] font-semibold tracking-wider uppercase ${TONE[tone].text}`}><Icon className="h-3.5 w-3.5" />{label}</div>
      {items.length === 0 ? <p className="text-xs text-zinc-600">None named this week.</p> : (
        <div className="flex flex-wrap gap-1.5">
          {items.map((x) => <Link key={x.k} to={x.to} className="rounded-md bg-zinc-800/70 px-2 py-0.5 text-xs text-zinc-200 hover:bg-zinc-800 hover:text-white">{x.name} <span className="text-zinc-500 tabular-nums">{x.n}</span></Link>)}
        </div>
      )}
    </div>
  )
}

// A 100% segmented bar for the overall split, then one row per severity.
function SeverityRows({ mix }: { mix: SeverityMix }) {
  const total = chartSeries.reduce((a, s) => a + mix[s.key], 0) || 1
  return (
    <div className="space-y-4">
      <div className="text-3xl font-bold text-white tabular-nums">{fmtNumber(total)} <span className="text-sm font-normal text-zinc-500">CVEs published</span></div>
      <div className="flex h-3 w-full gap-[2px] overflow-hidden rounded-full">
        {chartSeries.filter((s) => mix[s.key] > 0).map((s) => (
          <div key={s.key} style={{ flexBasis: `${(mix[s.key] / total) * 100}%`, background: s.fill }} title={`${s.label}: ${fmtNumber(mix[s.key])}`} />
        ))}
      </div>
      <ul className="space-y-2 text-sm">
        {chartSeries.map((s) => (
          <li key={s.key}>
            <Link to={explorerLink(s.key === 'other' ? 'age:<30' : `severity:${s.key} age:<30`)} className="flex items-center gap-3 rounded-md px-1 py-0.5 hover:bg-zinc-800/40">
              <span className="inline-block h-2.5 w-2.5 shrink-0 rounded-sm" style={{ background: s.fill }} />
              <span className="flex-1 text-zinc-300">{s.label}</span>
              <span className="font-medium text-zinc-100 tabular-nums">{fmtNumber(mix[s.key])}</span>
              <span className="w-10 text-right text-xs text-zinc-500 tabular-nums">{Math.round((mix[s.key] / total) * 100)}%</span>
            </Link>
          </li>
        ))}
      </ul>
    </div>
  )
}

// EPSS movers need a week of history; until then show the highest-EPSS CVEs
// published this week so the panel is never empty.
function EpssPanel({ d }: { d: Dashboard }) {
  const hasMovers = d.epss_movers.length > 0
  const fallback = useQuery({
    queryKey: ['cves', 'epss-week'],
    queryFn: () => api.listCves(new URLSearchParams({ sort: 'epss', published_from: daysAgo(6), page_size: '7' })),
    enabled: !hasMovers,
  })
  const rows: { id: string; title: string; right: ReactNode; kev?: boolean }[] = hasMovers
    ? d.epss_movers.slice(0, 7).map((m) => ({ id: m.id, title: m.title ?? '', kev: m.kev, right: <>{fmtEpss(m.from)} → <span className="font-semibold text-zinc-100">{fmtEpss(m.to)}</span></> }))
    : (fallback.data?.items ?? []).map((c) => ({ id: c.id, title: c.title ?? c.description ?? '', kev: c.kev, right: <span className="font-semibold text-zinc-100">{fmtEpss(c.epss_score)}</span> }))
  return (
    <Panel icon={Gauge} tone="orange" title={hasMovers ? 'Biggest EPSS increases · 7 days' : 'Highest EPSS · published this week'} flush action={<More to={hasMovers ? explorerLink('epss:>10', 'epss') : explorerLink('age:<7', 'epss')} />}>
      {!hasMovers && fallback.isPending ? <div className="p-5"><Loading /></div> : (
        <ul className="divide-y divide-zinc-800/70">
          {rows.map((r) => (
            <li key={r.id}>
              <Link to={`/cves/${r.id}`} className="flex items-center gap-3 px-5 py-2.5 hover:bg-zinc-800/30">
                <span className="font-mono text-[13px] font-semibold whitespace-nowrap text-amber-300">{r.id}</span>
                {r.kev && <KevTag />}
                <span className="min-w-0 flex-1 truncate text-sm text-zinc-400">{r.title}</span>
                <span className="shrink-0 text-xs text-zinc-400 tabular-nums">{r.right}</span>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  )
}

function TrendingPanel() {
  const q = useQuery({ queryKey: ['trending', 7, 7], queryFn: () => api.trending(7, 7), refetchInterval: 10 * 60_000 })
  return (
    <Panel icon={Megaphone} tone="blue" title="Trending in the news · 7 days" flush action={<More to="/news">All news</More>}>
      {q.isPending ? <div className="p-5"><Loading /></div> : q.isError ? <p className="p-5 text-sm text-zinc-500">Trending is unavailable.</p> : q.data.items.length === 0 ? <p className="p-5 text-sm text-zinc-500">No CVE mentions in this window.</p> : (
        <ol className="divide-y divide-zinc-800/70">
          {q.data.items.map((t, i) => (
            <li key={t.id} className="flex items-start gap-3 px-5 py-2.5">
              <span className="w-5 shrink-0 pt-0.5 text-right text-sm font-bold text-zinc-700 tabular-nums">{i + 1}</span>
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <Link to={`/cves/${t.id}`} className="font-mono text-[13px] font-semibold text-amber-300 hover:text-amber-200">{t.id}</Link>
                  {t.cve && bestScore(t.cve) != null && <span className={`text-xs font-semibold ${severityText[t.cve.severity]}`}>{bestScore(t.cve)!.toFixed(1)}</span>}
                  {t.cve?.kev && <KevTag />}
                </div>
                <a href={t.url} target="_blank" rel="noreferrer" className="block truncate text-sm text-zinc-400 hover:text-zinc-200" title={t.headline}>{t.headline}</a>
              </div>
              <div className="shrink-0 text-right text-xs">
                <div className="font-medium text-zinc-200 tabular-nums">{t.sources} sources</div>
                <div className="text-zinc-500">{relativeTime(t.latest)}</div>
              </div>
            </li>
          ))}
        </ol>
      )}
    </Panel>
  )
}

function AdvisoriesPanel() {
  const q = useQuery({ queryKey: ['news', 'dash-advisories'], queryFn: () => api.news({ kind: 'advisories', days: 7, sort: 'newest', limit: 7 }), refetchInterval: 10 * 60_000 })
  const badges: Record<string, CveBadge> = q.data?.cves ?? {}
  return (
    <Panel icon={ScrollText} tone="teal" title="Latest advisories" flush action={<More to="/advisories">All advisories</More>}>
      {q.isPending ? <div className="p-5"><Loading /></div> : q.isError ? <p className="p-5 text-sm text-zinc-500">Advisories are unavailable.</p> : (
        <ul className="divide-y divide-zinc-800/70">
          {q.data.items.map((a) => (
            <li key={a.id} className="flex gap-3 px-5 py-2.5">
              <SourceMark name={a.feed_name} kind={a.feed_kind} size="sm" />
              <div className="min-w-0 flex-1">
                <div className="flex items-baseline justify-between gap-3">
                  <Link to={`/advisories/${a.id}`} className="min-w-0 truncate text-sm font-medium text-zinc-100 hover:text-teal-200" title={a.title}>{a.title}</Link>
                  <span className="shrink-0 text-[11px] text-zinc-500 tabular-nums">{relativeTime(a.published)}</span>
                </div>
                <div className="mt-1 flex items-center gap-2"><span className="shrink-0 text-[11px] text-zinc-500">{a.feed_name}</span><EntityChips cveIds={a.cve_ids} badges={badges} entities={a.entities} compact max={4} /></div>
              </div>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  )
}

function CveListPanel({ icon, tone, title, params, more, meta, metaTitle }: {
  icon: LucideIcon; tone: Tone; title: string; params: Record<string, string>; more: string; meta: (c: CveSummary) => string; metaTitle?: string
}) {
  const search = new URLSearchParams(params)
  const query = useQuery({ queryKey: ['cves', search.toString()], queryFn: () => api.listCves(search) })
  return (
    <Panel icon={icon} tone={tone} title={title} flush action={<More to={more} />}>
      {query.isPending ? <div className="p-5"><Loading /></div> : query.isError ? <div className="p-5"><ErrorPanel error={query.error} /></div> : (
        <ul className="divide-y divide-zinc-800/70">
          {query.data.items.map((c) => (
            <li key={c.id}>
              <Link to={`/cves/${c.id}`} className="block px-5 py-2.5 hover:bg-zinc-800/30">
                <div className="flex items-baseline justify-between gap-3">
                  <span className="font-mono text-[13px] font-semibold text-amber-300">{c.id}</span>
                  <span className="shrink-0 text-xs text-zinc-500 tabular-nums" title={metaTitle}>{meta(c)}</span>
                </div>
                <div className="mt-1 flex min-w-0 items-center gap-1.5">
                  <SeverityBadge severity={c.severity} score={bestScore(c)} />
                  {c.kev && <KevTag />}
                  {c.ransomware && <RansomwareTag />}
                  {c.has_exploit && <ExploitTag />}
                  <span className="min-w-0 flex-1 truncate text-sm text-zinc-300">{c.title ?? c.description}</span>
                </div>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  )
}


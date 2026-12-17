import { useQuery } from '@tanstack/react-query'
import { AlertTriangle, ArrowUp, Bomb, BookOpen, Bug, CalendarDays, CodeXml, ExternalLink, Gauge as Gauge2, LayoutDashboard, Link2, Newspaper, Package, Radar, RotateCcw, ShieldAlert, ShieldCheck, ShieldQuestion, SlidersHorizontal, TrendingUp, Wrench } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { Link, useParams, useSearchParams } from 'react-router'
import { api, ApiError } from '../api/client'
import type { Affected, NotAffected, CveDetail, Metric, Reference } from '../api/types'
import { EpssChart } from '../components/charts'
import { NewsCard, RelatedCard, VendorAdvisoriesCard } from '../components/CveIntelCards'
import { CommitsCard, DebianCard, HistoryCard, useAttack } from '../components/CveContextCards'
import { TimelineCard } from '../components/CveTimeline'
import { DetectionCard, useDetection } from '../components/DetectionCard'
import { NotYetPublished, useArticles } from '../components/FeedCards'
import { ReportsCard } from '../components/ReportsCard'
import { ThreatIntelCard } from '../components/ThreatIntelCard'
import { ErrorPanel, IconTile, Loading } from '../components/AttackKit'
import { CveLibraryTab } from '../components/CveLibrary'
import { CveShell } from '../components/KbShells'
import { TONE, type Tone } from '../lib/attack'
import { ExploitTag, KevTag, RansomwareTag, SeverityBadge, Tag } from '../components/ui'
import { Card } from '../components/CveCard'
import { parseVector } from '../lib/cvss'
import { fmtDate, fmtEpss, fmtPercentile, productPath, vendorPath } from '../lib/format'
import { readOrigin } from '../lib/origin'
import { severityLabel, severityText } from '../lib/severity'
import { Gauge } from '../components/Gauge'
import { describeVersions, fixedVersions } from '../lib/versions'

const link = 'text-amber-300 hover:text-amber-200'

export function CveDetailPage() {
  const { id = '' } = useParams()
  const query = useQuery({ queryKey: ['cve', id], queryFn: () => api.getCve(id) })
  // The first crumb is the list page the user came from, with its filters;
  // the shell's root crumb already leads to the explorer itself.
  const origin = readOrigin()
  const fromExplorer = !origin || origin.to === '/cves' || origin.to.startsWith('/cves?')
  const crumbs = [...(fromExplorer ? [] : [origin]), { label: id.toUpperCase() }]
  const url = `https://www.cve.org/CVERecord?id=${id.toUpperCase()}`

  if (query.isPending) return <CveShell title={id.toUpperCase()} crumbs={crumbs} url={url}><Loading /></CveShell>
  if (query.isError) {
    return <CveShell title={id.toUpperCase()} crumbs={crumbs} url={url}>{query.error instanceof ApiError && query.error.status === 404 ? <NotYetPublished id={id.toUpperCase()} /> : <ErrorPanel error={query.error} />}</CveShell>
  }
  const c = query.data

  return (
    <CveShell title="Vulnerability record" subtitle="The CVE record enriched with NVD, CISA KEV, EPSS, public exploits, detections — and mapped into the knowledge base." crumbs={crumbs} url={url}>
      <Header c={c} />
      {c.state !== 'REJECTED' && <AssessmentBanner c={c} />}
      <KeyFacts c={c} />
      <CveTabs c={c} />
    </CveShell>
  )
}

type TabKey = 'overview' | 'library' | 'detection' | 'remediation' | 'exploits' | 'intel' | 'technical' | 'history' | 'references'

const TABS: [TabKey, string, LucideIcon][] = [
  ['overview', 'Overview', LayoutDashboard],
  ['library', 'Knowledge base', BookOpen],
  ['detection', 'Detection', Radar],
  ['remediation', 'Remediation', Wrench],
  ['exploits', 'Exploits', Bomb],
  ['intel', 'Reports & news', Newspaper],
  ['technical', 'CVSS & affected', SlidersHorizontal],
  ['history', 'History', RotateCcw],
  ['references', 'References', Link2],
]

// Overview holds the basics; each other tab covers one area in depth and
// only loads its data when opened. The tab lives in the URL (?tab=) so a
// link can open it directly.
function CveTabs({ c }: { c: CveDetail }) {
  const [params, setParams] = useSearchParams()
  const navRef = useRef<HTMLDivElement>(null)
  // stuck: the bar is pinned to the top, so the page header has scrolled
  // away and the bar shows which CVE this is.
  const [stuck, setStuck] = useState(false)
  useEffect(() => {
    const bar = navRef.current
    if (!bar) return
    const check = () => setStuck(window.scrollY > 0 && bar.getBoundingClientRect().top <= parseFloat(getComputedStyle(bar).top) + 0.5)
    check()
    window.addEventListener('scroll', check, { passive: true })
    window.addEventListener('resize', check)
    return () => {
      window.removeEventListener('scroll', check)
      window.removeEventListener('resize', check)
    }
  }, [])
  // The ATT&CK tab became part of Library; old ?tab=attack links land there.
  const raw = params.get('tab') === 'attack' ? 'library' : params.get('tab')
  const tab = TABS.find(([k]) => k === raw)?.[0] ?? 'overview'
  const open = (k: TabKey) => {
    setParams(k === 'overview' ? {} : { tab: k }, { replace: true })
    const nav = navRef.current
    if (nav && nav.getBoundingClientRect().top < 0) nav.scrollIntoView({ block: 'start' })
  }
  const counts: Partial<Record<TabKey, number>> = { exploits: c.exploits.length, references: c.references.length }

  return (
    <>
      <div ref={navRef} className="sticky top-14 z-20 -mx-1 flex scroll-mt-14 flex-col border-b border-zinc-800 bg-zinc-950/95 px-1 backdrop-blur lg:top-0 lg:scroll-mt-0">
        {stuck && <StuckIdentity c={c} />}
        {/* Tabs scroll sideways on narrow screens; the scrollbar is hidden
            and vertical overflow clipped so no stray scrollbar appears. */}
        <nav role="tablist" className="no-scrollbar flex min-w-0 flex-1 gap-1 overflow-x-auto overflow-y-hidden">
          {TABS.map(([k, label, Icon]) => (
            <button
              key={k}
              role="tab"
              aria-selected={tab === k}
              onClick={() => open(k)}
              className={`my-2 flex shrink-0 items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-sm whitespace-nowrap transition-colors ${tab === k ? 'bg-amber-500/15 font-medium text-white ring-1 ring-amber-400/50' : 'text-zinc-400 hover:bg-zinc-900 hover:text-zinc-200'}`}
            >
              <Icon className={`h-4 w-4 ${tab === k ? 'text-amber-400' : 'text-zinc-500'}`} />
              {label}
              {counts[k] ? <span className="rounded-full bg-zinc-800 px-1.5 text-[11px] text-zinc-400 tabular-nums">{counts[k]}</span> : null}
            </button>
          ))}
        </nav>
      </div>

      {tab === 'overview' && (
        <div className="grid gap-6 lg:grid-cols-3">
          <div className="min-w-0 space-y-6 lg:col-span-2">
            <Card title="Description">
              <p className="leading-relaxed whitespace-pre-line text-zinc-200">{c.description?.trim().replace(/\n\s*\n\s*(\n\s*)+/g, '\n\n') ?? 'No description.'}</p>
            </Card>
            {c.state !== 'REJECTED' && <AtAGlance c={c} onOpen={open} />}
            <TimelineCard c={c} />
          </div>
          <div className="min-w-0 space-y-6">
            <SignalCard c={c} />
            <WeaknessCard c={c} />
            {c.kev && <KevCard c={c} />}
            {c.euvd && (
              <Card title="ENISA EUVD">
                <dl className="grid grid-cols-2 gap-y-1 text-sm">
                  <dt className="text-zinc-500">Status</dt>
                  <dd className="font-medium text-red-300">Exploited</dd>
                  <dt className="text-zinc-500">Exploited since</dt>
                  <dd>{fmtDate(c.euvd.exploited_since)}</dd>
                  <dt className="text-zinc-500">EUVD ID</dt>
                  <dd><a href={`https://euvd.enisa.europa.eu/vulnerability/${c.euvd.euvd_id}`} target="_blank" rel="noreferrer" className={`font-mono text-xs ${link}`}>{c.euvd.euvd_id}</a></dd>
                </dl>
              </Card>
            )}
            {c.vulncheck && <VulnCheckCard c={c} />}
            <EpssCard c={c} />
            {c.ssvc && (
              <Card title="CISA SSVC">
                <dl className="grid grid-cols-2 gap-y-1 text-sm">
                  <dt className="text-zinc-500">Exploitation</dt>
                  <dd className="font-medium capitalize">{c.ssvc.exploitation ?? '—'}</dd>
                  <dt className="text-zinc-500">Automatable</dt>
                  <dd className="font-medium capitalize">{c.ssvc.automatable ?? '—'}</dd>
                  <dt className="text-zinc-500">Technical impact</dt>
                  <dd className="font-medium capitalize">{c.ssvc.technical_impact ?? '—'}</dd>
                </dl>
              </Card>
            )}
            <Card title="Record">
              <dl className="grid grid-cols-2 gap-y-1 text-sm">
                <dt className="text-zinc-500">Assigner (CNA)</dt>
                <dd>{c.assigner ?? '—'}</dd>
                <dt className="text-zinc-500">Reserved</dt>
                <dd>{fmtDate(c.date_reserved)}</dd>
                <dt className="text-zinc-500">NVD status</dt>
                <dd>{c.nvd_status ?? 'not in NVD'}</dd>
                <dt className="text-zinc-500">NVD modified</dt>
                <dd>{fmtDate(c.nvd_last_modified)}</dd>
                <dt className="text-zinc-500">Severity from</dt>
                <dd className="font-mono text-xs">{c.severity_source ?? '—'}</dd>
              </dl>
              <div className="mt-3 flex flex-wrap gap-3 text-sm">
                <ExtLink href={`https://www.cve.org/CVERecord?id=${c.id}`}>cve.org</ExtLink>
                <ExtLink href={`https://nvd.nist.gov/vuln/detail/${c.id}`}>NVD</ExtLink>
                <ExtLink href={`https://github.com/search?q=${c.id}&type=repositories`}>GitHub search</ExtLink>
              </div>
            </Card>
          </div>
        </div>
      )}
      {tab === 'library' && <CveLibraryTab id={c.id} />}
      {tab === 'detection' && <DetectionCard c={c} />}
      {tab === 'history' && <HistoryCard id={c.id} />}
      {tab === 'remediation' && (
        <div className="space-y-6">
          <RemediationCard c={c} />
          <DebianCard c={c} />
          <CommitsCard id={c.id} />
          <VendorAdvisoriesCard id={c.id} />
        </div>
      )}
      {tab === 'exploits' && <ExploitsCard c={c} />}
      {tab === 'intel' && (
        <div className="space-y-6">
          <ThreatIntelCard id={c.id} />
          <ReportsCard id={c.id} />
          <NewsCard id={c.id} />
          <RelatedCard id={c.id} />
        </div>
      )}
      {tab === 'technical' && (
        <div className="space-y-6">
          <CvssCard c={c} />
          <AffectedCard affected={c.affected} notAffected={c.not_affected} />
          <AdvisoryCard c={c} />
        </div>
      )}
      {tab === 'references' && (c.references.length ? <ReferencesCard refs={c.references} /> : <Card title="References"><p className="text-sm text-zinc-500">No references.</p></Card>)}
    </>
  )
}

// One line per question an analyst asks first, each opening the tab with
// the detail.
function AtAGlance({ c, onOpen }: { c: CveDetail; onOpen: (tab: TabKey) => void }) {
  const det = useDetection(c.id)
  const articles = useArticles(c.id)
  const atk = useAttack(c.id)
  const exploitTechniques = (atk.data?.mappings ?? []).filter((m) => m.mapping_type === 'exploitation_technique' || m.mapping_type === 'primary_impact')
  const capecTechniques = [...new Map((atk.data?.capec ?? []).flatMap((p) => p.attack).map((t) => [t.id, t])).values()]
  const attackSummary: ReactNode = atk.isPending
    ? 'Loading…'
    : exploitTechniques.length
      ? exploitTechniques.slice(0, 3).map((m) => `${m.technique_id} ${m.technique_name}`).join(' · ')
      : capecTechniques.length
        ? <>{capecTechniques.slice(0, 3).map((t) => `${t.id} ${t.name}`).join(' · ')}<span className="text-zinc-500"> (via CAPEC)</span></>
        : 'No mapping'
  const best = c.cvss.v4 ?? c.cvss.v3 ?? c.cvss.v2
  const parts = best ? parseVector(best.version, best.vector) : []
  const val = (k: string) => parts.find((p) => p.key === k)?.label
  const how = best
    ? [val('AV') && `${val('AV')} attack`, val('PR') && `${val('PR') === 'None' ? 'no' : val('PR')?.toLowerCase()} privileges`, val('UI') && `user interaction ${val('UI')?.toLowerCase()}`, val('AC') && `${val('AC')?.toLowerCase()} complexity`].filter(Boolean).join(' · ')
    : null
  const vendors = new Set(c.affected.map((a) => a.vendor_label || a.vendor).filter(Boolean))
  const products = [...new Set(c.affected.map((a) => a.product_label || a.product).filter(Boolean))]
  const rules = det.data?.rules ?? []
  const scanCount = c.exploits.filter((e) => e.source === 'nuclei' || (e.source === 'metasploit' && (e.meta?.check || e.source_ref.includes('/scanner/')))).length + rules.filter((r) => r.source === 'nmap' || r.source === 'greenbone').length
  const ids = rules.filter((r) => r.source === 'suricata' || r.source === 'snort').length
  const sigma = rules.filter((r) => r.source === 'sigma' || r.source === 'splunk' || r.source === 'elastic').length
  const yara = rules.filter((r) => r.source === 'yara').length
  const fixes = fixesByProduct(c.affected)
  const pocs = c.exploits.filter((e) => e.source === 'github').length
  const modules = c.exploits.filter((e) => e.source !== 'github' && e.source !== 'trickest').length

  const rows: [string, ReactNode, TabKey][] = [
    ['What', <>{c.cwes.length ? c.cwes.map((w) => w.name ?? w.id).join('; ') : 'Weakness not classified'}{how && <div className="text-xs text-zinc-500">{how}</div>}</>, 'technical'],
    ['Affected', products.length ? <>{products.slice(0, 4).join(', ')}{products.length > 4 && <span className="text-zinc-500"> +{products.length - 4} more</span>}<span className="text-zinc-500"> · {vendors.size} vendor{vendors.size === 1 ? '' : 's'}</span></> : 'No products listed', 'technical'],
    ['Exploitation', <>{exploitationLabel[c.assessment.exploitation]}{c.kev && <> · in CISA KEV since {fmtDate(c.kev.date_added)}</>}{c.euvd && <> · ENISA EUVD exploited{c.euvd.exploited_since && <> since {fmtDate(c.euvd.exploited_since)}</>}</>}{!c.kev && !c.euvd && c.vulncheck && <> · in VulnCheck KEV{c.vulncheck.date_added && <> since {fmtDate(c.vulncheck.date_added)}</>}</>}{(c.kev?.known_ransomware_use === 'Known' || c.vulncheck?.ransomware) && <> · used by ransomware</>}{(modules || pocs) ? <span className="text-zinc-500"> · {modules} module{modules === 1 ? '' : 's'}, {pocs} GitHub PoC{pocs === 1 ? '' : 's'}</span> : null}</>, 'exploits'],
    ['ATT&CK', attackSummary, 'library'],
    ['Detect', det.isPending ? 'Loading…' : (scanCount || ids || sigma || yara) ? [scanCount && `${scanCount} active check${scanCount === 1 ? '' : 's'}`, ids && `${ids} network rule${ids === 1 ? '' : 's'}`, sigma && `${sigma} log / SIEM rule${sigma === 1 ? '' : 's'}`, yara && `${yara} YARA rule${yara === 1 ? '' : 's'}`].filter(Boolean).join(' · ') : 'No ready-made rule; version checks and hunting hints available', 'detection'],
    ['Fix', fixes.length ? `Fixed versions listed for ${fixes.length} product${fixes.length === 1 ? '' : 's'}` : c.advisory.solutions.length ? 'Vendor solution published' : c.advisory.workarounds.length ? 'Workaround only' : 'No fix listed in the record; check vendor advisories', 'remediation'],
    ['Coverage', articles.isPending ? 'Loading…' : `${articles.data?.items.length ?? 0} article${articles.data?.items.length === 1 ? '' : 's'} in our feeds`, 'intel'],
  ]
  return (
    <Card title="At a glance">
      <dl className="divide-y divide-zinc-800/70 text-sm">
        {rows.map(([label, value, target]) => (
          // Phones: label and "Details" on one line, the value below.
          <div key={label} className="grid grid-cols-[1fr_auto] items-baseline gap-x-3 gap-y-0.5 py-2 first:pt-0 last:pb-0 sm:grid-cols-[6.5rem_1fr_auto]">
            <dt className="text-xs font-semibold tracking-wider text-zinc-500 uppercase">{label}</dt>
            <dd className="col-span-2 min-w-0 text-zinc-200 max-sm:order-last sm:col-span-1">{value}</dd>
            <button className={`text-xs ${link}`} onClick={() => onOpen(target)}>Details →</button>
          </div>
        ))}
      </dl>
    </Card>
  )
}

function ExtLink({ href, children }: { href: string; children: ReactNode }) {
  return (
    <a href={href} target="_blank" rel="noreferrer" className={`inline-flex items-center gap-1 ${link}`}>
      {children}
      <ExternalLink className="h-3 w-3" />
    </a>
  )
}

// StuckIdentity names the CVE above the tabs once the bar is pinned and
// the page header has scrolled away (its own row, so every tab still fits);
// clicking it returns to the top.
function StuckIdentity({ c }: { c: CveDetail }) {
  const best = c.cvss.v4 ?? c.cvss.v3 ?? c.cvss.v2
  const p = c.assessment.priority
  return (
    <button
      onClick={() => window.scrollTo({ top: 0, behavior: 'smooth' })}
      title="Back to top"
      className="group flex min-w-0 items-center gap-2 border-b border-zinc-800/70 px-1 py-1.5 text-left"
    >
      <span className="shrink-0 font-mono text-sm font-semibold text-white">{c.id}</span>
      {c.state === 'REJECTED' ? <Tag>Rejected</Tag> : <SeverityBadge severity={c.severity} score={best?.score} />}
      {c.kev && <KevTag />}
      {p && <span className={`shrink-0 text-xs font-semibold ${priorityInfo[p].text}`}>{p}</span>}
      {c.title && <span className="min-w-0 truncate text-sm text-zinc-400 max-sm:hidden">{c.title}</span>}
      <ArrowUp className="ml-auto h-3.5 w-3.5 shrink-0 text-zinc-600 group-hover:text-zinc-300" />
    </button>
  )
}

const sevTone: Record<string, Tone> = { CRITICAL: 'red', HIGH: 'orange', MEDIUM: 'amber', LOW: 'sky' }

// One entry per product. Sources repeat each other, and a bare package name
// ("xz") is left out when another source names its vendor too.
function distinctProducts(affected: Affected[]): Affected[] {
  const withVendor = new Set(affected.filter((a) => a.vendor).map((a) => a.product))
  return [...new Map(affected.filter((a) => a.product && (a.vendor || !withVendor.has(a.product))).map((a) => [`${a.vendor}/${a.product}`, a])).values()]
}

// Header: the CVE's identity card — status badges, aliases, dates, and links
// into the vendors, products and weaknesses it belongs to.
function Header({ c }: { c: CveDetail }) {
  const best = c.cvss.v4 ?? c.cvss.v3 ?? c.cvss.v2
  const tone = c.state === 'REJECTED' ? 'zinc' : sevTone[c.severity] ?? 'zinc'
  const products = distinctProducts(c.affected)
  return (
    <section className="relative overflow-hidden rounded-xl border border-zinc-800 bg-gradient-to-br from-zinc-900/80 to-zinc-950 p-5">
      <span className={`absolute inset-y-0 left-0 w-1 ${TONE[tone].bar}`} />
      <div className="flex flex-col gap-5 sm:flex-row">
        <IconTile icon={Bug} tone={tone} size="xl" />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="font-mono text-2xl font-bold tracking-tight text-white">{c.id}</h1>
            {c.state === 'REJECTED' ? <Tag>Rejected</Tag> : <SeverityBadge severity={c.severity} score={best?.score} />}
            {c.kev && <KevTag />}
            {c.kev?.known_ransomware_use === 'Known' && <RansomwareTag />}
            {c.euvd && !c.kev && <Tag tone="red" title="Listed as exploited in ENISA's EU Vulnerability Database">EUVD exploited</Tag>}
            {c.vulncheck && !c.kev && !c.euvd && <Tag tone="red" title="Listed in VulnCheck KEV: exploitation reported publicly or seen by VulnCheck's canaries">VulnCheck KEV</Tag>}
            {c.vulncheck?.ransomware && c.kev?.known_ransomware_use !== 'Known' && <RansomwareTag />}
            {c.has_exploit && <ExploitTag />}
          </div>
          {c.title && <p className="mt-1.5 text-lg text-zinc-100">{c.title}</p>}
          {c.aliases.length > 0 && (
            <p className="mt-1 text-sm text-zinc-400">Also known as {c.aliases.map((a, i) => <span key={a}>{i > 0 && ', '}<span className="font-medium text-zinc-200">{a}</span></span>)}</p>
          )}
          <p className="mt-1.5 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-zinc-500">
            <span className="inline-flex items-center gap-1.5"><CalendarDays className="h-3.5 w-3.5" />Published <span className="text-zinc-300">{fmtDate(c.date_published)}</span></span>
            <span>Updated <span className="text-zinc-300">{fmtDate(c.date_updated)}</span></span>
            {c.assigner && <span>CNA <span className="text-zinc-300">{c.assigner}</span></span>}
          </p>
          {(products.length > 0 || c.cwes.length > 0) && (
            <div className="mt-4 grid gap-3 border-t border-zinc-800/70 pt-4 md:grid-cols-2">
              {products.length > 0 && (
                <div className="min-w-0">
                  <div className="mb-1.5 flex items-center gap-1.5 text-[11px] font-semibold tracking-wider text-zinc-500 uppercase"><Package className="h-3.5 w-3.5 text-amber-400" />Affects</div>
                  <div className="flex flex-wrap gap-1.5">
                    {products.slice(0, 6).map((a) => (
                      <span key={`${a.vendor}/${a.product}`} className="inline-flex items-center overflow-hidden rounded-full text-xs ring-1 ring-zinc-700">
                        {a.vendor ? (
                          <>
                            <Link to={vendorPath(a.vendor)} className="bg-zinc-800/80 px-2 py-0.5 text-zinc-400 hover:text-white">{a.vendor_label || a.vendor}</Link>
                            <Link to={productPath(a.vendor, a.product)} className="bg-amber-500/10 px-2 py-0.5 font-medium text-amber-200 hover:bg-amber-500/20">{a.product_label || a.product}</Link>
                          </>
                        ) : (
                          <span className="bg-amber-500/10 px-2 py-0.5 font-medium text-amber-200">{a.product_label || a.product}</span>
                        )}
                      </span>
                    ))}
                    {products.length > 6 && <span className="self-center text-xs text-zinc-500">+{products.length - 6} more</span>}
                  </div>
                </div>
              )}
              {c.cwes.length > 0 && (
                <div className="min-w-0">
                  <div className="mb-1.5 flex items-center gap-1.5 text-[11px] font-semibold tracking-wider text-zinc-500 uppercase"><Bug className="h-3.5 w-3.5 text-rose-400" />Weakness</div>
                  <div className="flex flex-wrap gap-1.5">
                    {c.cwes.map((w) => (
                      <Link key={w.id} to={`/cwe/${w.id}`} title={w.name ?? undefined} className="inline-flex max-w-full items-center gap-1.5 rounded-full bg-rose-500/10 px-2.5 py-0.5 text-xs text-rose-200 ring-1 ring-rose-500/25 hover:bg-rose-500/20">
                        <span className="font-mono font-semibold whitespace-nowrap">{w.id}</span>{w.name && <span className="truncate text-rose-200/70">{w.name}</span>}
                      </Link>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </section>
  )
}

const sevStroke: Record<string, string> = {
  CRITICAL: '#f87171', HIGH: '#fb923c', MEDIUM: '#fbbf24', LOW: '#38bdf8', NONE: '#71717a', UNKNOWN: '#71717a',
}

// SignalCard shows the CVE's CVSS as a radial gauge plus the priority and
// exploitation at a glance (SOCRadar-style).
function SignalCard({ c }: { c: CveDetail }) {
  const best = c.cvss.v4 ?? c.cvss.v3 ?? c.cvss.v2
  const score = best?.score ?? 0
  const stroke = sevStroke[c.severity] ?? '#71717a'
  const p = c.assessment.priority
  return (
    <Card title="Signal">
      <Gauge value={score} max={10} display={best ? score.toFixed(1) : '—'} caption={best ? `CVSS v${best.version}` : 'CVSS'} color={stroke} risk={severityLabel(c.severity)} />
      <div className="mt-3 space-y-1 text-center text-sm">
        {p && <div className={`font-medium ${priorityInfo[p].text}`}>{p} · {priorityInfo[p].label}</div>}
        <div className="text-zinc-400">{exploitationLabel[c.assessment.exploitation]}</div>
      </div>
      {c.epss && <EpssMeter score={c.epss.score} percentile={c.epss.percentile} />}
    </Card>
  )
}

// EpssMeter draws the EPSS exploit-probability as a thin bar, coloured by how
// high the probability is, with the percentile underneath.
function EpssMeter({ score, percentile }: { score: number; percentile: number }) {
  const pct = Math.round(score * 100)
  const color = score >= 0.5 ? '#d13d43' : score >= 0.1 ? '#e8833a' : '#22b8cf'
  return (
    <div className="mt-4 border-t border-zinc-800 pt-3">
      <div className="flex items-baseline justify-between text-[11px] tracking-wider text-zinc-500 uppercase">
        <span>EPSS · exploit probability</span>
        <span className="font-semibold text-zinc-200 tabular-nums">{fmtEpss(score)}</span>
      </div>
      <div className="mt-1.5 h-2 overflow-hidden rounded-full bg-zinc-800">
        <div className="h-full rounded-full" style={{ width: `${Math.max(2, pct)}%`, background: color }} />
      </div>
      <div className="mt-1 text-[11px] text-zinc-500">{fmtPercentile(percentile)} of all CVEs · next 30 days</div>
    </div>
  )
}

const priorityInfo = {
  P1: { label: 'Patch now', tone: 'border-red-400/30 bg-red-500/[0.07]', text: 'text-red-200', Icon: ShieldAlert },
  P2: { label: 'Patch soon', tone: 'border-orange-400/30 bg-orange-500/[0.07]', text: 'text-orange-200', Icon: AlertTriangle },
  P3: { label: 'Plan to patch', tone: 'border-amber-400/25 bg-amber-500/[0.05]', text: 'text-amber-100', Icon: ShieldQuestion },
  P4: { label: 'Monitor', tone: 'border-zinc-700 bg-zinc-900', text: 'text-zinc-200', Icon: ShieldCheck },
}

const exploitationLabel = {
  active: 'Exploited in the wild',
  poc: 'Public exploit code',
  none: 'No known exploitation',
}

// Pahredar's heuristic priority (backend internal/api/cves.go assess()).
function AssessmentBanner({ c }: { c: CveDetail }) {
  const p = c.assessment.priority
  if (!p) return null
  const info = priorityInfo[p]
  return (
    <div className={`flex flex-wrap items-start gap-4 rounded-lg border p-4 ${info.tone}`}>
      <info.Icon className={`mt-0.5 h-6 w-6 shrink-0 ${info.text}`} />
      <div className="min-w-0 flex-1">
        <div className={`flex flex-wrap items-baseline gap-x-3 text-base font-semibold ${info.text}`}>
          <span>{p} · {info.label}</span>
          <span className="text-sm font-normal text-zinc-400">{exploitationLabel[c.assessment.exploitation]}</span>
        </div>
        <ul className="mt-1 flex flex-wrap gap-x-4 gap-y-0.5 text-sm text-zinc-300">
          {c.assessment.reasons.map((r) => <li key={r}>• {r}</li>)}
        </ul>
      </div>
      <span className="text-xs text-zinc-500" title="P1: in KEV or SSVC active. P2: EPSS ≥ 10%, or public exploit with CVSS ≥ 7. P3: CVSS ≥ 7 or public exploit. P4: otherwise.">
        How is this decided?
      </span>
    </div>
  )
}

function KeyFacts({ c }: { c: CveDetail }) {
  const best = c.cvss.v4 ?? c.cvss.v3 ?? c.cvss.v2
  const pocs = c.exploits.filter((e) => e.source === 'github').length
  const modules = c.exploits.filter((e) => e.source !== 'github' && e.source !== 'trickest').length
  const facts: [string, ReactNode, LucideIcon, Tone][] = [
    ['CVSS', best ? <span className={severityText[c.severity]}>{best.score.toFixed(1)} <span className="text-xs text-zinc-500">v{best.version}</span></span> : '—', Gauge2, sevTone[c.severity] ?? 'zinc'],
    ['EPSS', c.epss ? <span title={`${fmtPercentile(c.epss.percentile)} of all CVEs`}>{fmtEpss(c.epss.score)}</span> : '—', TrendingUp, 'orange'],
    [c.kev ? 'In CISA KEV since' : 'CISA KEV', c.kev ? fmtDate(c.kev.date_added) : <span className="text-zinc-500">not listed</span>, AlertTriangle, c.kev ? 'red' : 'zinc'],
    ['Exploit modules', modules || '—', Bomb, 'rose'],
    ['GitHub PoCs', pocs || '—', CodeXml, 'violet'],
    ['Products', distinctProducts(c.affected).length || '—', Package, 'amber'],
  ]
  return (
    <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
      {facts.map(([label, value, Icon, tone]) => (
        <div key={label} className="flex items-center gap-3 rounded-xl border border-zinc-800 bg-zinc-900/50 px-4 py-3.5">
          <IconTile icon={Icon} tone={tone} size="sm" />
          <div className="min-w-0">
            <div className="truncate text-base font-semibold text-zinc-100">{value}</div>
            <div className="truncate text-[11px] tracking-wide text-zinc-500 uppercase">{label}</div>
          </div>
        </div>
      ))}
    </div>
  )
}

// References whose tags mark them as fixes or official guidance.
const REMEDIATION_TAGS = ['patch', 'vendor-advisory', 'vendor advisory', 'mitigation', 'release-notes', 'release notes']
const isRemediation = (r: Reference) => (r.tags ?? []).some((t) => REMEDIATION_TAGS.includes(t.toLowerCase()))

// Fixed versions per affected product, from the CVE record and NVD. Products
// with no fixed version listed are left out.
function fixesByProduct(affected: Affected[]): { product: string; vendor: string; versions: string[] }[] {
  const byKey = new Map<string, { product: string; vendor: string; versions: Set<string> }>()
  for (const a of affected) {
    const fixed = fixedVersions(a)
    if (!fixed.length) continue
    const key = `${a.vendor}/${a.product}`
    const entry = byKey.get(key) ?? { product: a.product_label || a.product, vendor: a.vendor_label || a.vendor, versions: new Set<string>() }
    fixed.forEach((v) => entry.versions.add(v))
    byKey.set(key, entry)
  }
  return [...byKey.values()].map((e) => ({ ...e, versions: [...e.versions] }))
}

function RemediationCard({ c }: { c: CveDetail }) {
  const refs = c.references.filter(isRemediation)
  const { solutions, workarounds } = c.advisory
  const fixes = fixesByProduct(c.affected)
  if (!solutions.length && !workarounds.length && !refs.length && !c.kev?.required_action && !fixes.length) {
    return (
      <Card title="Remediation">
        <p className="text-sm text-zinc-500">No fix, workaround, or vendor advisory has been published in the CVE record or NVD references.</p>
      </Card>
    )
  }
  return (
    <Card title="Remediation">
      <div className="space-y-4 text-sm">
        {fixes.length > 0 && (
          <div>
            <div className="mb-1 text-xs font-semibold tracking-wider text-zinc-500 uppercase">Fixed versions</div>
            <ul className="space-y-1">
              {fixes.slice(0, 12).map((f) => (
                <li key={f.vendor + f.product} className="flex flex-wrap items-baseline gap-x-2">
                  <span className="text-zinc-300">{f.product}</span>
                  <span className="text-xs text-zinc-500">{f.vendor}</span>
                  <span className="text-zinc-500">→ upgrade to</span>
                  <span className="font-mono text-xs text-emerald-300">{f.versions.slice(0, 8).join(', ')}{f.versions.length > 8 ? ` +${f.versions.length - 8} more` : ''}</span>
                </li>
              ))}
            </ul>
            {fixes.length > 12 && <p className="mt-1 text-xs text-zinc-500">+ {fixes.length - 12} more products; see Affected products.</p>}
            <p className="mt-1 text-xs text-zinc-500">The first version outside each affected range, per branch. Check the vendor advisory for the build that applies to you.</p>
          </div>
        )}
        {solutions.length > 0 && <TextBlock label="Solution (from the CNA)" items={solutions} />}
        {workarounds.length > 0 && <TextBlock label="Workaround" items={workarounds} />}
        {c.kev?.required_action && <TextBlock label="CISA required action" items={[c.kev.required_action]} />}
        {refs.length > 0 && (
          <div>
            <div className="mb-1 text-xs font-semibold tracking-wider text-zinc-500 uppercase">Patches and advisories</div>
            <ul className="space-y-1">
              {refs.map((r) => (
                <li key={r.url} className="flex flex-wrap items-baseline gap-2">
                  <a href={r.url} target="_blank" rel="noreferrer" className={`break-all ${link}`}>{r.name && r.name !== r.url ? r.name : r.url}</a>
                  {(r.tags ?? []).filter((t) => REMEDIATION_TAGS.includes(t.toLowerCase())).map((t) => <Tag key={t} tone="cyan">{t.toLowerCase()}</Tag>)}
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </Card>
  )
}

function TextBlock({ label, items }: { label: string; items: string[] }) {
  return (
    <div>
      <div className="mb-1 text-xs font-semibold tracking-wider text-zinc-500 uppercase">{label}</div>
      {items.map((t, i) => <p key={i} className="leading-relaxed whitespace-pre-line text-zinc-200">{t}</p>)}
    </div>
  )
}

const providerLabel = { cna: 'CNA', adp: 'CISA ADP', nvd: 'NVD' }

function CvssCard({ c }: { c: CveDetail }) {
  const effective = [c.cvss.v4, c.cvss.v3, c.cvss.v2].filter((m): m is Metric => m != null)
  const [selected, setSelected] = useState(0)
  if (c.metrics.length === 0) {
    return <Card title="CVSS"><p className="text-sm text-zinc-500">No CVSS scores from any provider yet.</p></Card>
  }
  const m = effective[selected] ?? effective[0]
  return (
    <Card title="CVSS">
      <div className="mb-3 flex flex-wrap gap-2">
        {effective.map((e, i) => (
          <button key={e.version} onClick={() => setSelected(i)}
            className={`rounded-md border px-2.5 py-1 text-sm ${i === selected ? 'border-amber-400/40 bg-amber-500/10 text-amber-100' : 'border-zinc-800 text-zinc-400 hover:text-zinc-200'}`}>
            v{e.version} · <span className="font-semibold">{e.score.toFixed(1)}</span> · {providerLabel[e.provider]}
          </button>
        ))}
      </div>
      {m && (
        <>
          <div className="mb-2 font-mono text-xs break-all text-zinc-500">{m.vector}</div>
          <dl className="grid grid-cols-1 gap-x-6 gap-y-1 text-sm sm:grid-cols-2">
            {parseVector(m.version, m.vector).map((p) => (
              <div key={p.key} className="flex justify-between gap-2 border-b border-zinc-800 py-0.5">
                <dt className="text-zinc-500">{p.name}</dt>
                <dd className="font-medium">{p.label}</dd>
              </div>
            ))}
          </dl>
        </>
      )}
      {c.metrics.length > 1 && (
        <details className="mt-4 text-sm">
          <summary className="cursor-pointer text-zinc-500">All {c.metrics.length} scores by provider</summary>
          <table className="mt-2 w-full">
            <tbody>
              {c.metrics.map((x, i) => (
                <tr key={i} className="border-b border-zinc-800">
                  <td className="py-1 pr-2">{providerLabel[x.provider]}</td>
                  <td className="py-1 pr-2 text-zinc-500">{x.provider_name}</td>
                  <td className="py-1 pr-2">v{x.version}</td>
                  <td className="py-1 pr-2"><SeverityBadge severity={x.severity} score={x.score} /></td>
                  <td className="py-1 font-mono text-xs break-all text-zinc-500">{x.vector}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </details>
      )}
    </Card>
  )
}

// Products the record names as checked and not affected: an answer in itself
// for someone running one of them.
function NotAffectedList({ items }: { items: NotAffected[] }) {
  const [showAll, setShowAll] = useState(false)
  if (items.length === 0) return null
  const shown = showAll ? items : items.slice(0, 12)
  return (
    <div className="mt-4 border-t border-zinc-800 pt-3 text-sm">
      <div className="mb-1 text-[11px] font-semibold tracking-wider text-emerald-400 uppercase">Not affected ({items.length})</div>
      <p className="text-zinc-400">
        {shown.map((p) => p.product_label || p.product).join(' · ')}
        {items.length > shown.length && <button className={`ml-2 ${link}`} onClick={() => setShowAll(true)}>Show all {items.length}</button>}
      </p>
      <p className="mt-1 text-xs text-zinc-500">The CVE record lists these as checked and not affected.</p>
    </div>
  )
}

function AffectedCard({ affected, notAffected }: { affected: Affected[]; notAffected: NotAffected[] }) {
  const [showAll, setShowAll] = useState(false)
  if (affected.length === 0) {
    return (
      <Card title="Affected products">
        <p className="text-sm text-zinc-500">No affected products listed.</p>
        <NotAffectedList items={notAffected} />
      </Card>
    )
  }
  const shown = showAll ? affected : affected.slice(0, 15)
  return (
    <Card title={`Affected products (${affected.length})`}>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[640px] text-sm">
          <thead>
            <tr className="border-b border-zinc-800 text-left text-[11px] font-semibold tracking-wider text-zinc-500 uppercase">
              <th className="py-1.5 pr-3">Source</th>
              <th className="py-1.5 pr-3">Vendor</th>
              <th className="py-1.5 pr-3">Product</th>
              <th className="py-1.5 pr-3">Affected versions</th>
              <th className="py-1.5">Fixed in</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((a, i) => {
              const versions = describeVersions(a)
              const fixed = fixedVersions(a)
              return (
                <tr key={i} className="border-b border-zinc-800/60 align-top">
                  <td className="py-1.5 pr-3 text-zinc-500">{providerLabel[a.source]}</td>
                  <td className="py-1.5 pr-3">
                    {a.vendor ? <Link className={link} to={vendorPath(a.vendor)}>{a.vendor_label || a.vendor}</Link> : '—'}
                  </td>
                  <td className="py-1.5 pr-3">
                    {a.vendor ? <Link className={link} to={productPath(a.vendor, a.product)}>{a.product_label || a.product}</Link> : a.product_label || a.product}
                  </td>
                  <td className="py-1.5 pr-3 font-mono text-xs text-zinc-300">
                    {versions.slice(0, 6).join(', ') || '—'}
                    {versions.length > 6 && <span className="text-zinc-500"> +{versions.length - 6} more</span>}
                  </td>
                  <td className="py-1.5 font-mono text-xs text-emerald-300">
                    {fixed.slice(0, 4).join(', ') || <span className="text-zinc-600">not listed</span>}
                    {fixed.length > 4 && <span className="text-zinc-500"> +{fixed.length - 4}</span>}
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
      {affected.length > shown.length && (
        <button className={`mt-2 text-sm ${link}`} onClick={() => setShowAll(true)}>Show all {affected.length}</button>
      )}
      <NotAffectedList items={notAffected} />
    </Card>
  )
}

const exploitSource = { exploitdb: 'Exploit-DB', metasploit: 'Metasploit', nuclei: 'Nuclei', github: 'GitHub', trickest: 'Reference' }

function ExploitsCard({ c }: { c: CveDetail }) {
  const [showAllPocs, setShowAllPocs] = useState(false)
  const [showAllRefs, setShowAllRefs] = useState(false)
  const [showAllXdb, setShowAllXdb] = useState(false)
  const modules = c.exploits.filter((e) => e.source !== 'github' && e.source !== 'trickest')
  const pocs = c.exploits.filter((e) => e.source === 'github')
  const writeups = c.exploits.filter((e) => e.source === 'trickest')
  // VulnCheck XDB repositories that PoC-in-GitHub does not already list.
  const known = new Set(pocs.map((e) => `https://github.com/${e.source_ref}`.toLowerCase()))
  const xdb = (c.vulncheck?.xdb ?? []).filter((x) => !x.repo || !known.has(x.repo.toLowerCase()))
  const statements = c.advisory.exploit_statements
  if (!modules.length && !pocs.length && !writeups.length && !xdb.length && !statements.length) {
    return (
      <Card title="Exploits and proofs of concept">
        <p className="text-sm text-zinc-500">No public exploit, Metasploit module, Nuclei template, or GitHub proof of concept is indexed for this CVE.</p>
      </Card>
    )
  }
  const shownPocs = showAllPocs ? pocs : pocs.slice(0, 10)
  return (
    <Card title="Exploits and proofs of concept">
      <div className="space-y-4 text-sm">
        {statements.length > 0 && <TextBlock label="Exploitation status (from the CNA)" items={statements} />}
        {modules.length > 0 && (
          <div>
            <div className="mb-1 text-xs font-semibold tracking-wider text-zinc-500 uppercase">Exploits and modules ({modules.length})</div>
            <ul className="space-y-1">
              {modules.map((e) => (
                <li key={e.source + e.source_ref} className="flex gap-3">
                  <span className="w-24 shrink-0 text-zinc-500">{exploitSource[e.source]}</span>
                  <a href={e.url ?? undefined} target="_blank" rel="noreferrer" className={`min-w-0 ${link}`}>{e.title ?? e.source_ref}</a>
                  {e.meta?.check && <Tag tone="cyan" title="Has a check method that tests without exploiting">check</Tag>}
                  {e.source === 'metasploit' && e.meta?.type && e.meta.type !== 'exploit' && <Tag>{e.meta.type}</Tag>}
                  {e.published_at && <span className="ml-auto shrink-0 text-zinc-500 tabular-nums">{fmtDate(e.published_at)}</span>}
                </li>
              ))}
            </ul>
          </div>
        )}
        {pocs.length > 0 && (
          <div>
            <div className="mb-1 text-xs font-semibold tracking-wider text-zinc-500 uppercase">GitHub proof-of-concept repositories ({pocs.length})</div>
            <p className="mb-2 text-xs text-zinc-500">Community repositories indexed by PoC-in-GitHub. Unvetted: some are scanners or patches, some are fake or malicious. Review code before running it.</p>
            <ul className="grid gap-x-6 gap-y-1 sm:grid-cols-2">
              {shownPocs.map((e) => (
                <li key={e.source_ref} className="truncate">
                  <a href={e.url ?? undefined} target="_blank" rel="noreferrer" className={`font-mono text-xs ${link}`} title={e.source_ref}>{e.source_ref}</a>
                </li>
              ))}
            </ul>
            {pocs.length > shownPocs.length && (
              <button className={`mt-2 text-sm ${link}`} onClick={() => setShowAllPocs(true)}>Show all {pocs.length}</button>
            )}
          </div>
        )}
        {xdb.length > 0 && (
          <div>
            <div className="mb-1 text-xs font-semibold tracking-wider text-zinc-500 uppercase">VulnCheck XDB exploit repositories ({xdb.length})</div>
            <p className="mb-2 text-xs text-zinc-500">Exploit code VulnCheck indexed and classified, not already listed above. Unvetted like any public PoC.</p>
            <ul className="space-y-1">
              {(showAllXdb ? xdb : xdb.slice(0, 10)).map((x) => (
                <li key={x.id} className="flex gap-3">
                  <span className="w-24 shrink-0 text-zinc-500">{x.type ?? 'exploit'}</span>
                  <a href={x.repo || x.url} target="_blank" rel="noreferrer" className={`min-w-0 truncate font-mono text-xs ${link}`}>{x.repo ? x.repo.replace(/^https:\/\/(www\.)?github\.com\//, '') : x.id}</a>
                  <a href={x.url} target="_blank" rel="noreferrer" className={`shrink-0 text-xs ${link}`}>XDB</a>
                  {x.date_added && <span className="ml-auto shrink-0 text-zinc-500 tabular-nums">{fmtDate(x.date_added)}</span>}
                </li>
              ))}
            </ul>
            {!showAllXdb && xdb.length > 10 && <button className={`mt-2 text-sm ${link}`} onClick={() => setShowAllXdb(true)}>Show all {xdb.length}</button>}
          </div>
        )}
        {writeups.length > 0 && (
          <div>
            <div className="mb-1 text-xs font-semibold tracking-wider text-zinc-500 uppercase">Exploit write-ups and PoC links ({writeups.length})</div>
            <p className="mb-2 text-xs text-zinc-500">From trickest/cve: Packet Storm, Full Disclosure, blogs, and other pages with exploit details. Exploit-DB and GitHub links are listed above.</p>
            <ul className="space-y-1">
              {(showAllRefs ? writeups : writeups.slice(0, 10)).map((e) => (
                <li key={e.source_ref} className="flex gap-3">
                  <span className="w-40 shrink-0 truncate text-zinc-500">{e.title}</span>
                  <a href={e.url ?? undefined} target="_blank" rel="noreferrer" className={`min-w-0 truncate ${link}`} title={e.source_ref}>{e.source_ref.replace(/^https?:\/\/(www\.)?/, '')}</a>
                </li>
              ))}
            </ul>
            {!showAllRefs && writeups.length > 10 && <button className={`mt-2 text-sm ${link}`} onClick={() => setShowAllRefs(true)}>Show all {writeups.length}</button>}
          </div>
        )}
      </div>
    </Card>
  )
}

// The rest of what the CNA published: affected configurations, attack
// patterns, credits, and its own timeline.
function AdvisoryCard({ c }: { c: CveDetail }) {
  const a = c.advisory
  if (!a.configurations.length && !a.capec.length && !a.credits.length && !a.timeline.length) return null
  return (
    <Card title="Advisory details">
      <div className="space-y-4 text-sm">
        {a.configurations.length > 0 && <TextBlock label="Required configuration" items={a.configurations} />}
        {a.capec.length > 0 && (
          <div>
            <div className="mb-1 text-xs font-semibold tracking-wider text-zinc-500 uppercase">Attack patterns (CAPEC)</div>
            <ul className="space-y-1">
              {a.capec.map((p) => (
                <li key={p.id}>
                  <Link to={`/capec/${p.id.toUpperCase()}`} className={link}>{p.id}</Link>
                  <span className="text-zinc-400"> {p.description.replace(new RegExp(`^${p.id}\\s*`, 'i'), '')}</span>
                </li>
              ))}
            </ul>
          </div>
        )}
        {a.credits.length > 0 && (
          <div>
            <div className="mb-1 text-xs font-semibold tracking-wider text-zinc-500 uppercase">Credits</div>
            <ul className="flex flex-wrap gap-1.5">
              {a.credits.map((cr, i) => (
                <li key={i}><Tag>{cr.name}{cr.type && <span className="ml-1 text-zinc-500">· {cr.type.replace(/_/g, ' ')}</span>}</Tag></li>
              ))}
            </ul>
          </div>
        )}
        {a.timeline.length > 0 && (
          <div>
            <div className="mb-1 text-xs font-semibold tracking-wider text-zinc-500 uppercase">CNA timeline</div>
            <ul className="space-y-0.5">
              {a.timeline.map((t, i) => <li key={i}><span className="text-zinc-500 tabular-nums">{t.date}</span> <span className="text-zinc-300">{t.value}</span></li>)}
            </ul>
          </div>
        )}
      </div>
    </Card>
  )
}

// Group references by what they are, not by URL.
function refGroup(r: Reference): string {
  const tags = (r.tags ?? []).map((t) => t.toLowerCase())
  if (tags.some((t) => REMEDIATION_TAGS.includes(t))) return 'Fixes and advisories'
  if (tags.includes('exploit')) return 'Exploits'
  if (tags.some((t) => t.includes('third-party') || t.includes('third party') || t === 'technical-description')) return 'Third-party analysis'
  if (tags.some((t) => t.includes('mailing') || t.includes('issue'))) return 'Mailing lists and issue trackers'
  return 'Other'
}

function ReferencesCard({ refs }: { refs: Reference[] }) {
  if (refs.length === 0) return null
  const order = ['Fixes and advisories', 'Exploits', 'Third-party analysis', 'Mailing lists and issue trackers', 'Other']
  const groups = new Map<string, Reference[]>()
  for (const r of refs) groups.set(refGroup(r), [...(groups.get(refGroup(r)) ?? []), r])
  return (
    <Card title={`References (${refs.length})`}>
      <div className="space-y-4 text-sm">
        {order.filter((g) => groups.has(g)).map((g) => (
          <details key={g} open={g !== 'Other' || groups.size === 1}>
            <summary className="mb-1 cursor-pointer text-xs font-semibold tracking-wider text-zinc-500 uppercase">{g} ({groups.get(g)!.length})</summary>
            <ul className="space-y-1">
              {groups.get(g)!.map((r) => (
                <li key={r.url} className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
                  <a href={r.url} target="_blank" rel="noreferrer" className={`break-all ${link}`}>{r.name && r.name !== r.url ? r.name : r.url}</a>
                  {(r.tags ?? []).map((t) => <Tag key={t}>{t.toLowerCase()}</Tag>)}
                </li>
              ))}
            </ul>
          </details>
        ))}
      </div>
    </Card>
  )
}

function WeaknessCard({ c }: { c: CveDetail }) {
  if (c.cwes.length === 0) return null
  return (
    <Card title="Weaknesses (CWE)">
      <ul className="space-y-2 text-sm">
        {c.cwes.map((w) => (
          <li key={w.id}>
            <Link to={`/cwe/${w.id}`} className={`font-mono text-xs ${link}`}>{w.id}</Link>
            <div className="text-zinc-300">{w.name ?? <span className="text-zinc-500">name not in MITRE's research view</span>}</div>
          </li>
        ))}
      </ul>
    </Card>
  )
}

function KevCard({ c }: { c: CveDetail }) {
  const k = c.kev!
  return (
    <Card title="CISA KEV">
      <div className="space-y-2 text-sm">
        {k.vulnerability_name && <p className="font-medium text-zinc-100">{k.vulnerability_name}</p>}
        <dl className="grid grid-cols-2 gap-y-1">
          <dt className="text-zinc-500">Added</dt>
          <dd>{fmtDate(k.date_added)}</dd>
          <dt className="text-zinc-500">Due</dt>
          <dd>{fmtDate(k.due_date)}</dd>
          <dt className="text-zinc-500">Ransomware use</dt>
          <dd className={k.known_ransomware_use === 'Known' ? 'font-semibold text-red-300' : ''}>{k.known_ransomware_use ?? '—'}</dd>
          {k.forensic_triage && (
            <>
              <dt className="text-zinc-500">Forensic triage</dt>
              <dd>{k.forensic_triage}</dd>
            </>
          )}
        </dl>
        {k.short_description && <p className="text-zinc-400">{k.short_description}</p>}
      </div>
    </Card>
  )
}

// VulnCheckCard: VulnCheck KEV's view, which lists the public reports of
// exploitation behind the listing.
function VulnCheckCard({ c }: { c: CveDetail }) {
  const v = c.vulncheck!
  const [all, setAll] = useState(false)
  const reports = all ? v.reported : v.reported.slice(0, 5)
  return (
    <Card title="VulnCheck KEV">
      <div className="space-y-3 text-sm">
        <dl className="grid grid-cols-2 gap-y-1">
          <dt className="text-zinc-500">Added</dt>
          <dd>{fmtDate(v.date_added)}</dd>
          <dt className="text-zinc-500">Ransomware use</dt>
          <dd className={v.ransomware ? 'font-semibold text-red-300' : ''}>{v.ransomware ? 'Known' : 'Unknown'}</dd>
          <dt className="text-zinc-500" title="VulnCheck's own sensors observed exploitation attempts">Seen by canaries</dt>
          <dd className={v.canary ? 'font-semibold text-red-300' : ''}>{v.canary ? 'Yes' : 'No'}</dd>
          <dt className="text-zinc-500">Exploit repos (XDB)</dt>
          <dd>{v.xdb.length}</dd>
        </dl>
        {v.reported.length > 0 && (
          <div>
            <div className="mb-1 text-xs font-semibold tracking-wider text-zinc-500 uppercase">Exploitation reported by ({v.reported.length})</div>
            <ul className="space-y-1">
              {reports.map((r) => (
                <li key={r.url} className="flex gap-2">
                  <span className="w-20 shrink-0 text-xs text-zinc-500 tabular-nums">{r.date_added ? fmtDate(r.date_added) : ''}</span>
                  <a href={r.url} target="_blank" rel="noreferrer" className={`min-w-0 truncate text-xs ${link}`} title={r.url}>{r.url.replace(/^https?:\/\/(www\.)?/, '')}</a>
                </li>
              ))}
            </ul>
            {v.reported.length > reports.length && <button className={`mt-1 text-xs ${link}`} onClick={() => setAll(true)}>Show all {v.reported.length}</button>}
          </div>
        )}
        <a href={`https://vulncheck.com/browse/cve/${c.id}`} target="_blank" rel="noreferrer" className={`inline-block text-xs ${link}`}>VulnCheck →</a>
      </div>
    </Card>
  )
}

function EpssCard({ c }: { c: CveDetail }) {
  return (
    <Card title="EPSS">
      {c.epss ? (
        <div className="space-y-3">
          <div className="flex items-baseline gap-3">
            <span className="text-3xl font-semibold">{fmtEpss(c.epss.score)}</span>
            <span className="text-sm text-zinc-500">{fmtPercentile(c.epss.percentile)} · {fmtDate(c.epss.score_date)}</span>
          </div>
          <p className="text-xs text-zinc-500">Probability of exploitation activity in the next 30 days.</p>
          <EpssChart history={c.epss.history} />
        </div>
      ) : (
        <p className="text-sm text-zinc-500">Not scored by EPSS.</p>
      )}
    </Card>
  )
}


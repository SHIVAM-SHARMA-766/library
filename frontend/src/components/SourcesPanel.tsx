import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, ArrowUpRight, CalendarClock, Check, CheckCircle2, Clock, CodeXml, Copy, Database, ExternalLink, ListOrdered, Loader2, Pause, PauseCircle, Play, RotateCcw, XCircle } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { useState } from 'react'
import type { ReactNode } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import type { SourceHealth, SyncRun } from '../api/types'
import { TONE } from '../lib/attack'
import type { Tone } from '../lib/attack'
import { useAuth } from '../lib/auth'
import { duration, fmtDateTime, fmtNumber, relativeTime } from '../lib/format'
import { ErrorPanel, Loading } from './AttackKit'
import { SOURCE_ROLE } from './sourceRoles'
import type { SourceRole } from './sourceRoles'

// Per-section data sources: each section (CVE, detection, threat intel,
// news & advisories, knowledge bases) shows the sources that feed it, with
// health against the schedule, the last 20 runs, what each source holds and
// a "Sync now" for admins. Backed by GET /api/v1/sync/sources.

export type SourceGroup = 'cve' | 'exploits' | 'detection' | 'threat' | 'feeds' | 'kb' | 'standards' | 'derived'

export const SOURCE_META: Record<string, { label: string; group: SourceGroup; blurb: string; unit: string; url?: string }> = {
  cvelist: { label: 'CVE List', group: 'cve', blurb: 'Every CVE record from the CVE Program (cvelistV5).', unit: 'CVE records', url: 'https://github.com/CVEProject/cvelistV5' },
  nvd: { label: 'NVD', group: 'cve', blurb: 'NIST NVD analysis: CVSS scores, CPEs, CWE classification.', unit: 'CVEs with NVD data', url: 'https://nvd.nist.gov/' },
  kev: { label: 'CISA KEV', group: 'cve', blurb: 'Known Exploited Vulnerabilities catalog.', unit: 'exploited CVEs', url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog' },
  epss: { label: 'EPSS', group: 'cve', blurb: 'FIRST exploit-probability scores, refreshed daily.', unit: 'scored CVEs', url: 'https://www.first.org/epss/' },
  euvd: { label: 'ENISA EUVD', group: 'cve', blurb: 'EU Vulnerability Database exploited list.', unit: 'exploited CVEs', url: 'https://euvd.enisa.europa.eu/' },
  vulncheck: { label: 'VulnCheck KEV', group: 'cve', blurb: 'VulnCheck’s wider exploited list (needs an API token).', unit: 'exploited CVEs', url: 'https://vulncheck.com/kev' },
  ghsa: { label: 'GitHub Advisories', group: 'cve', blurb: 'Reviewed open-source package advisories (GHSA).', unit: 'advisories', url: 'https://github.com/advisories' },
  debian: { label: 'Debian Security Tracker', group: 'cve', blurb: 'Per-release fix status for Debian packages.', unit: 'package statuses', url: 'https://security-tracker.debian.org/' },
  'hub-sync': { label: 'Pahredar hub', group: 'cve', blurb: 'Every dataset in this install, downloaded as signed snapshots and hourly updates from the Pahredar hub.', unit: 'CVE records', url: 'https://pahredar.dev2ops.in' },
  stats: { label: 'Vendor & product stats', group: 'derived', blurb: 'Rollups behind the vendor and product pages.', unit: 'vendors' },
  exploitdb: { label: 'Exploit-DB', group: 'exploits', blurb: 'Public exploits from Offensive Security’s archive.', unit: 'exploits', url: 'https://www.exploit-db.com/' },
  metasploit: { label: 'Metasploit', group: 'exploits', blurb: 'Framework modules, with check-capable ones flagged.', unit: 'modules', url: 'https://github.com/rapid7/metasploit-framework' },
  nuclei: { label: 'Nuclei templates', group: 'exploits', blurb: 'ProjectDiscovery detection templates.', unit: 'templates', url: 'https://github.com/projectdiscovery/nuclei-templates' },
  github: { label: 'GitHub PoCs', group: 'exploits', blurb: 'Proof-of-concept repositories (PoC-in-GitHub).', unit: 'PoCs', url: 'https://github.com/nomi-sec/PoC-in-GitHub' },
  trickest: { label: 'Trickest write-ups', group: 'exploits', blurb: 'Exploit references collected by trickest/cve.', unit: 'references', url: 'https://github.com/trickest/cve' },
  sigma: { label: 'Sigma', group: 'detection', blurb: 'Vendor-neutral SIEM rules from SigmaHQ.', unit: 'rules', url: 'https://github.com/SigmaHQ/sigma' },
  suricata: { label: 'Suricata (ET Open)', group: 'detection', blurb: 'Emerging Threats Open network rules.', unit: 'rules', url: 'https://rules.emergingthreats.net/' },
  snort: { label: 'Snort 3 community', group: 'detection', blurb: 'Cisco Talos community ruleset.', unit: 'rules', url: 'https://www.snort.org/' },
  nmap: { label: 'Nmap NSE', group: 'detection', blurb: 'Nmap scripts that check for specific CVEs.', unit: 'scripts', url: 'https://nmap.org/nsedoc/' },
  splunk: { label: 'Splunk ESCU', group: 'detection', blurb: 'Splunk security_content detections.', unit: 'detections', url: 'https://github.com/splunk/security_content' },
  elastic: { label: 'Elastic rules', group: 'detection', blurb: 'elastic/detection-rules.', unit: 'rules', url: 'https://github.com/elastic/detection-rules' },
  yara: { label: 'YARA (signature-base)', group: 'detection', blurb: 'Florian Roth’s signature-base rules.', unit: 'rules', url: 'https://github.com/Neo23x0/signature-base' },
  greenbone: { label: 'Greenbone feed', group: 'detection', blurb: 'Greenbone Community Feed vulnerability tests (weekly).', unit: 'tests', url: 'https://greenbone.github.io/docs/latest/' },
  ioc: { label: 'abuse.ch feeds', group: 'threat', blurb: 'ThreatFox, Feodo Tracker, URLhaus and MalwareBazaar indicators.', unit: 'indicators', url: 'https://abuse.ch/' },
  feeds: { label: 'News & advisory feeds', group: 'feeds', blurb: 'Security news, research, vendor PSIRT and government feeds, tagged and mapped.', unit: 'articles' },
  attack: { label: 'ATT&CK ↔ CVE (CTID)', group: 'kb', blurb: 'CTID’s mapping of KEV CVEs to ATT&CK techniques.', unit: 'mappings', url: 'https://center-for-threat-informed-defense.github.io/mappings-explorer/' },
  attack_matrix: { label: 'ATT&CK Enterprise', group: 'kb', blurb: 'Tactics, techniques, groups, software, mitigations.', unit: 'techniques', url: 'https://attack.mitre.org/' },
  attack_domains: { label: 'ATT&CK ICS & Mobile', group: 'kb', blurb: 'The ICS and Mobile ATT&CK knowledge bases.', unit: 'techniques', url: 'https://attack.mitre.org/' },
  capec: { label: 'CAPEC', group: 'kb', blurb: 'MITRE attack-pattern catalogue.', unit: 'patterns', url: 'https://capec.mitre.org/' },
  cwe: { label: 'CWE', group: 'kb', blurb: 'MITRE weakness dictionary.', unit: 'weaknesses', url: 'https://cwe.mitre.org/' },
  d3fend: { label: 'D3FEND', group: 'kb', blurb: 'MITRE defensive countermeasures.', unit: 'countermeasures', url: 'https://d3fend.mitre.org/' },
  d3fend_map: { label: 'D3FEND ↔ ATT&CK', group: 'kb', blurb: 'Which countermeasures answer which techniques.', unit: 'mappings', url: 'https://d3fend.mitre.org/' },
  car: { label: 'CAR', group: 'kb', blurb: 'MITRE Cyber Analytics Repository.', unit: 'analytics', url: 'https://car.mitre.org/' },
  controls: { label: '800-53 ↔ ATT&CK', group: 'standards', blurb: 'CTID mapping of NIST 800-53 controls to techniques.', unit: 'mappings', url: 'https://center-for-threat-informed-defense.github.io/mappings-explorer/' },
  frameworks: { label: 'Security frameworks', group: 'standards', blurb: 'NIST 800-53, 800-171, SSDF, CPG and the summaries.', unit: 'controls' },
  csf: { label: 'NIST CSF 2.0', group: 'standards', blurb: 'Cybersecurity Framework functions and outcomes.', unit: 'elements', url: 'https://www.nist.gov/cyberframework' },
  opencre: { label: 'OpenCRE', group: 'standards', blurb: 'Cross-standard topic map.', unit: 'topics', url: 'https://www.opencre.org/' },
  asvs: { label: 'OWASP ASVS', group: 'standards', blurb: 'Application Security Verification Standard.', unit: 'requirements', url: 'https://owasp.org/www-project-application-security-verification-standard/' },
  masvs: { label: 'OWASP MASVS', group: 'standards', blurb: 'Mobile Application Security Verification Standard.', unit: 'controls', url: 'https://mas.owasp.org/' },
  wstg: { label: 'OWASP WSTG', group: 'standards', blurb: 'Web Security Testing Guide.', unit: 'tests', url: 'https://owasp.org/www-project-web-security-testing-guide/' },
}

// GROUP_SECTION: the Data sync tab (?section=) each group is shown under.
export const GROUP_SECTION: Record<SourceGroup, string> = {
  cve: 'cve', exploits: 'cve', derived: 'cve', detection: 'detection', threat: 'threat', feeds: 'news', kb: 'library', standards: 'standards',
}

export const GROUP_LABEL: Record<SourceGroup, string> = {
  cve: 'Vulnerability records', exploits: 'Exploits & PoCs', detection: 'Detection rules', threat: 'Threat intelligence',
  feeds: 'News & advisory feeds', kb: 'Knowledge bases', standards: 'Standards & mappings', derived: 'Derived data',
}

export type Health = 'healthy' | 'running' | 'stale' | 'failing' | 'never' | 'manual' | 'paused'

// health judges a source by its last run and how long since it last
// succeeded, measured against its schedule.
export function health(s: SourceHealth): Health {
  const last = s.runs[0]
  if (last?.status === 'running') return 'running'
  if (s.paused) return 'paused'
  if (last?.status === 'failed') return 'failing'
  if (!s.last_success_at) return s.interval_seconds ? 'never' : 'manual'
  if (s.interval_seconds) {
    const age = (Date.now() - new Date(s.last_success_at).getTime()) / 1000
    if (age > s.interval_seconds * 2.5 + 3600) return 'stale'
  }
  return s.interval_seconds ? 'healthy' : 'manual'
}

const HEALTH: Record<Health, { label: string; tone: Tone; icon: LucideIcon }> = {
  healthy: { label: 'Healthy', tone: 'emerald', icon: CheckCircle2 },
  running: { label: 'Running', tone: 'sky', icon: Loader2 },
  stale: { label: 'Stale', tone: 'amber', icon: Clock },
  failing: { label: 'Failing', tone: 'red', icon: XCircle },
  never: { label: 'Not run yet', tone: 'zinc', icon: PauseCircle },
  manual: { label: 'Manual', tone: 'zinc', icon: PauseCircle },
  paused: { label: 'Paused', tone: 'violet', icon: PauseCircle },
}

export function useSources(enabled = true) {
  return useQuery({ queryKey: ['sync-sources'], queryFn: api.syncSources, refetchInterval: 30_000, enabled })
}

function every(sec: number) {
  if (!sec) return 'not scheduled'
  if (sec % 86400 === 0) return sec === 86400 ? 'daily' : `every ${sec / 86400} days`
  if (sec % 3600 === 0) return sec === 3600 ? 'hourly' : `every ${sec / 3600} h`
  return `every ${Math.round(sec / 60)} min`
}

// SourcesPanel: the sources of some groups, as cards.
export function SourcesPanel({ groups, title = 'Data sources', intro, attentionOnly }: { groups: SourceGroup[]; title?: string; intro?: string; attentionOnly?: boolean }) {
  const q = useSources()
  if (q.isPending) return <Loading />
  if (q.isError) return <ErrorPanel error={q.error} />
  const all = attentionOnly ? q.data.sources.filter((s) => SOURCE_META[s.source]) : q.data.sources.filter((s) => groups.includes(SOURCE_META[s.source]?.group))
  const counts = all.reduce<Record<Health, number>>((m, s) => { const h = health(s); m[h] = (m[h] ?? 0) + 1; return m }, {} as Record<Health, number>)
  const problems = all.filter((s) => ['failing', 'stale', 'paused'].includes(health(s)))
  return (
    <div className="space-y-5">
      <section className="flex flex-wrap items-center gap-4 rounded-xl border border-zinc-800 bg-zinc-900/40 px-5 py-4">
        <Database className="h-5 w-5 text-sky-400" />
        <div className="min-w-0 flex-1">
          <h2 className="text-[15px] font-semibold text-zinc-100">{title}</h2>
          <p className="text-xs text-zinc-500">{intro ?? 'Where this section’s data comes from, how fresh each source is against its schedule, and its last 20 runs.'}{!q.data.scheduler_enabled && ' The scheduler is off (SYNC_ENABLED=false); run syncs with the CLI.'}</p>
        </div>
        <div className="flex flex-wrap gap-2">
          {(['healthy', 'running', 'paused', 'stale', 'failing', 'never'] as Health[]).filter((h) => counts[h]).map((h) => {
            const m = HEALTH[h]
            return <span key={h} className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium ring-1 ring-inset ${TONE[m.tone].pill}`}><m.icon className="h-3.5 w-3.5" />{counts[h]} {m.label.toLowerCase()}</span>
          })}
        </div>
      </section>
      {problems.length > 0 && (
        <section className="overflow-hidden rounded-xl border border-amber-500/25 bg-amber-500/[0.04]">
          <h3 className="flex items-center gap-2 border-b border-amber-500/15 px-5 py-2.5 text-sm font-semibold text-amber-100"><AlertTriangle className="h-4 w-4 text-amber-400" />Needs attention</h3>
          <ul className="divide-y divide-zinc-800/60">
            {problems.map((p) => {
              const hm = HEALTH[health(p)]
              const err = p.runs.find((r) => r.status !== 'running')?.error
              return (
                <li key={p.source} className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 px-5 py-2 text-xs">
                  <Link to={`/sync?section=${GROUP_SECTION[SOURCE_META[p.source]?.group]}#src-${p.source}`} className="font-medium text-zinc-100 hover:text-white">{SOURCE_META[p.source]?.label ?? p.source}</Link>
                  <span className={`rounded-full px-2 py-px text-[10px] font-medium ring-1 ring-inset ${TONE[hm.tone].pill}`}>{hm.label}</span>
                  <span className="min-w-0 flex-1 text-zinc-400">{SOURCE_ROLE[p.source]?.down ?? ''}{err ? ` Cause: ${shortCause(err)}` : ''}</span>
                </li>
              )
            })}
          </ul>
        </section>
      )}
      {attentionOnly && problems.length === 0 && <p className="rounded-xl border border-emerald-500/20 bg-emerald-500/[0.04] px-5 py-3 text-sm text-emerald-200">Every source is running on schedule.</p>}
      {!attentionOnly && groups.map((g) => {
        const list = all.filter((s) => SOURCE_META[s.source]?.group === g)
        if (!list.length) return null
        return (
          <div key={g}>
            {groups.length > 1 && <h3 className="mb-2.5 text-[11px] font-semibold tracking-[0.16em] text-zinc-500 uppercase">{GROUP_LABEL[g]}</h3>}
            <div className="space-y-3">{list.map((s) => <SourceCard key={s.source} s={s} />)}</div>
          </div>
        )
      })}
    </div>
  )
}

const PRESETS: [number, string][] = [[900, '15 min'], [1800, '30 min'], [3600, '1 hour'], [10800, '3 hours'], [21600, '6 hours'], [43200, '12 hours'], [86400, 'Daily'], [604800, 'Weekly']]

function SourceCard({ s }: { s: SourceHealth }) {
  const meta = SOURCE_META[s.source] ?? { label: s.source, group: 'derived' as SourceGroup, blurb: '', unit: '' }
  const h = health(s)
  const hm = HEALTH[h]
  const { can } = useAuth()
  const admin = can('admin')
  const qc = useQueryClient()
  const [tab, setTab] = useState<'' | 'runs' | 'query' | 'schedule'>('')
  const refresh = () => setTimeout(() => qc.invalidateQueries({ queryKey: ['sync-sources'] }), 1200)
  const trigger = useMutation({ mutationFn: () => api.triggerSync(s.source), onSettled: refresh })
  const reset = useMutation({ mutationFn: () => api.resetSync(s.source), onSettled: refresh })
  const pause = useMutation({ mutationFn: (p: boolean) => api.setSyncSchedule(s.source, s.interval_seconds !== s.default_seconds ? s.interval_seconds : 0, p), onSettled: refresh })
  const done = s.runs.filter((r) => r.status !== 'running')
  const ok = done.filter((r) => r.status === 'success').length
  const rate = done.length ? Math.round((ok / done.length) * 100) : null
  const avg = done.length ? done.reduce((n, r) => n + (r.finished_at ? new Date(r.finished_at).getTime() - new Date(r.started_at).getTime() : 0), 0) / done.length / 1000 : 0
  const last = s.runs[0]
  const scheduled = s.interval_seconds > 0
  const role = SOURCE_ROLE[s.source]
  const facts = (s.insight?.facts ?? []).slice(0, 3)
  const latest = (s.insight?.latest ?? []).slice(0, 3)
  return (
    <article id={`src-${s.source}`} className={`flex scroll-mt-20 flex-col overflow-hidden rounded-xl border bg-zinc-900/40 ${h === 'failing' ? 'border-red-500/40' : h === 'stale' ? 'border-amber-500/30' : h === 'paused' ? 'border-violet-500/30' : 'border-zinc-800'}`}>
      <div className="grid lg:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)_minmax(0,1.1fr)] lg:divide-x lg:divide-zinc-800/70">
        {/* What the source is, where it stands, what it feeds */}
        <div className="space-y-3 p-4">
          <div className="flex items-start gap-3">
            <span className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg ring-1 ${TONE[hm.tone].tile}`}><hm.icon className={`h-4 w-4 ${TONE[hm.tone].text} ${h === 'running' ? 'animate-spin' : ''}`} /></span>
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <h4 className="text-[15px] font-semibold text-zinc-100">{meta.label}</h4>
                <span className={`rounded-full px-2 py-px text-[11px] font-medium ring-1 ring-inset ${TONE[hm.tone].pill}`}>{hm.label}</span>
                {s.plan && <span className="rounded bg-zinc-800 px-1.5 py-px text-[10px] text-zinc-400 uppercase">{s.plan.mode}</span>}
                {meta.url && <a href={meta.url} target="_blank" rel="noreferrer" title="Upstream source" className="text-zinc-600 hover:text-zinc-300"><ExternalLink className="h-3.5 w-3.5" /></a>}
              </div>
              <p className="mt-0.5 text-xs text-zinc-500">{meta.blurb}</p>
            </div>
          </div>
          <p className={`rounded-md px-2.5 py-1.5 text-xs ring-1 ring-inset ${TONE[hm.tone].pill}`}>{statusLine(s, h, role)}</p>
          {role && (
            <div className="space-y-2 text-[11px]">
              <div className="flex flex-wrap items-baseline gap-1">
                <span className="mr-1 text-zinc-500">Adds</span>
                {role.gives.map((g) => <span key={g} className="rounded bg-zinc-800/80 px-1.5 py-px text-zinc-300">{g}</span>)}
              </div>
              <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
                <span className="text-zinc-500">Shown on</span>
                {role.shows.map(([label, to]) => <Link key={to + label} to={to} className="inline-flex items-center gap-0.5 text-sky-300 hover:text-sky-200">{label}<ArrowUpRight className="h-3 w-3" /></Link>)}
              </div>
            </div>
          )}
        </div>

        {/* What it holds and how its runs go */}
        <div className="flex flex-col gap-3 border-t border-zinc-800/70 p-4 lg:border-t-0">
          <dl className="grid grid-cols-2 gap-px overflow-hidden rounded-lg bg-zinc-800/60 ring-1 ring-zinc-800">
            <Stat label={meta.unit || 'records'} value={s.records != null ? fmtNumber(s.records) : '—'} strong />
            {facts.map((f) => <Stat key={f.label} label={f.label} value={fmtNumber(f.value)} />)}
            {Array.from({ length: Math.max(0, 3 - facts.length) }, (_, i) => i === 0 && s.last_success_at
              ? <Stat key="fresh" label="last success" value={relativeTime(s.last_success_at)} />
              : <div key={i} className="bg-zinc-950/60" />)}
          </dl>
          <div className="flex items-end gap-3">
            <RunBars runs={s.runs} />
            <div className="shrink-0 text-right text-[11px] text-zinc-500">
              {rate != null && <div><span className={`font-semibold ${rate === 100 ? 'text-emerald-300' : rate >= 80 ? 'text-amber-300' : 'text-red-300'}`}>{rate}%</span> of {done.length} runs ok</div>}
              {done.length > 0 && <div>avg {avg < 60 ? `${Math.round(avg)}s` : `${Math.round(avg / 60)}m`} · {s.paused ? 'paused' : every(s.interval_seconds)}</div>}
            </div>
          </div>
          {last && <p className="text-[11px] text-zinc-500">Last run {relativeTime(last.started_at)} · {last.kind === 'bootstrap' ? 'full' : 'update'} · {last.status}{last.finished_at && ` in ${duration(last.started_at, last.finished_at)}`} · {changeText(last)}</p>}
          {last?.error && <p className="flex gap-1.5 rounded-md bg-red-500/[0.07] px-2 py-1.5 text-[11px] break-words text-red-200 ring-1 ring-red-500/20"><AlertTriangle className="mt-px h-3 w-3 shrink-0" />{explainError(last.error)}</p>}
        </div>

        {/* The newest records it brought */}
        <div className="border-t border-zinc-800/70 p-4 lg:border-t-0">
          <div className="mb-1.5 text-[10px] font-semibold tracking-wider text-zinc-500 uppercase">{latestTitle(s.source)}</div>
          {latest.length > 0 ? (
            <ul className="divide-y divide-zinc-800/60 overflow-hidden rounded-lg ring-1 ring-zinc-800">
              {latest.map((r, i) => <LatestRow key={i} r={r} />)}
            </ul>
          ) : <p className="rounded-lg px-3 py-4 text-center text-[11px] text-zinc-600 ring-1 ring-zinc-800 ring-inset">{s.records ? 'Reference data — no per-record dates to list.' : 'Nothing synced yet.'}</p>}
        </div>
      </div>

      {/* Detail tabs, with the admin actions on the same bar */}
      <div className="flex flex-wrap items-center gap-1 border-t border-zinc-800/70 px-2 py-1.5 text-[11px]">
        {([['runs', 'Runs', ListOrdered], ['query', 'Query', CodeXml], ['schedule', 'Schedule', CalendarClock]] as const).map(([k, label, Icon]) => (
          <button key={k} onClick={() => setTab(tab === k ? '' : k)} className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 transition-colors ${tab === k ? 'bg-zinc-800 font-medium text-white' : 'text-zinc-500 hover:bg-zinc-800/50 hover:text-zinc-200'}`}>
            <Icon className="h-3.5 w-3.5" />{label}
          </button>
        ))}
        {admin && (
          <div className="ml-auto flex flex-wrap gap-1.5 pr-1">
            <ActionBtn onClick={() => trigger.mutate()} disabled={trigger.isPending || h === 'running' || !scheduled} icon={Play} tone="sky">{trigger.isSuccess ? 'Queued' : 'Sync now'}</ActionBtn>
            {s.plan?.mode !== 'derived' && <ActionBtn onClick={() => { if (confirm(`Full re-sync of ${meta.label}? It re-reads everything from upstream and can take a while.`)) reset.mutate() }} disabled={reset.isPending || h === 'running' || !scheduled} icon={RotateCcw} tone="amber">{reset.isSuccess ? 'Queued' : 'Full re-sync'}</ActionBtn>}
            {scheduled && <ActionBtn onClick={() => pause.mutate(!s.paused)} disabled={pause.isPending} icon={s.paused ? Play : Pause} tone="violet">{s.paused ? 'Resume' : 'Pause'}</ActionBtn>}
          </div>
        )}
      </div>

      {tab === 'runs' && (
        <div className="border-t border-zinc-800/70 px-4 py-3">
          {s.runs.length === 0 ? <p className="text-[11px] text-zinc-600">No runs recorded.</p> : (
            <ul className="max-h-56 space-y-1 overflow-y-auto text-[11px]">
              {s.runs.map((r) => (
                <li key={r.id} className="text-zinc-500">
                  <div className="flex items-center gap-2">
                    <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${r.status === 'success' ? 'bg-emerald-400' : r.status === 'failed' ? 'bg-red-400' : 'bg-sky-400'}`} />
                    <span className="w-32 shrink-0 tabular-nums">{fmtDateTime(r.started_at)}</span>
                    <span className="w-12 shrink-0">{r.kind === 'bootstrap' ? 'full' : 'update'}</span>
                    <span className="shrink-0 tabular-nums">{r.finished_at ? duration(r.started_at, r.finished_at) : '…'}</span>
                    <span className="ml-auto tabular-nums">+{fmtNumber(r.inserted)} ~{fmtNumber(r.updated)}{r.deleted ? ` −${fmtNumber(r.deleted)}` : ''}</span>
                  </div>
                  {r.error && <div className="ml-3.5 truncate text-red-300/80" title={r.error}>{r.error}</div>}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {tab === 'query' && (
        <div className="space-y-3 border-t border-zinc-800/70 px-4 py-3 text-[11px]">
          {!s.plan ? <p className="text-zinc-600">No description for this source.</p> : (
            <>
              <div className="text-zinc-400">
                {s.plan.mode === 'incremental' ? 'Incremental: reads only what changed since the stored cursor; a full run re-reads everything.' : s.plan.mode === 'snapshot' ? 'Snapshot: fetches the whole upstream set each run and replaces what is stored.' : 'Derived: computed from data already in Pahredar.'}
              </div>
              <ol className="space-y-2">
                {s.plan.steps.map((st, i) => (
                  <li key={i} className="rounded-md bg-zinc-950/60 p-2 ring-1 ring-zinc-800">
                    <div className="flex items-start gap-2">
                      <span className={`shrink-0 rounded px-1.5 py-px font-mono text-[10px] font-bold ${st.method === 'GET' ? 'bg-emerald-500/15 text-emerald-300' : st.method === 'POST' ? 'bg-amber-500/15 text-amber-300' : 'bg-violet-500/15 text-violet-300'}`}>{st.method}</span>
                      {st.url && <code className="min-w-0 flex-1 font-mono break-all text-zinc-300">{st.url}</code>}
                      {st.url.startsWith('http') && <CopyText text={st.url} />}
                    </div>
                    <div className="mt-1 text-zinc-500">{st.what}</div>
                  </li>
                ))}
              </ol>
              <div><span className="text-zinc-500">Writes </span>{s.plan.writes.map((w) => <code key={w} className="mr-1 rounded bg-zinc-800 px-1 py-px font-mono text-zinc-300">{w}</code>)}</div>
              {s.plan.needs && <div className="text-amber-300/80">Needs {s.plan.needs}</div>}
              {s.plan.notes && <div className="text-zinc-500">{s.plan.notes}</div>}
            </>
          )}
        </div>
      )}

      {tab === 'schedule' && <ScheduleTab s={s} admin={admin} scheduled={scheduled} onSaved={refresh} />}

    </article>
  )
}

function ActionBtn({ onClick, disabled, icon: Icon, tone, children }: { onClick: () => void; disabled?: boolean; icon: LucideIcon; tone: Tone; children: ReactNode }) {
  return (
    <button onClick={onClick} disabled={disabled} className={`inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-xs ring-1 ring-inset transition-colors disabled:opacity-40 ${TONE[tone].pill} hover:brightness-125`}>
      <Icon className="h-3.5 w-3.5" />{children}
    </button>
  )
}

function CopyText({ text }: { text: string }) {
  const [done, setDone] = useState(false)
  return (
    <button onClick={() => navigator.clipboard?.writeText(text).then(() => { setDone(true); setTimeout(() => setDone(false), 1200) }).catch(() => {})} title="Copy URL" className="shrink-0 text-zinc-600 hover:text-zinc-200">
      {done ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
    </button>
  )
}

// ScheduleTab: how often the source runs automatically; admins can change
// the interval or pause it (stored, survives restarts).
function ScheduleTab({ s, admin, scheduled, onSaved }: { s: SourceHealth; admin: boolean; scheduled: boolean; onSaved: () => void }) {
  const custom = s.interval_seconds !== s.default_seconds
  const [iv, setIv] = useState<number>(custom ? s.interval_seconds : 0)
  const [paused, setPaused] = useState(s.paused)
  const save = useMutation({ mutationFn: () => api.setSyncSchedule(s.source, iv, paused), onSuccess: onSaved })
  if (!scheduled) return <div className="border-t border-zinc-800/70 px-4 py-3 text-[11px] text-zinc-500">Not scheduled — this source runs only from the command line.</div>
  const options: [number, string][] = [[0, `Default · ${every(s.default_seconds)}`], ...PRESETS.filter(([v]) => v !== s.default_seconds)]
  if (custom && !options.some(([v]) => v === s.interval_seconds)) options.push([s.interval_seconds, every(s.interval_seconds)])
  return (
    <div className="space-y-3 border-t border-zinc-800/70 px-4 py-3 text-[11px]">
      <dl className="grid grid-cols-2 gap-x-4 gap-y-1 text-zinc-500">
        <dt>Runs automatically</dt><dd className="text-zinc-200">{s.paused ? 'paused' : every(s.interval_seconds)}</dd>
        <dt>Built-in schedule</dt><dd className="text-zinc-300">{every(s.default_seconds)}</dd>
        <dt>Retries after a failure</dt><dd className="text-zinc-300">5 min, doubling, up to the interval</dd>
        {s.schedule_at && <><dt>Changed</dt><dd className="text-zinc-300">{relativeTime(s.schedule_at)}{s.schedule_by && ` by ${s.schedule_by}`}</dd></>}
      </dl>
      {admin ? (
        <div className="flex flex-wrap items-center gap-2">
          <select value={iv} onChange={(e) => setIv(Number(e.target.value))} className="rounded-md border border-zinc-700 bg-zinc-950 px-2 py-1 text-xs text-zinc-200 focus:outline-none">
            {options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
          <label className="inline-flex items-center gap-1.5 text-xs text-zinc-300"><input type="checkbox" checked={paused} onChange={(e) => setPaused(e.target.checked)} className="accent-violet-500" />Paused</label>
          <button onClick={() => save.mutate()} disabled={save.isPending || (iv === (custom ? s.interval_seconds : 0) && paused === s.paused)} className="ml-auto rounded-md bg-sky-500/15 px-3 py-1 text-xs font-medium text-sky-200 ring-1 ring-sky-500/30 hover:bg-sky-500/25 disabled:opacity-40">{save.isSuccess ? 'Saved' : 'Save'}</button>
          {save.isError && <span className="w-full text-red-300">{(save.error as Error).message}</span>}
        </div>
      ) : <p className="text-zinc-600">Only admins can change the schedule.</p>}
    </div>
  )
}

function Stat({ label, value, title, strong }: { label: string; value: string; title?: string; strong?: boolean }) {
  return (
    <div className="bg-zinc-950/60 px-3 py-2" title={title ?? `${value} ${label}`}>
      <div className={`truncate font-semibold tabular-nums ${strong ? 'text-base text-white' : 'text-sm text-zinc-200'}`}>{value}</div>
      <div className="truncate text-[10px] text-zinc-500">{label}</div>
    </div>
  )
}

function LatestRow({ r }: { r: NonNullable<SourceHealth['insight']>['latest'][number] }) {
  const body = (
    <>
      <span className="min-w-0 flex-1">
        <span className="block truncate font-mono text-[12px] text-zinc-200">{r.title}</span>
        {r.sub && <span className="block truncate text-[11px] text-zinc-500">{r.sub}</span>}
      </span>
      {r.at && <span className="shrink-0 text-[10px] text-zinc-500" title={fmtDateTime(r.at)}>{relativeTime(r.at)}</span>}
    </>
  )
  const cls = 'flex items-center gap-3 bg-zinc-950/40 px-2.5 py-1.5'
  if (!r.link) return <li className={cls}>{body}</li>
  if (r.link.startsWith('http')) return <li><a href={r.link} target="_blank" rel="noreferrer" className={`${cls} hover:bg-zinc-800/50`}>{body}</a></li>
  return <li><Link to={r.link} className={`${cls} hover:bg-zinc-800/50`}>{body}</Link></li>
}

function latestTitle(src: string) {
  if (src === 'epss') return 'Biggest risers this week'
  if (['sigma', 'suricata', 'snort', 'nmap', 'splunk', 'elastic', 'yara', 'greenbone'].includes(src)) return 'Rules for the newest CVEs'
  if (src === 'nvd') return 'Latest NVD changes'
  return 'Newest in Pahredar'
}

function changeText(r: SyncRun) {
  const parts = [r.inserted && `${fmtNumber(r.inserted)} new`, r.updated && `${fmtNumber(r.updated)} updated`, r.deleted && `${fmtNumber(r.deleted)} removed`].filter(Boolean)
  return parts.length ? parts.join(', ') : 'no changes'
}

// failStreak: how many runs in a row have failed, and since when.
function failStreak(runs: SyncRun[]) {
  let n = 0
  for (const r of runs) { if (r.status === 'running' && n === 0) continue; if (r.status !== 'failed') break; n++ }
  const first = runs.filter((r) => r.status !== 'running')[n - 1]
  return { n, since: first?.started_at }
}

// statusLine: one plain sentence on where the source stands and what it
// means for the pages that use it.
function statusLine(s: SourceHealth, h: Health, role?: SourceRole) {
  const good = s.last_success_at ? `last good data ${relativeTime(s.last_success_at)}` : 'no data synced yet'
  const next = s.last_success_at && s.interval_seconds ? new Date(new Date(s.last_success_at).getTime() + s.interval_seconds * 1000) : null
  switch (h) {
    case 'healthy': return `Up to date — refreshed ${relativeTime(s.last_success_at!)}, runs ${every(s.interval_seconds)}${next ? `, next ${next.getTime() < Date.now() ? 'is due' : relativeIn(next)}` : ''}.`
    case 'running': return `Syncing now — ${good}.`
    case 'paused': return `Paused — automatic runs are off; ${good}. ${role?.down ?? ''}`
    case 'failing': {
      const f = failStreak(s.runs)
      return `Failing — ${f.n > 1 ? `${f.n} runs in a row since ${relativeTime(f.since!)}` : 'the last run failed'}; ${good}. ${role?.down ?? ''}`
    }
    case 'stale': return `Overdue — should run ${every(s.interval_seconds)} but ${good}. ${role?.down ?? ''}`
    case 'never': return `Not run yet — scheduled ${every(s.interval_seconds)}; the first run fills it.`
    default: return `Runs only from the command line — ${good}.`
  }
}

function shortCause(e: string) {
  if (/certificate signed by unknown authority|x509/i.test(e)) return 'HTTPS is being intercepted on the network (SSL inspection).'
  if (/rate limit|429/i.test(e)) return 'upstream rate limit.'
  if (/401|403|unauthori[sz]ed|forbidden/i.test(e)) return 'API key missing or rejected.'
  if (/timeout|deadline exceeded/i.test(e)) return 'upstream timed out.'
  return e.length > 120 ? `${e.slice(0, 120)}…` : e
}

// explainError turns common sync errors into a hint about the cause.
function explainError(e: string) {
  if (/certificate signed by unknown authority|x509/i.test(e)) return `${e} — something on the network (a firewall or gateway doing SSL inspection) is intercepting HTTPS to this host.`
  if (/rate limit|429/i.test(e)) return `${e} — the upstream is rate-limiting; it retries with back-off.`
  if (/401|403|unauthori[sz]ed|forbidden/i.test(e)) return `${e} — the API key is missing or rejected.`
  if (/timeout|deadline exceeded/i.test(e)) return `${e} — the upstream was too slow to answer.`
  if (/no such host|connection refused|network is unreachable/i.test(e)) return `${e} — the upstream could not be reached.`
  return e
}

function relativeIn(d: Date) {
  const s = Math.round((d.getTime() - Date.now()) / 1000)
  if (s < 3600) return `in ${Math.max(1, Math.round(s / 60))} min`
  if (s < 86400) return `in ${Math.round(s / 3600)} h`
  return `in ${Math.round(s / 86400)} d`
}

// RunBars: the last runs oldest → newest; height is how much changed,
// colour is the outcome.
function RunBars({ runs }: { runs: SyncRun[] }) {
  const list = [...runs].reverse()
  const changes = list.map((r) => r.inserted + r.updated + r.deleted)
  const max = Math.max(1, ...changes)
  return (
    <div className="flex h-10 min-w-0 flex-1 items-end gap-[3px]" aria-label="Recent runs">
      {list.length === 0 && <span className="text-[11px] text-zinc-600">no history</span>}
      {list.map((r, i) => (
        <span key={r.id} title={`${fmtDateTime(r.started_at)} · ${r.status} · +${r.inserted} ~${r.updated}`}
          className={`w-full max-w-3 rounded-sm ${r.status === 'success' ? 'bg-emerald-500/70' : r.status === 'failed' ? 'bg-red-500/80' : 'bg-sky-400/80'}`}
          style={{ height: r.status === 'failed' ? '100%' : `${Math.max(12, Math.sqrt(changes[i] / max) * 100)}%` }} />
      ))}
    </div>
  )
}

// HealthSummary: one line per group with counts, linking to its sources view.
export function HealthSummary() {
  const q = useSources()
  if (!q.data) return null
  const groups: [string, SourceGroup[], string][] = [
    ['CVE & exploits', ['cve', 'exploits', 'derived'], '/sync?section=cve'],
    ['Detection', ['detection'], '/sync?section=detection'],
    ['Threat intel', ['threat'], '/sync?section=threat'],
    ['News & advisories', ['feeds'], '/sync?section=news'],
    ['Library', ['kb'], '/sync?section=library'],
    ['Standards', ['standards'], '/sync?section=standards'],
  ]
  return (
    <ul className="divide-y divide-zinc-800/70">
      {groups.map(([label, gs, to]) => {
        const list = q.data.sources.filter((s) => gs.includes(SOURCE_META[s.source]?.group))
        if (list.length === 0) return null
        const failing = list.filter((s) => health(s) === 'failing').length
        const stale = list.filter((s) => health(s) === 'stale').length
        return (
          <li key={label}>
            <Link to={to} className="flex items-center gap-3 px-5 py-2.5 hover:bg-zinc-800/30">
              <span className={`h-2 w-2 shrink-0 rounded-full ${failing ? 'bg-red-400' : stale ? 'bg-amber-400' : 'bg-emerald-400'}`} />
              <span className="flex-1 text-sm text-zinc-200">{label}</span>
              <span className="text-xs text-zinc-500">{list.length} source{list.length === 1 ? '' : 's'}{failing ? ` · ${failing} failing` : ''}{stale ? ` · ${stale} stale` : ''}</span>
            </Link>
          </li>
        )
      })}
    </ul>
  )
}

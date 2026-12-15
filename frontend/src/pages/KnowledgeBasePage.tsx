import { useQuery } from '@tanstack/react-query'
import { Activity, ArrowRight, BadgeCheck, BookOpen, Bug, CheckCircle2, ChevronRight, ClipboardCheck, Clock3, FlaskConical, Grid3x3, Info, Layers, Library, ListOrdered, Network, Scale, Search, ShieldCheck, ShieldPlus, Smartphone, Swords, Workflow, Zap } from 'lucide-react'
import { useMemo, useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import { useAuth } from '../lib/auth'
import type { KBHit } from '../api/types'
import { ActionLink, StatCard } from '../components/AttackKit'
import { Card, Column, QuickAction } from '../components/HubKit'
import type { HubRow } from '../components/HubKit'
import { KbHubShell } from '../components/KbShells'
import { TONE } from '../lib/attack'
import type { Tone } from '../lib/attack'
import { relativeTime } from '../lib/format'
import { OWASP_LISTS } from '../lib/owasp'
import { useMasvs, useWstg } from '../lib/owaspkb'
import { useFrameworks } from '../lib/standards'

// KnowledgeBasePage is the knowledge-base hub (/kb): one search across every
// source, what each source holds, how they chain from a CVE to a control, and
// when each last refreshed.

function hitLink(h: KBHit): string {
  switch (h.kind) {
    case 'cwe': return `/cwe/${h.id}`
    case 'capec': return `/capec/${h.id}`
    case 'attack': return `/attack/techniques/${h.id}`
    case 'd3fend': return `/d3fend/${h.id}`
    case 'car': return `/car/${h.id}`
    case 'csf': return `/compliance/csf?q=${encodeURIComponent(h.id)}`
    case 'asvs': return `/owasp/asvs?q=${encodeURIComponent(h.id)}`
    case 'control': return `/compliance/frameworks/nist-800-53/${encodeURIComponent(h.id)}`
    default: return '/kb'
  }
}

const KIND: Record<string, { label: string; tone: Tone }> = {
  cwe: { label: 'CWE', tone: 'rose' }, capec: { label: 'CAPEC', tone: 'amber' }, attack: { label: 'ATT&CK', tone: 'red' },
  d3fend: { label: 'D3FEND', tone: 'emerald' }, car: { label: 'CAR', tone: 'orange' }, csf: { label: 'CSF', tone: 'violet' },
  asvs: { label: 'ASVS', tone: 'sky' }, control: { label: '800-53', tone: 'teal' },
}

// The path from a vulnerability to the control that mitigates it.
const CHAIN: { label: string; sub: string; to: string; icon: typeof Bug; tone: Tone; verb?: string }[] = [
  { label: 'CVE', sub: 'Vulnerability', to: '/cves', icon: Bug, tone: 'zinc', verb: 'classified as' },
  { label: 'CWE', sub: 'Weakness', to: '/cwe', icon: ListOrdered, tone: 'rose', verb: 'exploited by' },
  { label: 'CAPEC', sub: 'Attack pattern', to: '/capec', icon: Swords, tone: 'amber', verb: 'maps to' },
  { label: 'ATT&CK', sub: 'Technique', to: '/attack', icon: Grid3x3, tone: 'red', verb: 'countered by' },
  { label: 'D3FEND', sub: 'Countermeasure', to: '/d3fend', icon: ShieldCheck, tone: 'emerald', verb: 'detected by' },
  { label: 'CAR', sub: 'Analytic', to: '/car', icon: Activity, tone: 'orange', verb: 'mitigated by' },
  { label: '800-53', sub: 'Control', to: '/compliance/frameworks/nist-800-53', icon: ShieldPlus, tone: 'teal' },
]

export function KnowledgeBasePage() {
  const stats = useQuery({ queryKey: ['kb-stats'], queryFn: () => api.kbStats() })
  const masvs = useMasvs()
  const wstg = useWstg()
  const fws = useFrameworks()
  const { isAuthenticated } = useAuth()
  const sync = useQuery({ queryKey: ['sync-status'], queryFn: () => api.syncStatus(), staleTime: 60_000, enabled: isAuthenticated })
  const [query, setQuery] = useState('')
  const q = query.trim()
  const search = useQuery({ queryKey: ['kb-search', q], queryFn: () => api.kbSearch(q), enabled: q.length >= 2 })

  const s = stats.data
  const top10 = OWASP_LISTS.reduce((n, l) => n + l.risks.length, 0)
  const fwTotal = (fws.data?.items ?? []).reduce((n, f) => n + f.count, 0)
  const n53 = fws.byId.get('nist-800-53')?.count
  const n = (v: number | undefined) => (v === undefined ? '—' : v.toLocaleString())

  const totals = useMemo(() => {
    if (!s) return undefined
    return s.cwe + s.capec + s.attack + s.d3fend + s.car + s.asvs + s.csf + s.opencre + top10 + (masvs.data?.items.length ?? 0) + (wstg.data?.items.length ?? 0) + fwTotal
  }, [s, top10, masvs.data, wstg.data, fwTotal])
  const requirements = s ? s.asvs + (masvs.data?.items.length ?? 0) + fwTotal + s.csf : undefined

  const mitre: HubRow[] = [
    { to: '/attack', name: 'MITRE ATT&CK', badge: 'Adversary', badgeTone: 'red', desc: 'Tactics and techniques across Enterprise, ICS and Mobile.', icon: Grid3x3, tone: 'red', value: s?.attack, unit: 'Techniques' },
    { to: '/cwe', name: 'CWE', badge: 'Weakness', badgeTone: 'rose', desc: 'Root-cause weakness types behind every CVE.', icon: ListOrdered, tone: 'rose', value: s?.cwe, unit: 'Weaknesses' },
    { to: '/capec', name: 'CAPEC', badge: 'Attack pattern', badgeTone: 'amber', desc: 'How weaknesses are exploited, linked to ATT&CK.', icon: Swords, tone: 'amber', value: s?.capec, unit: 'Patterns' },
    { to: '/d3fend', name: 'D3FEND', badge: 'Defense', badgeTone: 'emerald', desc: 'Countermeasures mapped to the techniques they counter.', icon: ShieldCheck, tone: 'emerald', value: s?.d3fend, unit: 'Countermeasures' },
    { to: '/car', name: 'CAR', badge: 'Detection', badgeTone: 'orange', desc: 'Detection analytics for ATT&CK techniques.', icon: Activity, tone: 'orange', value: s?.car, unit: 'Analytics' },
  ]
  const owasp: HubRow[] = [
    { to: '/owasp/top10', name: 'OWASP Top 10', badge: 'Awareness', badgeTone: 'rose', desc: `Critical risks across ${OWASP_LISTS.length} domains — web, API, mobile, LLM and more.`, icon: ListOrdered, tone: 'rose', value: top10, unit: 'Risks' },
    { to: '/owasp/asvs', name: 'ASVS', badge: 'Verification', badgeTone: 'sky', desc: 'Web application security requirements by level.', icon: ClipboardCheck, tone: 'sky', value: s?.asvs, unit: 'Requirements' },
    { to: '/owasp/masvs', name: 'MASVS', badge: 'Verification', badgeTone: 'violet', desc: 'Mobile application security controls.', icon: Smartphone, tone: 'violet', value: masvs.data?.items.length, unit: 'Controls' },
    { to: '/owasp/wstg', name: 'WSTG', badge: 'Testing', badgeTone: 'amber', desc: 'Web penetration-testing checklist with objectives.', icon: FlaskConical, tone: 'amber', value: wstg.data?.items.length, unit: 'Tests' },
  ]
  const standards: HubRow[] = [
    { to: '/compliance/frameworks/nist-800-53', name: 'NIST SP 800-53', badge: 'Catalogue', badgeTone: 'teal', desc: 'Security and privacy controls, mapped to ATT&CK.', icon: ShieldPlus, tone: 'teal', value: n53, unit: 'Controls' },
    { to: '/compliance/csf', name: 'NIST CSF 2.0', badge: 'Framework', badgeTone: 'violet', desc: 'Security outcomes across six functions.', icon: BadgeCheck, tone: 'violet', value: s?.csf, unit: 'Outcomes' },
    { to: '/compliance/frameworks', name: 'Frameworks & standards', badge: 'GRC', badgeTone: 'emerald', desc: '800-171, SSDF, CPG, ISO 27001, PCI DSS, SOC 2, CIS.', icon: Layers, tone: 'emerald', value: fws.data?.items.length, unit: 'Frameworks' },
    { to: '/compliance/opencre', name: 'OpenCRE', badge: 'Cross-reference', badgeTone: 'sky', desc: 'Common requirements linked across standards.', icon: Network, tone: 'sky', value: s?.opencre, unit: 'Topics' },
  ]

  const sources = sync.data?.sources ?? []
  const updated = [
    { source: 'attack_matrix', label: 'MITRE ATT&CK' },
    { source: 'cwe', label: 'CWE' },
    { source: 'capec', label: 'CAPEC' },
    { source: 'd3fend', label: 'D3FEND' },
    { source: 'asvs', label: 'OWASP ASVS' },
    { source: 'frameworks', label: 'Frameworks & standards' },
  ].map((u) => ({ ...u, at: sources.find((x) => x.source === u.source)?.last_success_at }))

  return (
    <KbHubShell title="Library" subtitle="The reference layer behind every CVE — weaknesses, attack patterns, techniques, defenses, testing guides and compliance controls, all interlinked.">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-3 2xl:grid-cols-5">
        <StatCard icon={Library} tone="violet" value={n(totals)} label="Total entries" />
        <StatCard icon={Grid3x3} tone="red" value={n(s?.attack)} label="ATT&CK techniques" to="/attack/techniques" />
        <StatCard icon={ListOrdered} tone="rose" value={n(s?.cwe)} label="CWE weaknesses" to="/cwe/weaknesses" />
        <StatCard icon={BookOpen} tone="sky" value={n(top10)} label="OWASP Top 10 risks" to="/owasp/top10" />
        <StatCard icon={Scale} tone="emerald" value={n(requirements)} label="Controls & requirements" to="/compliance" />
      </div>

      <section className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-5">
        <div className="relative">
          <Search className="pointer-events-none absolute top-1/2 left-4 h-5 w-5 -translate-y-1/2 text-zinc-500" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search every source — CWE, CAPEC, technique, countermeasure, analytic, control, requirement…"
            className="w-full rounded-xl border border-zinc-700/60 bg-zinc-950/60 py-3.5 pr-4 pl-12 text-sm text-zinc-200 placeholder-zinc-600 focus:border-violet-400/50 focus:ring-1 focus:ring-violet-400/20 focus:outline-none"
          />
        </div>
        {q.length >= 2 && (
          <div className="mt-3">
            {search.isPending ? <p className="px-1 py-2 text-sm text-zinc-500">Searching…</p> : (search.data?.items.length ?? 0) === 0 ? <p className="px-1 py-2 text-sm text-zinc-500">No matches for “{q}”.</p> : (
              <>
                <div className="mb-2 px-1 text-xs text-zinc-500">{search.data!.items.length} results</div>
                <ul className="divide-y divide-zinc-800/60">
                  {search.data!.items.map((h, i) => {
                    const k = KIND[h.kind] ?? { label: h.kind, tone: 'zinc' as Tone }
                    return (
                      <li key={`${h.kind}-${h.id}-${i}`}>
                        <Link to={hitLink(h)} className="group flex items-center gap-3 rounded-md px-1 py-2 transition-colors hover:bg-zinc-800/40">
                          <span className={`w-16 shrink-0 rounded px-1.5 py-0.5 text-center text-[11px] font-semibold ring-1 ring-inset ${TONE[k.tone].pill}`}>{k.label}</span>
                          <span className="w-28 shrink-0 truncate font-mono text-xs text-sky-400">{h.id}</span>
                          <span className="min-w-0 flex-1 truncate text-sm text-zinc-300 group-hover:text-white">{h.title}</span>
                          <ChevronRight className="h-4 w-4 shrink-0 text-zinc-600 group-hover:text-zinc-400" />
                        </Link>
                      </li>
                    )
                  })}
                </ul>
              </>
            )}
          </div>
        )}
      </section>

      <section className="grid overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40 lg:grid-cols-[minmax(0,1fr)_22rem]">
        <div className="flex gap-4 p-5">
          <Info className="mt-0.5 h-7 w-7 shrink-0 text-violet-400" />
          <div>
            <h2 className="text-lg font-semibold text-zinc-100">About the Knowledge Base</h2>
            <p className="mt-2 text-sm leading-relaxed text-zinc-300">Every CVE in Pahredar connects to reference knowledge: the weakness behind it (CWE), how it is exploited (CAPEC), the adversary technique it enables (ATT&CK), the defenses and detections that answer it (D3FEND, CAR), and the controls that mitigate it (NIST 800-53 and other frameworks). OWASP's standards cover how to build and test against those weaknesses.</p>
          </div>
        </div>
        <div className="border-t border-zinc-800 p-5 lg:border-t-0 lg:border-l">
          <h3 className="text-lg font-semibold text-zinc-100">Key benefits</h3>
          <ul className="mt-3 space-y-2.5 text-sm text-zinc-300">
            {['One search across every source', 'Cross-linked from CVE to control', 'Synced from MITRE, OWASP, NIST and CISA'].map((h) => (
              <li key={h} className="flex items-start gap-2.5"><CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />{h}</li>
            ))}
          </ul>
        </div>
      </section>

      <div className="grid gap-5 xl:grid-cols-3">
        <Column title="MITRE" icon={Grid3x3} tone="red" to="/attack" action="Open MITRE" rows={mitre} n={n} />
        <Column title="OWASP" icon={BookOpen} tone="sky" to="/owasp" action="Open OWASP" rows={owasp} n={n} />
        <Column title="Standards" icon={Scale} tone="emerald" to="/compliance" action="Open Standards" rows={standards} n={n} />
      </div>

      <Card title="How they connect" icon={Workflow} tone="violet">
          <div className="flex flex-wrap items-stretch justify-center gap-y-3">
            {CHAIN.map((c) => {
              const Icon = c.icon
              return (
                <div key={c.label} className="flex items-center">
                  <Link to={c.to} className={`flex w-24 flex-col items-center gap-1.5 rounded-xl p-2.5 text-center ring-1 transition-colors hover:brightness-125 ${TONE[c.tone].tile}`}>
                    <Icon className={`h-5 w-5 ${TONE[c.tone].text}`} />
                    <span className="text-sm font-semibold text-zinc-100">{c.label}</span>
                    <span className="text-[10px] text-zinc-500">{c.sub}</span>
                  </Link>
                  {c.verb && (
                    <div className="flex w-16 flex-col items-center px-1 text-center">
                      <ArrowRight className="h-4 w-4 text-zinc-600" />
                      <span className="text-[10px] leading-tight text-zinc-500">{c.verb}</span>
                    </div>
                  )}
                </div>
              )
            })}
          </div>
          <p className="mt-4 text-center text-xs text-zinc-500">Open any CVE to follow this chain: its CWE, the CAPEC patterns and ATT&CK techniques behind it, then the D3FEND countermeasures, CAR analytics and 800-53 controls.</p>
      </Card>

      {isAuthenticated && <Card title="Recently Updated" icon={Clock3} tone="emerald" action={<ActionLink to="/sync?section=library">Sources</ActionLink>}>
          <ul className="grid gap-x-8 gap-y-2.5 sm:grid-cols-2 xl:grid-cols-3">
            {updated.map((u) => (
              <li key={u.source} className="flex items-center gap-3 text-sm">
                <span className="h-2 w-2 shrink-0 rounded-full bg-violet-400" />
                <span className="min-w-0 flex-1 truncate text-zinc-200">{u.label}</span>
                <span className="shrink-0 text-xs text-zinc-500">{u.at ? relativeTime(u.at) : sync.isPending ? '…' : 'not yet'}</span>
              </li>
            ))}
          </ul>
      </Card>}

      <section className="flex flex-wrap items-center gap-3 rounded-xl border border-zinc-800 bg-zinc-900/40 px-5 py-4">
        <span className="mr-2 flex items-center gap-2 text-sm font-semibold text-zinc-100"><Zap className="h-5 w-5 text-violet-400" />Quick actions</span>
        <QuickAction to="/attack/techniques" icon={Grid3x3} tone="red">ATT&CK techniques</QuickAction>
        <QuickAction to="/cwe/weaknesses" icon={ListOrdered} tone="rose">CWE weaknesses</QuickAction>
        <QuickAction to="/owasp/top10" icon={BookOpen} tone="sky">OWASP Top 10</QuickAction>
        <QuickAction to="/compliance/frameworks" icon={Scale} tone="emerald">Compliance frameworks</QuickAction>
      </section>
    </KbHubShell>
  )
}

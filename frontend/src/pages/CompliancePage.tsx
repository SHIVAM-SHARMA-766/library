import { useQuery } from '@tanstack/react-query'
import { BadgeCheck, CheckCircle2, Clock3, FileText, Grid3x3, Info, Layers, Link2, ListChecks, Network, Search, ShieldPlus, Zap } from 'lucide-react'
import { useMemo } from 'react'
import { Link, Navigate, useSearchParams } from 'react-router'
import { api } from '../api/client'
import { useAuth } from '../lib/auth'
import { ActionLink, IconTile, Loading, StatCard } from '../components/AttackKit'
import { Card, Column, Metric, QuickAction } from '../components/HubKit'
import type { HubRow as Row } from '../components/HubKit'
import { StandardsShell } from '../components/KbShells'
import type { Tone } from '../lib/attack'
import { relativeTime } from '../lib/format'
import { frameworkStyle, useControls, useCsf, useFrameworkControls, useFrameworks, useOpenCre } from '../lib/standards'

// CompliancePage is the Standards home (/compliance): what is here — frameworks,
// control catalogues, standards — how it cross-references, how it ties to
// ATT&CK, and when each source last refreshed.

export function CompliancePage() {
  const [params] = useSearchParams()
  const fws = useFrameworks()
  const csf = useCsf()
  const cre = useOpenCre()
  const controls = useControls()
  const cpg = useFrameworkControls('cisa-cpg')
  const { isAuthenticated } = useAuth()
  const sync = useQuery({ queryKey: ['sync-status'], queryFn: () => api.syncStatus(), staleTime: 60_000, enabled: isAuthenticated })

  const stats = useMemo(() => {
    const csfOutcomes = (csf.data?.items ?? []).filter((e) => e.kind === 'subcategory').length
    const creLinks = (cre.data?.items ?? []).reduce((n, t) => n + t.standards.length, 0)
    const fwEntries = (fws.data?.items ?? []).reduce((n, f) => n + f.count, 0)
    const techs = new Set((controls.data?.items ?? []).flatMap((c) => c.techniques.map((t) => t.id)))
    const cpgLinked = (cpg.data?.items ?? []).filter((c) => (c.refs ?? []).some((r) => r.framework === 'attack')).length
    const cpgTechs = new Set((cpg.data?.items ?? []).flatMap((c) => (c.refs ?? []).filter((r) => r.framework === 'attack').flatMap((r) => r.ids)))
    const standardsLinked = new Set((cre.data?.items ?? []).flatMap((t) => t.standards.map((s) => s.name))).size
    return { csfOutcomes, creLinks, fwEntries, techs: techs.size, cpgLinked, cpgTechs: cpgTechs.size, standardsLinked, total: fwEntries + csfOutcomes + (cre.data?.items.length ?? 0) }
  }, [csf.data, cre.data, fws.data, controls.data, cpg.data])

  // Old ?tab= / ?q= links point at pages that now exist on their own.
  const tab = params.get('tab')
  if (tab === 'csf' || tab === 'opencre') return <Navigate to={`/compliance/${tab}`} replace />
  const q = params.get('q')
  if (q) {
    if (controls.isPending) return <StandardsShell title="Standards & Compliance"><Loading /></StandardsShell>
    return <Navigate to={controls.byId.has(q) ? `/compliance/frameworks/nist-800-53/${q}` : `/compliance/frameworks/nist-800-53?q=${encodeURIComponent(q)}`} replace />
  }

  const fw = (id: string) => fws.byId.get(id)
  const row = (id: string, badge: string, badgeTone: Tone, unitKind: string, unit: string, desc: string): Row => {
    const m = fw(id)
    return { to: `/compliance/frameworks/${id}`, name: m?.name ?? id, badge, badgeTone, summary: m?.kind === 'summary', desc, ...frameworkStyle(id), value: m?.kinds?.[unitKind], unit }
  }
  const frameworks: Row[] = [
    { to: '/compliance/csf', name: 'NIST CSF 2.0', badge: 'Framework', badgeTone: 'emerald', desc: 'Cybersecurity risk-management outcomes across six core functions.', icon: BadgeCheck, tone: 'violet', value: csf.data ? (csf.data.items.filter((e) => e.kind === 'function').length) : undefined, unit: 'Functions' },
    row('nist-ssdf', 'Framework', 'emerald', 'practice', 'Practices', 'Secure Software Development Framework for building secure software.'),
    row('cisa-cpg', 'Framework', 'emerald', 'goal', 'Goals', 'Baseline performance goals for critical infrastructure.'),
  ]
  const catalogues: Row[] = [
    row('nist-800-53', 'Control catalogue', 'sky', 'family', 'Families', 'Security and privacy controls for information systems.'),
    row('nist-800-171', 'Control catalogue', 'sky', 'requirement', 'Requirements', 'Protecting controlled unclassified information in non-federal systems.'),
    row('cis-controls', 'Control catalogue', 'sky', 'control', 'Controls', 'Prioritised controls with 153 safeguards by implementation group.'),
  ]
  const standards: Row[] = [
    row('iso-27001', 'Standard', 'amber', 'control', 'Controls', 'Information security management system requirements and Annex A controls.'),
    row('pci-dss', 'Standard', 'amber', 'requirement', 'Requirements', 'Payment card industry data security standard.'),
    row('soc2', 'Attestation', 'orange', 'criterion', 'Criteria', 'Trust Services Criteria for service organisations.'),
  ]
  const n = (v: number | undefined) => (v === undefined || (v === 0 && fws.isPending) ? '—' : v.toLocaleString())

  const sources = sync.data?.sources ?? []
  const updated = [
    { source: 'frameworks', label: 'NIST 800-53, 800-171, SSDF, CPG & summaries' },
    { source: 'csf', label: 'NIST CSF 2.0' },
    { source: 'controls', label: '800-53 ↔ ATT&CK mappings' },
    { source: 'opencre', label: 'OpenCRE cross-references' },
  ].map((u) => ({ ...u, at: sources.find((s) => s.source === u.source)?.last_success_at }))

  return (
    <StandardsShell title="Standards & Compliance" subtitle="Explore cybersecurity frameworks, control catalogues, compliance standards and cross-standard mappings.">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-3 2xl:grid-cols-5">
        <StatCard icon={Layers} tone="sky" value={n(stats.total || undefined)} label="Total entries" to="/compliance/frameworks" />
        <StatCard icon={BadgeCheck} tone="emerald" value={n(fws.data ? frameworks.length : undefined)} label="Frameworks" to="/compliance/frameworks?category=framework" />
        <StatCard icon={ListChecks} tone="violet" value={n(fws.data ? catalogues.length : undefined)} label="Control catalogues" to="/compliance/frameworks?category=catalogue" />
        <StatCard icon={FileText} tone="orange" value={n(fws.data ? standards.length : undefined)} label="Standards" to="/compliance/frameworks?category=standard" />
        <StatCard icon={Network} tone="rose" value={n(stats.creLinks || undefined)} label="Mappings" to="/compliance/opencre" />
      </div>


      <section className="grid overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40 lg:grid-cols-[minmax(0,1fr)_22rem]">
        <div className="flex gap-4 p-5">
          <Info className="mt-0.5 h-7 w-7 shrink-0 text-sky-400" />
          <div>
            <h2 className="text-lg font-semibold text-zinc-100">About Standards & Compliance</h2>
            <p className="mt-2 text-sm leading-relaxed text-zinc-300">A knowledge base of cybersecurity frameworks, control catalogues, standards and cross-references. It helps SOC analysts, security engineers and compliance teams align controls, understand requirements, and trace how a vulnerability connects to the controls that mitigate it — <span className="text-zinc-100">CVE → ATT&CK technique → 800-53 control</span>.</p>
          </div>
        </div>
        <div className="border-t border-zinc-800 p-5 lg:border-t-0 lg:border-l">
          <h3 className="text-lg font-semibold text-zinc-100">Key benefits</h3>
          <ul className="mt-3 space-y-2.5 text-sm text-zinc-300">
            {[
              'Official NIST and CISA text, synced from source; ISO, PCI and SOC 2 in our own words',
              'Controls mapped to ATT&CK and across standards',
            ].map((h) => (
              <li key={h} className="flex items-start gap-2.5"><CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />{h}</li>
            ))}
          </ul>
        </div>
      </section>

      <div className="grid gap-5 xl:grid-cols-3">
        <Column title="Frameworks" icon={BadgeCheck} tone="emerald" to="/compliance/frameworks?category=framework" action="View all frameworks" rows={frameworks} n={n} />
        <Column title="Control Catalogues" icon={ShieldPlus} tone="violet" to="/compliance/frameworks?category=catalogue" action="View all catalogues" rows={catalogues} n={n} />
        <Column title="Standards" icon={FileText} tone="orange" to="/compliance/frameworks?category=standard" action="View all standards" rows={standards} n={n} />
      </div>

      <div className="grid gap-5 xl:grid-cols-3">
        <Card title="Cross-References" icon={Link2} tone="sky" action={<ActionLink to="/compliance/opencre">View all mappings</ActionLink>}>
          <Link to="/compliance/opencre" className="group flex items-center gap-4 rounded-xl p-2 transition-colors hover:bg-zinc-800/40">
            <IconTile icon={Network} tone="violet" size="lg" />
            <div className="min-w-0 flex-1">
              <div className="font-semibold text-zinc-100 group-hover:text-white">OpenCRE</div>
              <p className="text-sm text-zinc-400">Common requirements linked across {n(stats.standardsLinked || undefined)} standards — ASVS, CWE, 800-53, ISO 27001 and more.</p>
            </div>
            <Metric value={n(cre.data?.items.length)} unit="Topics" />
          </Link>
        </Card>

        <Card title="MITRE ATT&CK Mapping" icon={Grid3x3} tone="red" action={<ActionLink to="/attack">Open ATT&CK</ActionLink>}>
          <div className="flex items-center gap-4">
            <div className="flex shrink-0 flex-col rounded-xl bg-gradient-to-br from-red-950/60 to-zinc-950 px-3 py-2 ring-1 ring-red-900/40">
              <span className="text-lg leading-none font-black text-red-600">MITRE</span>
              <span className="text-lg leading-tight font-black text-red-600">ATT&CK</span>
            </div>
            <div className="grid flex-1 grid-cols-3 divide-x divide-zinc-800 text-center">
              <Metric value={n(stats.techs || undefined)} unit="Techniques mitigated by 800-53" to="/compliance/frameworks/nist-800-53?mapped=1" />
              <Metric value={n(controls.data?.items.length)} unit="800-53 controls mapped" to="/compliance/frameworks/nist-800-53?mapped=1" />
              <Metric value={n(stats.cpgLinked || undefined)} unit={`CPG goals → ${stats.cpgTechs} techniques`} to="/compliance/frameworks/cisa-cpg?mapped=1" />
            </div>
          </div>
        </Card>

        {isAuthenticated && <Card title="Recently Updated" icon={Clock3} tone="emerald" action={<ActionLink to="/sync?section=standards">Sources</ActionLink>}>
          <ul className="space-y-2.5">
            {updated.map((u) => (
              <li key={u.source} className="flex items-center gap-3 text-sm">
                <span className="h-2 w-2 shrink-0 rounded-full bg-sky-400" />
                <span className="min-w-0 flex-1 truncate text-zinc-200">{u.label}</span>
                <span className="shrink-0 text-xs text-zinc-500">{u.at ? relativeTime(u.at) : sync.isPending ? '…' : 'not yet'}</span>
              </li>
            ))}
          </ul>
        </Card>}
      </div>

      <section className="flex flex-wrap items-center gap-3 rounded-xl border border-zinc-800 bg-zinc-900/40 px-5 py-4">
        <span className="mr-2 flex items-center gap-2 text-sm font-semibold text-zinc-100"><Zap className="h-5 w-5 text-sky-400" />Quick actions</span>
        <QuickAction to="/compliance/frameworks?category=framework" icon={Search} tone="sky">Explore frameworks</QuickAction>
        <QuickAction to="/compliance/frameworks/nist-800-53" icon={ShieldPlus} tone="emerald">Browse 800-53 controls</QuickAction>
        <QuickAction to="/compliance/frameworks?category=standard" icon={FileText} tone="violet">Explore standards</QuickAction>
        <QuickAction to="/compliance/opencre" icon={Link2} tone="orange">View mappings</QuickAction>
      </section>
    </StandardsShell>
  )
}

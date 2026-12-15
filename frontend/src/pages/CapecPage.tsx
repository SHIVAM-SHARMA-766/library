import { BarChart3, CheckCircle2, Flame, Grid3x3, Layers, ListTree, Swords, TrendingUp } from 'lucide-react'
import { useMemo } from 'react'
import { Link } from 'react-router'
import { ActionLink, BarList, Chip, CountBadge, ErrorPanel, IconTile, IdLink, Loading, Panel, ROW, StatCard, TD, Table } from '../components/AttackKit'
import { CapecShell } from '../components/KbShells'
import { TONE } from '../lib/attack'
import { CAPEC_ABSTRACTIONS, SEVERITIES, severityTone, useCapecIndex } from '../lib/mitrekb'

// CapecPage is the CAPEC overview (/capec): how many attack patterns there are,
// how severe, how they are layered, and which bridge most into ATT&CK.

export function CapecPage() {
  const index = useCapecIndex()
  const items = useMemo(() => index.data?.items ?? [], [index.data])

  const s = useMemo(() => {
    const bySev = new Map<string, number>()
    const byAbs = new Map<string, number>()
    for (const c of items) {
      bySev.set(c.severity || 'Unrated', (bySev.get(c.severity || 'Unrated') ?? 0) + 1)
      if (c.abstraction) byAbs.set(c.abstraction, (byAbs.get(c.abstraction) ?? 0) + 1)
    }
    return {
      bySev, byAbs,
      severe: items.filter((c) => c.severity === 'High' || c.severity === 'Very High').length,
      toAttack: items.filter((c) => c.attack_count > 0).length,
      toCwe: items.filter((c) => c.cwe_count > 0).length,
      bridges: [...items].sort((a, b) => b.attack_count - a.attack_count || b.cwe_count - a.cwe_count).slice(0, 8),
    }
  }, [items])

  const n = (v: number) => (index.data ? v.toLocaleString() : '—')

  return (
    <CapecShell title="MITRE CAPEC — Attack Patterns" subtitle="Common Attack Pattern Enumeration and Classification — how adversaries exploit weaknesses, bridging CWE to ATT&CK.">
      <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        <StatCard icon={Swords} tone="amber" value={n(items.length)} label="Attack patterns" to="/capec/patterns" />
        <StatCard icon={Flame} tone="red" value={n(s.severe)} label="High or very high severity" to="/capec/patterns?severity=high-plus" />
        <StatCard icon={ListTree} tone="rose" value={n(s.toCwe)} label="Linked to weaknesses (CWE)" to="/capec/patterns?sort=cwe" />
        <StatCard icon={Grid3x3} tone="violet" value={n(s.toAttack)} label="Mapped to ATT&CK" to="/capec/patterns?sort=attack" />
      </div>

      <section className="grid overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40 lg:grid-cols-[minmax(0,1fr)_20rem]">
        <div className="p-5">
          <div className="flex items-center gap-2.5">
            <span className="h-4 w-1 rounded-full bg-sky-500" />
            <h2 className="text-[15px] font-semibold text-zinc-100">CAPEC Overview</h2>
          </div>
          <div className="mt-4 flex flex-col gap-5 sm:flex-row sm:items-center">
            <div className="flex shrink-0 flex-col items-start rounded-xl bg-gradient-to-br from-red-950/50 to-zinc-950 px-6 py-5 ring-1 ring-red-900/40">
              <span className="text-3xl leading-none font-black tracking-tight text-red-600">MITRE</span>
              <span className="text-3xl leading-tight font-black tracking-tight text-red-600">CAPEC<sup className="text-xs">™</sup></span>
            </div>
            <div className="space-y-3 text-sm leading-relaxed text-zinc-300">
              <p>CAPEC catalogues the common methods adversaries use to exploit known weaknesses. Each pattern describes the attack's prerequisites, execution flow, indicators and mitigations.</p>
              <p className="text-zinc-400">It is the "how" between a weakness (CWE) and an adversary technique (ATT&CK) — patterns link to the weaknesses they abuse and the techniques they map to.</p>
            </div>
          </div>
        </div>
        <div className="border-t border-zinc-800 p-5 lg:border-t-0 lg:border-l">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-zinc-100">Key highlights</h3>
            <ActionLink href="https://capec.mitre.org/about/">Learn more</ActionLink>
          </div>
          <ul className="mt-3 space-y-2.5 text-sm text-zinc-300">
            {['Step-by-step execution flows', 'Prerequisites, indicators and mitigations', 'Typical severity and likelihood', 'Cross-linked to CWE and ATT&CK'].map((h) => (
              <li key={h} className="flex items-start gap-2.5"><CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" />{h}</li>
            ))}
          </ul>
        </div>
      </section>

      <Panel title="Abstraction Levels" icon={Layers} action={<ActionLink to="/capec/patterns">All patterns</ActionLink>}>
        {index.isPending ? <Loading /> : index.isError ? <ErrorPanel error={index.error} /> : (
          <div className="grid gap-3 md:grid-cols-3">
            {CAPEC_ABSTRACTIONS.map((a) => (
              <Link key={a.key} to={`/capec/patterns?abstraction=${a.key}`} className="group relative flex items-start gap-3.5 overflow-hidden rounded-xl border border-zinc-800 bg-zinc-950/40 p-4 pl-5 transition-colors hover:border-zinc-700 hover:bg-zinc-900">
                <span className={`absolute inset-y-0 left-0 w-1 ${TONE[a.tone].bar}`} />
                <IconTile icon={Layers} tone={a.tone} />
                <div className="min-w-0 flex-1">
                  <div className="text-sm font-semibold text-zinc-100 group-hover:text-white">{a.key}</div>
                  <div className="text-xs font-medium text-sky-400">{(s.byAbs.get(a.key) ?? 0).toLocaleString()} patterns</div>
                  <div className="mt-1 text-xs text-zinc-500">{a.blurb}</div>
                </div>
              </Link>
            ))}
          </div>
        )}
      </Panel>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_26rem]">
        <Panel title="Patterns bridging most into ATT&CK" icon={TrendingUp} flush action={<ActionLink to="/capec/patterns?sort=attack">View all</ActionLink>}>
          {index.isPending ? <div className="p-5"><Loading /></div> : (
            <Table columns={[{ label: 'CAPEC ID' }, { label: 'Attack pattern' }, { label: 'Severity', className: 'hidden md:table-cell' }, { label: 'CWE', className: 'text-center hidden sm:table-cell' }, { label: 'ATT&CK', className: 'text-center' }]}>
              {s.bridges.map((c) => (
                <tr key={c.id} className={ROW}>
                  <td className={TD}><IdLink to={`/capec/${c.id}`}>{c.id}</IdLink></td>
                  <td className={TD}><Link to={`/capec/${c.id}`} className="line-clamp-1 text-zinc-200 hover:text-sky-200">{c.name}</Link></td>
                  <td className={`${TD} hidden md:table-cell`}>{c.severity ? <Chip tone={severityTone(c.severity)}>{c.severity}</Chip> : <span className="text-zinc-600">—</span>}</td>
                  <td className={`${TD} hidden text-center text-zinc-300 tabular-nums sm:table-cell`}>{c.cwe_count}</td>
                  <td className={`${TD} text-center`}><CountBadge n={c.attack_count} /></td>
                </tr>
              ))}
            </Table>
          )}
        </Panel>

        <Panel title="Typical Severity" icon={BarChart3}>
          <p className="mb-3 text-xs text-zinc-500">How damaging a successful attack typically is, as rated by CAPEC.</p>
          <BarList rows={[...SEVERITIES.map((v) => ({ label: v.key, value: s.bySev.get(v.key) ?? 0, tone: v.tone, to: `/capec/patterns?severity=${encodeURIComponent(v.key)}` })), { label: 'Unrated', value: s.bySev.get('Unrated') ?? 0, tone: 'zinc' as const }]} labelWidth="6rem" />
        </Panel>
      </div>
    </CapecShell>
  )
}

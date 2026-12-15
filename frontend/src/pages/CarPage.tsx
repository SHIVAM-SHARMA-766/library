import { Activity, BarChart3, CheckCircle2, Crosshair, Database, Grid3x3, TrendingUp } from 'lucide-react'
import { useMemo } from 'react'
import { Link } from 'react-router'
import { ActionLink, BarList, CountBadge, ErrorPanel, IdLink, Loading, Panel, ROW, StatCard, TacticPill, TD, Table } from '../components/AttackKit'
import { CarShell } from '../components/KbShells'
import { tacticMeta, useTechniqueIndex } from '../lib/attack'
import { coverageTone, tacticShort, useCar } from '../lib/mitrekb'

// CarPage is the CAR overview (/car): how much of ATT&CK the analytics cover,
// by tactic and coverage level, which data they rely on, and the techniques
// with the most detection analytics.

export function CarPage() {
  const car = useCar()
  const techniques = useTechniqueIndex()
  const items = useMemo(() => car.data?.items ?? [], [car.data])

  const s = useMemo(() => {
    const techCount = new Map<string, number>()
    const tacCount = new Map<string, number>()
    const covCount = new Map<string, number>()
    const objCount = new Map<string, number>()
    for (const a of items) {
      const tacs = new Set<string>()
      for (const t of a.techniques) {
        techCount.set(t.id, (techCount.get(t.id) ?? 0) + 1)
        if (t.coverage) covCount.set(t.coverage, (covCount.get(t.coverage) ?? 0) + 1)
        for (const tc of t.tactics ?? []) tacs.add(tc)
      }
      for (const tc of tacs) tacCount.set(tc, (tacCount.get(tc) ?? 0) + 1)
      for (const obj of new Set(a.fields.map((f) => f.split('/')[0]))) objCount.set(obj, (objCount.get(obj) ?? 0) + 1)
    }
    return {
      techCount,
      tactics: [...tacCount.entries()].sort((a, b) => b[1] - a[1]),
      coverage: ['High', 'Moderate', 'Medium', 'Low'].map((k) => ({ label: k, value: covCount.get(k) ?? 0, tone: coverageTone(k), to: `/car/analytics?coverage=${k}` })).filter((r) => r.value > 0),
      objectTotal: objCount.size,
      objects: [...objCount.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8),
      topTechs: [...techCount.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8),
    }
  }, [items])

  const n = (v: number) => (car.data ? v.toLocaleString() : '—')

  return (
    <CarShell title="MITRE CAR — Cyber Analytics Repository" subtitle="Detection analytics, each mapped to the ATT&CK techniques it helps find.">
      <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        <StatCard icon={Activity} tone="amber" value={n(items.length)} label="Detection analytics" to="/car/analytics" />
        <StatCard icon={Grid3x3} tone="red" value={n(s.techCount.size)} label="ATT&CK techniques covered" />
        <StatCard icon={Crosshair} tone="violet" value={n(s.tactics.length)} label="Tactics covered" />
        <StatCard icon={Database} tone="cyan" value={n(s.objectTotal)} label="Data-model objects used" />
      </div>

      <section className="grid overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40 lg:grid-cols-[minmax(0,1fr)_20rem]">
        <div className="p-5">
          <div className="flex items-center gap-2.5">
            <span className="h-4 w-1 rounded-full bg-sky-500" />
            <h2 className="text-[15px] font-semibold text-zinc-100">CAR Overview</h2>
          </div>
          <div className="mt-4 flex flex-col gap-5 sm:flex-row sm:items-center">
            <div className="flex shrink-0 flex-col items-start rounded-xl bg-gradient-to-br from-red-950/50 to-zinc-950 px-6 py-5 ring-1 ring-red-900/40">
              <span className="text-3xl leading-none font-black tracking-tight text-red-600">MITRE</span>
              <span className="text-3xl leading-tight font-black tracking-tight text-red-600">CAR</span>
            </div>
            <div className="space-y-3 text-sm leading-relaxed text-zinc-300">
              <p>The Cyber Analytics Repository is a knowledge base of detection analytics. Each analytic is a concrete detection idea — what to look for, in which data — mapped to the ATT&CK techniques it helps detect and how completely.</p>
              <p className="text-zinc-400">Analytics are written against the CAR data model (process, file, network flow…), so they translate to any SIEM or EDR that collects that telemetry.</p>
            </div>
          </div>
        </div>
        <div className="border-t border-zinc-800 p-5 lg:border-t-0 lg:border-l">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-zinc-100">Key highlights</h3>
            <ActionLink href="https://car.mitre.org/">Learn more</ActionLink>
          </div>
          <ul className="mt-3 space-y-2.5 text-sm text-zinc-300">
            {['Detection logic mapped to ATT&CK', 'Per-technique coverage level', 'Tool-agnostic data model', 'Shown on every ATT&CK technique page here'].map((h) => (
              <li key={h} className="flex items-start gap-2.5"><CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" />{h}</li>
            ))}
          </ul>
        </div>
      </section>

      {car.isPending ? <Loading /> : car.isError ? <ErrorPanel error={car.error} /> : (
        <>
          <div className="grid gap-5 lg:grid-cols-2">
            <Panel title="Analytics by ATT&CK Tactic" icon={Crosshair}>
              <BarList rows={s.tactics.map(([k, v]) => {
                const m = tacticMeta(tacticShort(k))
                return { label: k, value: v, tone: m.tone, icon: m.icon, to: `/car/analytics?tactic=${encodeURIComponent(k)}` }
              })} labelWidth="10rem" />
            </Panel>
            <div className="space-y-5">
              <Panel title="Technique Coverage Level" icon={BarChart3}>
                <p className="mb-3 text-xs text-zinc-500">How completely each analytic covers the techniques it maps to (analytic × technique pairs).</p>
                <BarList rows={s.coverage} labelWidth="6rem" />
              </Panel>
              <Panel title="Data the Analytics Rely On" icon={Database}>
                <BarList rows={s.objects.map(([k, v]) => ({ label: k, value: v, tone: 'cyan' as const, to: `/car/analytics?object=${encodeURIComponent(k)}` }))} labelWidth="8rem" />
              </Panel>
            </div>
          </div>

          <Panel title="Techniques with the most analytics" icon={TrendingUp} flush action={<ActionLink to="/car/analytics">All analytics</ActionLink>}>
            <Table columns={[{ label: 'Technique ID' }, { label: 'Technique' }, { label: 'Tactic', className: 'hidden md:table-cell' }, { label: 'Analytics', className: 'text-center' }]}>
              {s.topTechs.map(([id, count]) => {
                const t = techniques.byId.get(id)
                return (
                  <tr key={id} className={ROW}>
                    <td className={TD}><IdLink to={`/attack/techniques/${id}`}>{id}</IdLink></td>
                    <td className={TD}><Link to={`/car/analytics?q=${id}`} className="text-zinc-200 hover:text-sky-200">{t?.name ?? id}</Link></td>
                    <td className={`${TD} hidden md:table-cell`}>{t?.tactics[0] && <TacticPill shortname={t.tactics[0]} />}</td>
                    <td className={`${TD} text-center`}><CountBadge n={count} /></td>
                  </tr>
                )
              })}
            </Table>
          </Panel>
        </>
      )}
    </CarShell>
  )
}

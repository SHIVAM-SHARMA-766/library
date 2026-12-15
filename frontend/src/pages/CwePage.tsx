import { Bug, CheckCircle2, Layers, Link2, ShieldAlert, Swords, Target, TrendingUp } from 'lucide-react'
import { useMemo } from 'react'
import { Link } from 'react-router'
import { ActionLink, BarList, Chip, CountBadge, ErrorPanel, IconTile, IdLink, Loading, Panel, ROW, StatCard, TD, Table } from '../components/AttackKit'
import { CweShell } from '../components/KbShells'
import { abstractionTone, CWE_ABSTRACTIONS, useCweIndex } from '../lib/mitrekb'
import { TONE } from '../lib/attack'

// CwePage is the CWE overview (/cwe): what the dictionary holds, how it is
// layered, which weaknesses tracked CVEs hit most, and what they put at risk.

export function CwePage() {
  const index = useCweIndex()
  const items = useMemo(() => index.data?.items ?? [], [index.data])

  const s = useMemo(() => {
    const byAbs = new Map<string, number>()
    const byScope = new Map<string, number>()
    for (const c of items) {
      if (c.abstraction) byAbs.set(c.abstraction, (byAbs.get(c.abstraction) ?? 0) + 1)
      for (const sc of c.scopes) byScope.set(sc, (byScope.get(sc) ?? 0) + 1)
    }
    return {
      byAbs,
      scopes: [...byScope.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8),
      withCves: items.filter((c) => c.cve_count > 0).length,
      withCapec: items.filter((c) => c.capec_count > 0).length,
      deprecated: items.filter((c) => c.status === 'Deprecated' || c.status === 'Obsolete').length,
      top: [...items].sort((a, b) => b.cve_count - a.cve_count).slice(0, 10),
    }
  }, [items])

  const n = (v: number) => (index.data ? v.toLocaleString() : '—')
  const topMax = s.top[0]?.cve_count ?? 1

  return (
    <CweShell title="MITRE CWE — Common Weakness Enumeration" subtitle="The dictionary of software and hardware weakness types — the root causes that CVEs are classified under.">
      <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        <StatCard icon={Bug} tone="rose" value={n(items.length)} label="Weaknesses" to="/cwe/weaknesses" />
        <StatCard icon={Target} tone="sky" value={n(s.withCves)} label="Referenced by tracked CVEs" to="/cwe/weaknesses?sort=cves" />
        <StatCard icon={Swords} tone="amber" value={n(s.withCapec)} label="Linked to attack patterns" to="/cwe/weaknesses?sort=capec" />
        <StatCard icon={ShieldAlert} tone="zinc" value={n(s.deprecated)} label="Deprecated or obsolete" to="/cwe/weaknesses?status=Deprecated" />
      </div>

      <section className="grid overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40 lg:grid-cols-[minmax(0,1fr)_20rem]">
        <div className="p-5">
          <div className="flex items-center gap-2.5">
            <span className="h-4 w-1 rounded-full bg-sky-500" />
            <h2 className="text-[15px] font-semibold text-zinc-100">CWE Overview</h2>
          </div>
          <div className="mt-4 flex flex-col gap-5 sm:flex-row sm:items-center">
            <div className="flex shrink-0 flex-col items-start rounded-xl bg-gradient-to-br from-red-950/50 to-zinc-950 px-6 py-5 ring-1 ring-red-900/40">
              <span className="text-3xl leading-none font-black tracking-tight text-red-600">MITRE</span>
              <span className="text-3xl leading-tight font-black tracking-tight text-red-600">CWE<sup className="text-xs">™</sup></span>
            </div>
            <div className="space-y-3 text-sm leading-relaxed text-zinc-300">
              <p>CWE is a community-developed list of common software and hardware weakness types. A weakness is a flaw that, under the right conditions, can become a vulnerability — every CVE record is classified under one or more of them.</p>
              <p className="text-zinc-400">Entries are layered from abstract Pillars down to technology-specific Variants, and link to the CAPEC attack patterns that exploit them.</p>
            </div>
          </div>
        </div>
        <div className="border-t border-zinc-800 p-5 lg:border-t-0 lg:border-l">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-zinc-100">Key highlights</h3>
            <ActionLink href="https://cwe.mitre.org/about/">Learn more</ActionLink>
          </div>
          <ul className="mt-3 space-y-2.5 text-sm text-zinc-300">
            {['Root-cause taxonomy behind CVEs', 'Consequences, detection and mitigations per weakness', 'Bad vs. good code examples', 'Linked here to CVEs, CAPEC and OpenCRE standards'].map((h) => (
              <li key={h} className="flex items-start gap-2.5"><CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" />{h}</li>
            ))}
          </ul>
        </div>
      </section>

      <Panel title="Abstraction Levels" icon={Layers} action={<ActionLink to="/cwe/weaknesses">All weaknesses</ActionLink>}>
        {index.isPending ? <Loading /> : index.isError ? <ErrorPanel error={index.error} /> : (
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-5">
            {CWE_ABSTRACTIONS.map((a) => (
              <Link key={a.key} to={`/cwe/weaknesses?abstraction=${a.key}`} className="group relative flex items-start gap-3.5 overflow-hidden rounded-xl border border-zinc-800 bg-zinc-950/40 p-4 pl-5 transition-colors hover:border-zinc-700 hover:bg-zinc-900">
                <span className={`absolute inset-y-0 left-0 w-1 ${TONE[a.tone].bar}`} />
                <IconTile icon={Layers} tone={a.tone} />
                <div className="min-w-0 flex-1">
                  <div className="text-sm font-semibold text-zinc-100 group-hover:text-white">{a.key}</div>
                  <div className="text-xs font-medium text-sky-400">{(s.byAbs.get(a.key) ?? 0).toLocaleString()} weaknesses</div>
                  <div className="mt-1 text-xs text-zinc-500">{a.blurb}</div>
                </div>
              </Link>
            ))}
          </div>
        )}
      </Panel>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_26rem]">
        <Panel title="Most-referenced weaknesses" icon={TrendingUp} flush action={<ActionLink to="/cwe/weaknesses?sort=cves">View all</ActionLink>}>
          {index.isPending ? <div className="p-5"><Loading /></div> : (
            <Table columns={[{ label: 'CWE ID' }, { label: 'Name' }, { label: 'Abstraction', className: 'hidden md:table-cell' }, { label: 'Tracked CVEs', className: 'w-56' }]}>
              {s.top.map((c) => (
                <tr key={c.id} className={ROW}>
                  <td className={TD}><IdLink to={`/cwe/${c.id}`}>{c.id}</IdLink></td>
                  <td className={TD}><Link to={`/cwe/${c.id}`} className="line-clamp-1 text-zinc-200 hover:text-sky-200">{c.name}</Link></td>
                  <td className={`${TD} hidden md:table-cell`}>{c.abstraction && <Chip tone={abstractionTone(CWE_ABSTRACTIONS, c.abstraction)}>{c.abstraction}</Chip>}</td>
                  <td className={TD}>
                    <span className="flex items-center gap-2.5">
                      <span className="h-2 flex-1 overflow-hidden rounded-full bg-zinc-800/80"><span className="block h-full rounded-full bg-sky-500" style={{ width: `${(c.cve_count / topMax) * 100}%` }} /></span>
                      <span className="w-14 text-right text-zinc-300 tabular-nums">{c.cve_count.toLocaleString()}</span>
                    </span>
                  </td>
                </tr>
              ))}
            </Table>
          )}
        </Panel>

        <div className="space-y-5">
          <Panel title="What weaknesses put at risk" icon={ShieldAlert}>
            <p className="mb-3 text-xs text-zinc-500">Number of weaknesses whose documented consequences touch each security property.</p>
            <BarList rows={s.scopes.map(([k, v]) => ({ label: k, value: v, tone: 'rose', to: `/cwe/weaknesses?scope=${encodeURIComponent(k)}` }))} />
          </Panel>
          <Panel title="Explore further" icon={Link2}>
            <ul className="space-y-2 text-sm">
              <li className="flex items-center justify-between gap-2"><span className="text-zinc-300">Attack patterns that exploit weaknesses</span><CountBadge n={s.withCapec} /></li>
              <li><Link to="/capec" className="text-sky-400 hover:text-sky-300">Browse MITRE CAPEC →</Link></li>
              <li><Link to="/cves" className="text-sky-400 hover:text-sky-300">Search CVEs by weakness (cwe:79) →</Link></li>
            </ul>
          </Panel>
        </div>
      </div>
    </CweShell>
  )
}

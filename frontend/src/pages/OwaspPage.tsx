import { BarChart3, BookOpen, CheckCircle2, ListOrdered, ShieldAlert } from 'lucide-react'
import { useMemo } from 'react'
import { Link, Navigate, useSearchParams } from 'react-router'
import { ActionLink, BarList, CountBadge, IconTile, IdLink, Panel, ROW, StatCard, TD, Table } from '../components/AttackKit'
import { OwaspShell } from '../components/KbShells'
import { TONE } from '../lib/attack'
import { OWASP_LISTS } from '../lib/owasp'
import { ASVS_LEVELS, OWASP_STANDARDS, useAsvs, useMasvs, useWstg } from '../lib/owaspkb'

// OwaspPage is the OWASP overview (/owasp): the four standards, the Top 10
// lists, the web Top 10 at a glance and ASVS by verification level.

export function OwaspPage() {
  const [params] = useSearchParams()
  const asvs = useAsvs()
  const masvs = useMasvs()
  const wstg = useWstg()

  const levels = useMemo(() => {
    const items = asvs.data?.items ?? []
    return ASVS_LEVELS.map((l) => ({ label: l.label, value: items.filter((r) => r.level === l.level).length, tone: l.tone, to: `/owasp/asvs?level=${l.level}` }))
  }, [asvs.data])

  // Old ?tab= links point at what are now their own pages.
  const tab = params.get('tab')
  if (tab && OWASP_STANDARDS.some((s) => s.key === tab)) return <Navigate to={`/owasp/${tab}`} replace />

  const risks = OWASP_LISTS.reduce((n, l) => n + l.risks.length, 0)
  const counts: Record<string, { n: number | undefined; noun: string }> = {
    top10: { n: risks, noun: 'risks' },
    asvs: { n: asvs.data?.items.length, noun: 'requirements' },
    masvs: { n: masvs.data?.items.length, noun: 'controls' },
    wstg: { n: wstg.data?.items.length, noun: 'tests' },
  }
  const countText = (k: string) => (counts[k].n === undefined ? '—' : `${counts[k].n} ${counts[k].noun}`)
  const web = OWASP_LISTS.find((l) => l.id === 'web')!

  return (
    <OwaspShell title="OWASP — Open Worldwide Application Security Project" subtitle="Community security standards: risk awareness, verification requirements and testing guidance.">
      <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        {OWASP_STANDARDS.map((s) => <StatCard key={s.key} icon={s.icon} tone={s.tone} value={counts[s.key].n ?? '—'} label={`${s.name} ${counts[s.key].noun}`} to={s.to} />)}
      </div>

      <section className="grid overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40 lg:grid-cols-[minmax(0,1fr)_20rem]">
        <div className="p-5">
          <div className="flex items-center gap-2.5">
            <span className="h-4 w-1 rounded-full bg-sky-500" />
            <h2 className="text-[15px] font-semibold text-zinc-100">OWASP Overview</h2>
          </div>
          <div className="mt-4 flex flex-col gap-5 sm:flex-row sm:items-center">
            <div className="flex shrink-0 items-center rounded-xl bg-gradient-to-br from-sky-950/60 to-zinc-950 px-6 py-6 ring-1 ring-sky-900/40">
              <span className="text-4xl leading-none font-black tracking-tight text-sky-500">OWASP</span>
            </div>
            <div className="space-y-3 text-sm leading-relaxed text-zinc-300">
              <p>OWASP is an open community producing freely available application-security standards. Its Top 10 lists raise awareness of the most critical risks; ASVS and MASVS turn that into verifiable requirements; the WSTG explains how to test for them.</p>
              <p className="text-zinc-400">Top 10 risks map to the CWE weaknesses behind them, so each risk links here to the weaknesses and the CVEs classified under them.</p>
            </div>
          </div>
        </div>
        <div className="border-t border-zinc-800 p-5 lg:border-t-0 lg:border-l">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-zinc-100">Key highlights</h3>
            <ActionLink href="https://owasp.org/about/">Learn more</ActionLink>
          </div>
          <ul className="mt-3 space-y-2.5 text-sm text-zinc-300">
            {['Top 10 across web, API, mobile, LLM, CI/CD, Kubernetes', 'Level-based verification requirements', 'Mobile security controls', 'Step-by-step testing objectives'].map((h) => (
              <li key={h} className="flex items-start gap-2.5"><CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" />{h}</li>
            ))}
          </ul>
        </div>
      </section>

      <Panel title="Standards" icon={BookOpen}>
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          {OWASP_STANDARDS.map((s) => (
            <Link key={s.key} to={s.to} className="group relative flex items-start gap-3.5 overflow-hidden rounded-xl border border-zinc-800 bg-zinc-950/40 p-4 pl-5 transition-colors hover:border-zinc-700 hover:bg-zinc-900">
              <span className={`absolute inset-y-0 left-0 w-1 ${TONE[s.tone].bar}`} />
              <IconTile icon={s.icon} tone={s.tone} />
              <div className="min-w-0 flex-1">
                <div className="text-sm font-semibold text-zinc-100 group-hover:text-white">{s.name}</div>
                <div className="text-xs font-medium text-sky-400">{countText(s.key)}</div>
                <div className="mt-1 text-xs text-zinc-500">{s.blurb}</div>
              </div>
            </Link>
          ))}
        </div>
      </Panel>

      <Panel title="Top 10 Lists" icon={ListOrdered} action={<ActionLink to="/owasp/top10">Open Top 10</ActionLink>}>
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
          {OWASP_LISTS.map((l) => (
            <Link key={l.id} to={`/owasp/top10?list=${l.id}`} className="group flex items-start gap-3.5 rounded-xl border border-zinc-800 bg-zinc-950/40 p-4 transition-colors hover:border-zinc-700 hover:bg-zinc-900">
              <IconTile icon={ShieldAlert} tone="rose" />
              <div className="min-w-0 flex-1">
                <div className="flex items-baseline gap-2"><span className="text-sm font-semibold text-zinc-100 group-hover:text-white">{l.name}</span>{l.year && <span className="text-xs text-zinc-500">{l.year}</span>}</div>
                <div className="text-xs font-medium text-sky-400">{l.risks.length} risks</div>
                <div className="mt-1 text-xs text-zinc-500">{l.blurb}</div>
              </div>
            </Link>
          ))}
        </div>
      </Panel>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_26rem]">
        <Panel title={`OWASP Top 10 — ${web.name} ${web.year}`} icon={ShieldAlert} flush action={<ActionLink to="/owasp/top10?list=web">View list</ActionLink>}>
          <Table columns={[{ label: '#', className: 'w-10' }, { label: 'Code' }, { label: 'Risk' }, { label: 'CWEs', className: 'text-center' }]}>
            {web.risks.map((r, i) => (
              <tr key={r.slug} className={ROW}>
                <td className={`${TD} font-mono text-zinc-500`}>{i + 1}</td>
                <td className={TD}><IdLink to={`/owasp/web/${r.slug}`}>{r.code}</IdLink></td>
                <td className={TD}><Link to={`/owasp/web/${r.slug}`} className="text-zinc-200 hover:text-sky-200">{r.name}</Link></td>
                <td className={`${TD} text-center`}><CountBadge n={r.cwes.length} /></td>
              </tr>
            ))}
          </Table>
        </Panel>
        <Panel title="ASVS Requirements by Level" icon={BarChart3}>
          <p className="mb-3 text-xs text-zinc-500">The minimum verification level each ASVS v5 requirement applies at. L2 includes L1; L3 includes both.</p>
          <BarList rows={levels} labelWidth="9rem" />
        </Panel>
      </div>
    </OwaspShell>
  )
}

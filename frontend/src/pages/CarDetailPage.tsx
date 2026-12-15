import { Activity, BarChart3, Database, Grid3x3, Info, Link2 } from 'lucide-react'
import { Link, useParams } from 'react-router'
import { AttackHeatmap } from '../components/AttackHeatmap'
import { TacticSpread } from '../components/AttackEntity'
import { ActionLink, Chip, DetailHero, Empty, ErrorPanel, ExtLink, FactList, IdLink, Loading, Panel, ROW, SectionTabs, SideCard, TacticPill, TD, Table, useTab } from '../components/AttackKit'
import type { SectionTab } from '../components/AttackKit'
import { CarShell } from '../components/KbShells'
import { useTechniqueIndex } from '../lib/attack'
import { coverageTone, tacticShort, useCar } from '../lib/mitrekb'

// CarDetailPage: one CAR analytic (/car/:id) — the techniques it detects and
// how completely, and the data-model fields it reads. Served from the cached
// analytics list.

export function CarDetailPage() {
  const { id = '' } = useParams()
  const car = useCar()
  const techniques = useTechniqueIndex()
  const a = car.byId.get(id)

  const tabs: SectionTab[] = [
    { key: 'overview', label: 'Overview', icon: Info },
    { key: 'matrix', label: 'Matrix', icon: Grid3x3 },
  ]
  const [tab, setTab] = useTab(tabs)

  const crumbs = [{ label: 'Analytics', to: '/car/analytics' }, { label: id }]
  if (car.isPending) return <CarShell title="MITRE CAR — Analytic Details" crumbs={crumbs}><Loading /></CarShell>
  if (car.isError) return <CarShell title="MITRE CAR — Analytic Details" crumbs={crumbs}><ErrorPanel error={car.error} /></CarShell>
  if (!a) return <CarShell title="MITRE CAR — Analytic Details" crumbs={crumbs}><Empty>Unknown analytic.</Empty></CarShell>

  const url = `https://car.mitre.org/analytics/${a.id}/`
  const ids = a.techniques.map((t) => t.id)
  const tacs = [...new Set(a.techniques.flatMap((t) => t.tactics ?? []))]
  const byObject = new Map<string, string[]>()
  for (const f of a.fields) {
    const [obj, ...rest] = f.split('/')
    if (!byObject.has(obj)) byObject.set(obj, [])
    byObject.get(obj)!.push(rest.join('/'))
  }

  return (
    <CarShell title="MITRE CAR — Analytic Details" subtitle={`Detailed information about analytic ${a.id} — ${a.title}.`} url={url} crumbs={crumbs}>
      <DetailHero
        icon={Activity}
        tone="amber"
        title={<>{a.id} <span className="text-zinc-500">–</span> {a.title}</>}
        badges={tacs.slice(0, 3).map((t) => <TacticPill key={t} shortname={tacticShort(t)} />)}
        side={
          <SideCard icon={Grid3x3} title="Detects ATT&CK" action={<ActionLink href={url}>View in CAR</ActionLink>}>
            <div className="text-4xl font-bold tracking-tight text-sky-400 tabular-nums">{a.techniques.length}</div>
            <div className="text-sm text-zinc-400">technique{a.techniques.length === 1 ? '' : 's'}</div>
            <div className="mt-3"><FactList rows={[['Tactics', tacs.length], ['Data fields', a.fields.length]]} /></div>
          </SideCard>
        }
      >
        <p className="text-sm text-zinc-400">The analytic's pseudocode and implementations (Splunk, Sigma, EQL…) are published on <a href={url} target="_blank" rel="noreferrer" className="text-sky-400 hover:text-sky-300">car.mitre.org</a>.</p>
      </DetailHero>

      <SectionTabs tabs={tabs} active={tab} onChange={setTab} />

      {tab === 'overview' && (
        <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_24rem]">
          <div className="min-w-0 space-y-5">
            <Panel title={`Detected ATT&CK Techniques (${a.techniques.length})`} icon={Grid3x3} flush>
              {a.techniques.length === 0 ? <Empty>No techniques mapped.</Empty> : (
                <Table columns={[{ label: 'Technique ID' }, { label: 'Technique' }, { label: 'Tactic' }, { label: 'Coverage' }]}>
                  {a.techniques.map((t) => (
                    <tr key={t.id} className={ROW}>
                      <td className={TD}><IdLink to={`/attack/techniques/${t.id}`}>{t.id}</IdLink></td>
                      <td className={TD}><Link to={`/attack/techniques/${t.id}`} className="text-zinc-200 hover:text-sky-200">{techniques.byId.get(t.id)?.name ?? t.id}</Link></td>
                      <td className={TD}><span className="flex flex-wrap gap-1">{(t.tactics ?? []).map((tc) => <TacticPill key={tc} shortname={tacticShort(tc)} />)}</span></td>
                      <td className={TD}>{t.coverage ? <Chip tone={coverageTone(t.coverage)}>{t.coverage}</Chip> : <span className="text-zinc-600">—</span>}</td>
                    </tr>
                  ))}
                </Table>
              )}
            </Panel>
            <Panel title={`Data Model Fields (${a.fields.length})`} icon={Database}>
              {a.fields.length === 0 ? <p className="text-sm text-zinc-500">No data-model fields listed.</p> : (
                <div className="grid gap-3 sm:grid-cols-2">
                  {[...byObject.entries()].map(([obj, fields]) => (
                    <div key={obj} className="rounded-lg border border-zinc-800 bg-zinc-950/40 p-3.5">
                      <div className="flex items-center gap-2"><Database className="h-4 w-4 text-cyan-400" /><span className="text-sm font-semibold text-zinc-100">{obj}</span></div>
                      <div className="mt-2 flex flex-wrap gap-1">{fields.map((f) => <span key={f} className="rounded bg-zinc-800/70 px-1.5 py-0.5 font-mono text-[11px] text-zinc-300">{f || obj}</span>)}</div>
                    </div>
                  ))}
                </div>
              )}
            </Panel>
          </div>
          <div className="space-y-5">
            <Panel title="Techniques by Tactic" icon={BarChart3}><TacticSpread ids={ids} /></Panel>
            <Panel title="References" icon={Link2}>
              <ExtLink href={url}>MITRE CAR — {a.id}</ExtLink>
            </Panel>
          </div>
        </div>
      )}

      {tab === 'matrix' && <AttackHeatmap highlight={ids} caption={`ATT&CK techniques detected by ${a.id}`} />}
    </CarShell>
  )
}

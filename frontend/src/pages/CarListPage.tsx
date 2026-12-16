import { Activity } from 'lucide-react'
import { useMemo } from 'react'
import { Link, useSearchParams } from 'react-router'
import { AboutCard, Chip, Empty, ErrorPanel, FilterSelect, IdLink, Loading, Pager, ROW, StatCard, TacticPill, TD, Table, Toolbar, usePaged, ViewDetails } from '../components/AttackKit'
import { CarShell } from '../components/KbShells'
import { coverageTone, tacticShort, useCar } from '../lib/mitrekb'

// CarListPage is the analytics table (/car/analytics), filterable by ATT&CK
// tactic, coverage level and data-model object; filters live in the URL.

export function CarListPage() {
  const car = useCar()
  const [params, setParams] = useSearchParams()
  const q = params.get('q') ?? ''
  const tactic = params.get('tactic') ?? ''
  const coverage = params.get('coverage') ?? ''
  const object = params.get('object') ?? ''
  const set = (k: string, v: string) => setParams((p) => { const n = new URLSearchParams(p); if (v) n.set(k, v); else n.delete(k); return n }, { replace: true })

  const items = useMemo(() => car.data?.items ?? [], [car.data])
  const tactics = useMemo(() => [...new Set(items.flatMap((a) => a.techniques.flatMap((t) => t.tactics ?? [])))].sort(), [items])
  const coverages = useMemo(() => [...new Set(items.flatMap((a) => a.techniques.map((t) => t.coverage).filter(Boolean) as string[]))], [items])
  const objects = useMemo(() => [...new Set(items.flatMap((a) => a.fields.map((f) => f.split('/')[0])))].sort(), [items])

  const rows = useMemo(() => {
    const s = q.trim().toLowerCase()
    return items.filter((a) => (!s || a.id.toLowerCase().includes(s) || a.title.toLowerCase().includes(s) || a.techniques.some((t) => t.id.toLowerCase() === s || t.id.toLowerCase().startsWith(s + '.')))
      && (!tactic || a.techniques.some((t) => t.tactics?.includes(tactic)))
      && (!coverage || a.techniques.some((t) => t.coverage === coverage))
      && (!object || a.fields.some((f) => f.split('/')[0] === object)))
  }, [items, q, tactic, coverage, object])

  const p = usePaged(rows, 25)
  const filtering = !!(q || tactic || coverage || object)

  return (
    <CarShell title="MITRE CAR — Analytics" subtitle="Every detection analytic, with the ATT&CK techniques it detects and the data it needs." url="https://car.mitre.org/analytics/" crumbs={[{ label: 'Analytics' }]}>
      <Toolbar query={q} onQuery={(v) => { set('q', v); p.setPage(1) }} placeholder="Search analytics by ID, title or technique (T1059)…" onClear={() => setParams({}, { replace: true })} canClear={filtering}>
        <FilterSelect label="Tactic" value={tactic} onChange={(v) => { set('tactic', v); p.setPage(1) }} options={tactics.map((t) => ({ value: t, label: t }))} />
        <FilterSelect label="Coverage" value={coverage} onChange={(v) => { set('coverage', v); p.setPage(1) }} options={coverages.map((c) => ({ value: c, label: c }))} />
        <FilterSelect label="Data" value={object} onChange={(v) => { set('object', v); p.setPage(1) }} options={objects.map((o) => ({ value: o, label: o }))} />
      </Toolbar>

      <div className="grid gap-3 lg:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
        <StatCard icon={Activity} tone="amber" value={car.data ? rows.length : '—'} label={filtering ? `Matching of ${items.length} analytics` : 'Total analytics'} />
        <AboutCard beside title="About CAR analytics" href="https://car.mitre.org/">An analytic is detection logic — pseudocode over the CAR data model — with the ATT&CK techniques it detects and how completely.</AboutCard>
      </div>

      <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
        {car.isPending ? <div className="p-5"><Loading /></div> : car.isError ? <div className="p-5"><ErrorPanel error={car.error} /></div> : rows.length === 0 ? <Empty>No analytics match these filters.</Empty> : (
          <Table columns={[{ label: 'Analytic ID' }, { label: 'Title' }, { label: 'Detects' }, { label: 'Tactic', className: 'hidden lg:table-cell' }, { label: 'Data', className: 'hidden xl:table-cell' }, { label: '', className: 'hidden md:table-cell' }]}>
            {p.slice.map((a) => {
              const tacs = [...new Set(a.techniques.flatMap((t) => t.tactics ?? []))]
              const objs = [...new Set(a.fields.map((f) => f.split('/')[0]))]
              return (
                <tr key={a.id} className={ROW}>
                  <td className={TD}><IdLink to={`/car/${a.id}`}>{a.id}</IdLink></td>
                  <td className={`${TD} max-w-md`}><Link to={`/car/${a.id}`} className="font-medium text-zinc-100 hover:text-sky-200">{a.title}</Link></td>
                  <td className={TD}>
                    <span className="flex flex-wrap items-center gap-1">
                      {a.techniques.slice(0, 2).map((t) => <Chip key={t.id} tone={coverageTone(t.coverage)} to={`/attack/techniques/${t.id}`}><span className="font-mono">{t.id}</span></Chip>)}
                      {a.techniques.length > 2 && <span className="text-xs text-zinc-500">+{a.techniques.length - 2}</span>}
                    </span>
                  </td>
                  <td className={`${TD} hidden lg:table-cell`}>
                    <span className="flex flex-wrap gap-1">
                      {tacs.slice(0, 2).map((t) => <TacticPill key={t} shortname={tacticShort(t)} />)}
                      {tacs.length > 2 && <span className="text-xs text-zinc-500">+{tacs.length - 2}</span>}
                    </span>
                  </td>
                  <td className={`${TD} hidden xl:table-cell`}><span className="flex flex-wrap gap-1">{objs.slice(0, 3).map((o) => <Chip key={o} tone="cyan">{o}</Chip>)}</span></td>
                  <td className={`${TD} hidden text-right md:table-cell`}><ViewDetails to={`/car/${a.id}`} /></td>
                </tr>
              )
            })}
          </Table>
        )}
        <Pager {...p} noun="analytics" />
      </section>
      <p className="text-xs text-zinc-500">Technique chips are coloured by CAR's coverage level: <Chip tone="emerald">High</Chip> <Chip tone="sky">Moderate / Medium</Chip> <Chip tone="amber">Low</Chip></p>
    </CarShell>
  )
}

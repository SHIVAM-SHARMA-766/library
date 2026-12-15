import { ChevronDown, ChevronRight, Library, Link2, Network } from 'lucide-react'
import { Fragment, useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import type { OpenCreTopic } from '../api/types'
import { AboutCard, Chip, Empty, ErrorPanel, FilterSelect, Loading, Pager, ROW, StatCard, TD, Table, Toolbar, usePaged } from '../components/AttackKit'
import { StandardsShell } from '../components/KbShells'
import { creInternalLink, useOpenCre } from '../lib/standards'

// OpenCrePage is OpenCRE (/compliance/opencre): common security topics and
// where each standard covers them. A row expands to every mapping; CWE, ASVS
// and WSTG references open inside the app.

export function OpenCrePage() {
  const q = useOpenCre()
  const [params, setParams] = useSearchParams()
  const query = params.get('q') ?? ''
  const group = params.get('group') ?? ''
  const standard = params.get('standard') ?? ''
  const set = (k: string, v: string) => setParams((p) => { const n = new URLSearchParams(p); if (v) n.set(k, v); else n.delete(k); return n }, { replace: true })
  const [open, setOpen] = useState<Set<string>>(new Set())
  const toggle = (id: string) => setOpen((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n })

  const items = useMemo(() => q.data?.items ?? [], [q.data])
  const groups = useMemo(() => [...new Set(items.map((t) => t.group))].sort(), [items])
  const standards = useMemo(() => {
    const m = new Map<string, number>()
    for (const t of items) for (const n of new Set(t.standards.map((s) => s.name))) m.set(n, (m.get(n) ?? 0) + 1)
    return [...m.entries()].sort((a, b) => b[1] - a[1])
  }, [items])
  const mappings = useMemo(() => items.reduce((n, t) => n + t.standards.length, 0), [items])

  const rows = useMemo(() => {
    const s = query.trim().toLowerCase()
    return items.filter((t) => (!s || t.name.toLowerCase().includes(s) || t.standards.some((x) => x.name.toLowerCase().includes(s) || (x.section ?? '').toLowerCase().includes(s)))
      && (!group || t.group === group)
      && (!standard || t.standards.some((x) => x.name === standard)))
  }, [items, query, group, standard])

  const p = usePaged(rows, 25)
  const filtering = !!(query || group || standard)

  return (
    <StandardsShell brand="opencre" brandName="OpenCRE" title="OpenCRE — Common Requirement Enumeration" subtitle="A Rosetta Stone for security standards: one topic, and where every standard covers it." url="https://www.opencre.org/" crumbs={[{ label: 'OpenCRE' }]}>
      <Toolbar query={query} onQuery={(v) => { set('q', v); p.setPage(1) }} placeholder="Search topics or standard sections (session management, input validation)…" onClear={() => setParams({}, { replace: true })} canClear={filtering}>
        <FilterSelect label="Group" value={group} onChange={(v) => { set('group', v); p.setPage(1) }} options={groups.map((g) => ({ value: g, label: g }))} />
        <FilterSelect label="Standard" value={standard} onChange={(v) => { set('standard', v); p.setPage(1) }} options={standards.map(([n, c]) => ({ value: n, label: `${n} (${c})` }))} />
      </Toolbar>

      <div className="grid gap-3 lg:grid-cols-[1fr_1fr_1fr_2fr]">
        <StatCard icon={Network} tone="sky" value={q.data ? rows.length : '—'} label={filtering ? `Matching of ${items.length} topics` : 'Topics'} />
        <StatCard icon={Library} tone="emerald" value={standards.length || '—'} label="Standards linked" />
        <StatCard icon={Link2} tone="violet" value={mappings ? mappings.toLocaleString() : '—'} label="Mappings" />
        <AboutCard title="About OpenCRE" href="https://www.opencre.org/">OpenCRE links requirements on the same topic across standards — so one search shows the ASVS requirement, CWE, 800-53 control and cheat sheet together.</AboutCard>
      </div>

      <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
        {q.isPending ? <div className="p-5"><Loading /></div> : q.isError ? <div className="p-5"><ErrorPanel error={q.error} /></div> : rows.length === 0 ? <Empty>No topics match.</Empty> : (
          <Table columns={[{ label: 'Topic' }, { label: 'Group', className: 'hidden lg:table-cell' }, { label: 'Covered by', className: 'hidden md:table-cell' }, { label: 'Mappings', className: 'text-center w-24' }]}>
            {p.slice.map((t) => {
              const isOpen = open.has(t.id)
              const Chevron = isOpen ? ChevronDown : ChevronRight
              const names = [...new Set(t.standards.map((s) => s.name))]
              return (
                <Fragment key={t.id}>
                  <tr className={`${ROW} cursor-pointer`} onClick={() => toggle(t.id)}>
                    <td className={TD}>
                      <button type="button" aria-expanded={isOpen} onClick={(e) => { e.stopPropagation(); toggle(t.id) }} className="flex items-center gap-2 text-left">
                        <Chevron className="h-4 w-4 shrink-0 text-sky-400" />
                        <span className="font-medium text-zinc-100">{t.name}</span>
                      </button>
                    </td>
                    <td className={`${TD} hidden lg:table-cell`}><Chip>{t.group}</Chip></td>
                    <td className={`${TD} hidden md:table-cell`}>
                      <span className="flex flex-wrap items-center gap-1">
                        {names.slice(0, 3).map((n) => <Chip key={n} tone="sky">{n}</Chip>)}
                        {names.length > 3 && <span className="text-xs text-zinc-500">+{names.length - 3}</span>}
                      </span>
                    </td>
                    <td className={`${TD} text-center text-zinc-300 tabular-nums`}>{t.standards.length}</td>
                  </tr>
                  {isOpen && <tr className="bg-zinc-950/40"><td colSpan={4} className="px-4 pt-1 pb-4"><Mappings topic={t} /></td></tr>}
                </Fragment>
              )
            })}
          </Table>
        )}
        <Pager {...p} noun="topics" />
      </section>
    </StandardsShell>
  )
}

function Mappings({ topic }: { topic: OpenCreTopic }) {
  const byStd = new Map<string, OpenCreTopic['standards']>()
  for (const s of topic.standards) {
    if (!byStd.has(s.name)) byStd.set(s.name, [])
    byStd.get(s.name)!.push(s)
  }
  return (
    <div className="grid gap-3 pl-6 md:grid-cols-2 xl:grid-cols-3">
      {[...byStd.entries()].map(([name, refs]) => (
        <div key={name} className="rounded-lg border border-zinc-800 bg-zinc-900/60 p-3">
          <div className="text-xs font-semibold text-sky-300">{name}</div>
          <ul className="mt-1.5 space-y-1">
            {refs.map((s, i) => {
              const label = s.section || name
              const internal = creInternalLink(s.name, s.section ?? '')
              const cls = 'block truncate text-sm text-zinc-300 hover:text-sky-200'
              return (
                <li key={i} title={label}>
                  {internal ? <Link to={internal} className={cls}>{label}</Link>
                    : s.hyperlink ? <a href={s.hyperlink} target="_blank" rel="noreferrer" className={cls}>{label} ↗</a>
                      : <span className="block truncate text-sm text-zinc-400">{label}</span>}
                </li>
              )
            })}
          </ul>
        </div>
      ))}
    </div>
  )
}

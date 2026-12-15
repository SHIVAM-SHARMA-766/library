import { ChevronDown, ChevronRight, ExternalLink, FlaskConical, FolderTree, Target } from 'lucide-react'
import { Fragment, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router'
import { AboutCard, Chip, Empty, ErrorPanel, FilterSelect, Loading, Pager, ROW, StatCard, TD, Table, Toolbar, usePaged } from '../components/AttackKit'
import { OwaspShell } from '../components/KbShells'
import { useWstg } from '../lib/owaspkb'

// WstgPage is the WSTG checklist (/owasp/wstg): every test by category; a row
// expands to its objectives and links to the full guide.

export function WstgPage() {
  const q = useWstg()
  const [params, setParams] = useSearchParams()
  const query = params.get('q') ?? ''
  const category = params.get('category') ?? ''
  const set = (k: string, v: string) => setParams((p) => { const n = new URLSearchParams(p); if (v) n.set(k, v); else n.delete(k); return n }, { replace: true })
  const [open, setOpen] = useState<Set<string>>(new Set())
  const toggle = (id: string) => setOpen((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n })

  const items = useMemo(() => q.data?.items ?? [], [q.data])
  const categories = useMemo(() => {
    const m = new Map<string, { id: string; name: string; n: number }>()
    for (const t of items) {
      const c = m.get(t.category_id) ?? { id: t.category_id, name: t.category, n: 0 }
      c.n++
      m.set(t.category_id, c)
    }
    return [...m.values()]
  }, [items])
  const objectives = useMemo(() => items.reduce((n, t) => n + t.objectives.length, 0), [items])

  const rows = useMemo(() => {
    const s = query.trim().toLowerCase()
    return items.filter((t) => (!s || t.id.toLowerCase().includes(s) || t.name.toLowerCase().includes(s) || t.objectives.some((o) => o.toLowerCase().includes(s)))
      && (!category || t.category_id === category))
  }, [items, query, category])

  const p = usePaged(rows, 25)
  const filtering = !!(query || category)

  return (
    <OwaspShell title="OWASP WSTG — Web Security Testing Guide" subtitle="A practitioner's checklist for web application penetration testing, with objectives for every test." url="https://owasp.org/www-project-web-security-testing-guide/" crumbs={[{ label: 'WSTG' }]}>
      <Toolbar query={query} onQuery={(v) => { set('q', v); p.setPage(1) }} placeholder="Search tests or objectives (session fixation, WSTG-INPV-05, JWT)…" onClear={() => setParams({}, { replace: true })} canClear={filtering}>
        <FilterSelect label="Category" value={category} onChange={(v) => { set('category', v); p.setPage(1) }} options={categories.map((c) => ({ value: c.id, label: `${c.name} (${c.n})` }))} />
        <button type="button" onClick={() => setOpen(new Set(p.slice.map((t) => t.id)))} className="ml-auto text-sm text-sky-400 hover:text-sky-300">Expand page</button>
        <button type="button" onClick={() => setOpen(new Set())} className="text-sm text-sky-400 hover:text-sky-300">Collapse</button>
      </Toolbar>

      <div className="grid gap-3 lg:grid-cols-[1fr_1fr_1fr_2fr]">
        <StatCard icon={FlaskConical} tone="amber" value={q.data ? rows.length : '—'} label={filtering ? `Matching of ${items.length} tests` : 'Tests'} />
        <StatCard icon={FolderTree} tone="sky" value={categories.length || '—'} label="Categories" />
        <StatCard icon={Target} tone="rose" value={objectives || '—'} label="Test objectives" />
        <AboutCard title="Using the WSTG" href="https://owasp.org/www-project-web-security-testing-guide/">Work category by category; each test lists what to verify and links to the full procedure on owasp.org.</AboutCard>
      </div>

      <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
        {q.isPending ? <div className="p-5"><Loading /></div> : q.isError ? <div className="p-5"><ErrorPanel error={q.error} /></div> : rows.length === 0 ? <Empty>No tests match.</Empty> : (
          <Table columns={[{ label: 'Test ID', className: 'w-44' }, { label: 'Test' }, { label: 'Category', className: 'hidden md:table-cell' }, { label: 'Objectives', className: 'text-center hidden sm:table-cell' }, { label: 'Guide', className: 'w-20 text-center' }]}>
            {p.slice.map((t) => {
              const isOpen = open.has(t.id)
              const Chevron = isOpen ? ChevronDown : ChevronRight
              return (
                <Fragment key={t.id}>
                  <tr className={`${ROW} cursor-pointer`} onClick={() => toggle(t.id)}>
                    <td className={TD}>
                      <span className="flex items-center gap-2">
                        <Chevron className="h-4 w-4 shrink-0 text-sky-400" />
                        <span className="font-mono text-sm font-medium whitespace-nowrap text-sky-400">{t.id}</span>
                      </span>
                    </td>
                    <td className={`${TD} font-medium text-zinc-100`}>
                      <button type="button" aria-expanded={isOpen} className="text-left" onClick={(e) => { e.stopPropagation(); toggle(t.id) }}>{t.name}</button>
                    </td>
                    <td className={`${TD} hidden md:table-cell`}><Chip tone="amber">{t.category}</Chip></td>
                    <td className={`${TD} hidden text-center text-zinc-300 tabular-nums sm:table-cell`}>{t.objectives.length}</td>
                    <td className={`${TD} text-center`}>
                      {t.reference ? <a href={t.reference} target="_blank" rel="noreferrer" onClick={(e) => e.stopPropagation()} className="inline-flex text-sky-400 hover:text-sky-300" aria-label={`Open ${t.id} on owasp.org`}><ExternalLink className="h-4 w-4" /></a> : <span className="text-zinc-600">—</span>}
                    </td>
                  </tr>
                  {isOpen && (
                    <tr className="bg-zinc-950/40">
                      <td />
                      <td colSpan={4} className="px-4 pt-1 pb-4">
                        {t.objectives.length === 0 ? <p className="text-sm text-zinc-500">No objectives listed.</p> : (
                          <ul className="space-y-1.5">
                            {t.objectives.map((o, i) => <li key={i} className="flex gap-2.5 text-sm leading-relaxed text-zinc-300"><Target className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400" />{o}</li>)}
                          </ul>
                        )}
                      </td>
                    </tr>
                  )}
                </Fragment>
              )
            })}
          </Table>
        )}
        <Pager {...p} noun="tests" />
      </section>
    </OwaspShell>
  )
}

import { BadgeCheck, FolderTree, Layers } from 'lucide-react'
import { useMemo } from 'react'
import { useSearchParams } from 'react-router'
import { AboutCard, Chip, Empty, ErrorPanel, FilterSelect, IconTile, Loading, Pager, Panel, ROW, StatCard, TD, Table, Toolbar, usePaged } from '../components/AttackKit'
import { StandardsShell } from '../components/KbShells'
import { TONE } from '../lib/attack'
import { CSF_FUNCTIONS, useCsf } from '../lib/standards'

// CsfPage is NIST CSF 2.0 (/compliance/csf): the six functions, their
// categories, and every subcategory outcome; filters live in the URL.

export function CsfPage() {
  const q = useCsf()
  const [params, setParams] = useSearchParams()
  const query = params.get('q') ?? ''
  const fn = params.get('function') ?? ''
  const category = params.get('category') ?? ''
  const set = (k: string, v: string) => setParams((p) => { const n = new URLSearchParams(p); if (v) n.set(k, v); else n.delete(k); return n }, { replace: true })
  const setFn = (v: string) => setParams((p) => { const n = new URLSearchParams(p); if (v) n.set('function', v); else n.delete('function'); n.delete('category'); return n }, { replace: true })

  const items = useMemo(() => q.data?.items ?? [], [q.data])
  const functions = useMemo(() => items.filter((e) => e.kind === 'function'), [items])
  const cats = useMemo(() => items.filter((e) => e.kind === 'category'), [items])
  const catById = useMemo(() => new Map(cats.map((c) => [c.id, c])), [cats])
  const subs = useMemo(() => items.filter((e) => e.kind === 'subcategory'), [items])
  const subCount = useMemo(() => {
    const m = new Map<string, number>()
    for (const s of subs) m.set(s.parent ?? '', (m.get(s.parent ?? '') ?? 0) + 1)
    return m
  }, [subs])

  const rows = useMemo(() => {
    const s = query.trim().toLowerCase()
    return subs.filter((e) => (!s || e.id.toLowerCase().includes(s) || (e.body ?? e.title).toLowerCase().includes(s) || (catById.get(e.parent ?? '')?.title ?? '').toLowerCase().includes(s))
      && (!fn || e.func === fn)
      && (!category || e.parent === category))
  }, [subs, query, fn, category, catById])

  const p = usePaged(rows, 25)
  const filtering = !!(query || fn || category)
  const shownCats = cats.filter((c) => !fn || c.func === fn)

  return (
    <StandardsShell brandName="NIST" title="NIST Cybersecurity Framework 2.0" subtitle="Security outcomes organised into six functions — a lifecycle from governance to recovery." url="https://www.nist.gov/cyberframework" crumbs={[{ label: 'CSF 2.0' }]}>
      <Toolbar query={query} onQuery={(v) => { set('q', v); p.setPage(1) }} placeholder="Search outcomes (asset inventory, PR.AA, incident)…" onClear={() => setParams({}, { replace: true })} canClear={filtering}>
        <FilterSelect label="Function" value={fn} onChange={(v) => { setFn(v); p.setPage(1) }} options={functions.map((f) => ({ value: f.id, label: `${f.id} · ${CSF_FUNCTIONS[f.id]?.label ?? f.title}` }))} />
        <FilterSelect label="Category" value={category} onChange={(v) => { set('category', v); p.setPage(1) }} options={shownCats.map((c) => ({ value: c.id, label: `${c.id} · ${c.title}` }))} />
      </Toolbar>

      <div className="grid gap-3 lg:grid-cols-[1fr_1fr_2fr]">
        <StatCard icon={BadgeCheck} tone="violet" value={q.data ? rows.length : '—'} label={filtering ? `Matching of ${subs.length} outcomes` : 'Outcomes (subcategories)'} />
        <StatCard icon={FolderTree} tone="sky" value={cats.length || '—'} label="Categories" />
        <AboutCard title="Using CSF 2.0" href="https://www.nist.gov/cyberframework">Assess posture at the outcome level: for each subcategory, decide your current and target state, then prioritise the gaps.</AboutCard>
      </div>

      <Panel title="Functions" icon={Layers}>
        {q.isPending ? <Loading /> : q.isError ? <ErrorPanel error={q.error} /> : (
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-6">
            {functions.map((f) => {
              const m = CSF_FUNCTIONS[f.id]
              const on = fn === f.id
              return (
                <button key={f.id} type="button" onClick={() => { setFn(on ? '' : f.id); p.setPage(1) }} aria-pressed={on} title={f.body}
                  className={`relative flex items-start gap-3 overflow-hidden rounded-xl border p-4 pl-5 text-left transition-colors ${on ? 'border-sky-500/50 bg-sky-500/10' : 'border-zinc-800 bg-zinc-950/40 hover:border-zinc-700 hover:bg-zinc-900'}`}>
                  <span className={`absolute inset-y-0 left-0 w-1 ${TONE[m?.tone ?? 'zinc'].bar}`} />
                  {m && <IconTile icon={m.icon} tone={m.tone} size="sm" />}
                  <div className="min-w-0">
                    <div className="text-sm font-semibold text-zinc-100">{m?.label ?? f.title}</div>
                    <div className="font-mono text-[11px] text-zinc-500">{f.id}</div>
                    <div className="text-xs font-medium text-sky-400">{subs.filter((s) => s.func === f.id).length} outcomes</div>
                  </div>
                </button>
              )
            })}
          </div>
        )}
        {fn && functions.find((f) => f.id === fn)?.body && <p className="mt-4 text-sm leading-relaxed text-zinc-400">{functions.find((f) => f.id === fn)!.body}</p>}
      </Panel>

      {fn && (
        <Panel title={`${CSF_FUNCTIONS[fn]?.label ?? fn} Categories`} icon={FolderTree}>
          <div className="grid gap-2 md:grid-cols-2 xl:grid-cols-3">
            {shownCats.map((c) => {
              const on = c.id === category
              return (
                <button key={c.id} type="button" onClick={() => { set('category', on ? '' : c.id); p.setPage(1) }} aria-pressed={on} title={c.body}
                  className={`flex items-center gap-3 rounded-lg border px-3 py-2 text-left transition-colors ${on ? 'border-sky-500/50 bg-sky-500/10' : 'border-zinc-800 bg-zinc-950/40 hover:border-zinc-700 hover:bg-zinc-900'}`}>
                  <span className="w-14 shrink-0 font-mono text-xs font-semibold text-sky-400">{c.id}</span>
                  <span className="min-w-0 flex-1 truncate text-sm text-zinc-200">{c.title}</span>
                  <span className="shrink-0 text-xs text-zinc-500 tabular-nums">{subCount.get(c.id) ?? 0}</span>
                </button>
              )
            })}
          </div>
        </Panel>
      )}

      <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
        {q.isPending ? <div className="p-5"><Loading /></div> : rows.length === 0 ? <Empty>No outcomes match these filters.</Empty> : (
          <Table columns={[{ label: 'ID', className: 'w-28' }, { label: 'Outcome' }, { label: 'Function', className: 'hidden md:table-cell w-32' }]}>
            {p.slice.map((e) => {
              const cat = catById.get(e.parent ?? '')
              const m = CSF_FUNCTIONS[e.func]
              return (
                <tr key={e.id} className={ROW}>
                  <td className={`${TD} align-top font-mono text-sm font-medium whitespace-nowrap text-sky-400`}>{e.id}</td>
                  <td className={`${TD} max-w-3xl`}>
                    <p className="text-sm leading-relaxed text-zinc-200">{e.body || e.title}</p>
                    {cat && <p className="mt-1 text-xs text-zinc-500">{cat.id} · {cat.title}</p>}
                  </td>
                  <td className={`${TD} hidden align-top md:table-cell`}>{m ? <Chip tone={m.tone}>{m.label}</Chip> : e.func}</td>
                </tr>
              )
            })}
          </Table>
        )}
        <Pager {...p} noun="outcomes" />
      </section>
    </StandardsShell>
  )
}

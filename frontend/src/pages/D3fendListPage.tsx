import { ShieldCheck } from 'lucide-react'
import { useMemo } from 'react'
import { Link, useSearchParams } from 'react-router'
import { AboutCard, Chip, CountBadge, Empty, ErrorPanel, FilterSelect, IdLink, Loading, Pager, ROW, StatCard, TD, Table, Toolbar, usePaged, ViewDetails } from '../components/AttackKit'
import { D3fendShell } from '../components/KbShells'
import { D3FEND_TACTICS, d3fendTactic, useD3fendIndex } from '../lib/mitrekb'

// D3fendListPage is the countermeasures table (/d3fend/techniques), filterable
// by tactic, category and ATT&CK mapping; filters live in the URL.

const SORTS = [{ value: 'attack', label: 'Most ATT&CK techniques' }, { value: 'name', label: 'Name (A–Z)' }, { value: 'id', label: 'ID' }]

export function D3fendListPage() {
  const index = useD3fendIndex()
  const [params, setParams] = useSearchParams()
  const q = params.get('q') ?? ''
  const tactic = params.get('tactic') ?? ''
  const category = params.get('category') ?? ''
  const mapped = params.get('mapped') ?? ''
  const sort = params.get('sort') ?? ''
  const set = (k: string, v: string) => setParams((p) => { const n = new URLSearchParams(p); if (v) n.set(k, v); else n.delete(k); return n }, { replace: true })

  const items = useMemo(() => index.data?.items ?? [], [index.data])
  const categories = useMemo(() => items.filter((t) => t.is_branch && (!tactic || t.tactic === tactic)).sort((a, b) => a.name.localeCompare(b.name)), [items, tactic])

  const rows = useMemo(() => {
    const s = q.trim().toLowerCase()
    const out = items.filter((t) => !t.is_branch
      && (!s || t.id.toLowerCase().includes(s) || t.name.toLowerCase().includes(s) || (t.definition ?? '').toLowerCase().includes(s))
      && (!tactic || t.tactic === tactic)
      && (!category || t.parent === category)
      && (!mapped || (t.attack_count ?? 0) > 0))
    if (sort === 'attack') out.sort((a, b) => (b.attack_count ?? 0) - (a.attack_count ?? 0) || a.name.localeCompare(b.name))
    else if (sort === 'id') out.sort((a, b) => a.id.localeCompare(b.id))
    else if (sort === 'name') out.sort((a, b) => a.name.localeCompare(b.name))
    else {
      const ord = new Map(D3FEND_TACTICS.map((t, i) => [t.key, i]))
      out.sort((a, b) => (ord.get(a.tactic) ?? 9) - (ord.get(b.tactic) ?? 9) || a.name.localeCompare(b.name))
    }
    return out
  }, [items, q, tactic, category, mapped, sort])

  const p = usePaged(rows, 25)
  const filtering = !!(q || tactic || category || mapped || sort)
  const total = items.filter((t) => !t.is_branch).length

  return (
    <D3fendShell title="MITRE D3FEND — Countermeasures" subtitle="Every defensive technique, by tactic, with the ATT&CK techniques it counters." url="https://d3fend.mitre.org/" crumbs={[{ label: 'Countermeasures' }]}>
      <Toolbar query={q} onQuery={(v) => { set('q', v); p.setPage(1) }} placeholder="Search countermeasures by name, ID or definition (encryption, D3-NTA)…" onClear={() => setParams({}, { replace: true })} canClear={filtering}>
        <FilterSelect label="Tactic" value={tactic} onChange={(v) => { setParams((pr) => { const n = new URLSearchParams(pr); if (v) n.set('tactic', v); else n.delete('tactic'); n.delete('category'); return n }, { replace: true }); p.setPage(1) }} options={D3FEND_TACTICS.map((t) => ({ value: t.key, label: t.key }))} />
        <FilterSelect label="Category" value={category} onChange={(v) => { set('category', v); p.setPage(1) }} options={categories.map((c) => ({ value: c.id, label: c.name }))} />
        <FilterSelect label="ATT&CK" value={mapped} onChange={(v) => { set('mapped', v); p.setPage(1) }} options={[{ value: '1', label: 'Mapped only' }]} />
        <FilterSelect label="Sort" value={sort} onChange={(v) => set('sort', v)} options={SORTS} />
      </Toolbar>

      <div className="grid gap-3 lg:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
        <StatCard icon={ShieldCheck} tone="emerald" value={index.data ? rows.length.toLocaleString() : '—'} label={filtering ? `Matching of ${total} countermeasures` : 'Total countermeasures'} />
        <AboutCard beside title="About D3FEND countermeasures" href="https://d3fend.mitre.org/about/">Each countermeasure is a defensive technique with a precise definition, grouped into categories under one of seven tactics.</AboutCard>
      </div>

      <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
        {index.isPending ? <div className="p-5"><Loading /></div> : index.isError ? <div className="p-5"><ErrorPanel error={index.error} /></div> : rows.length === 0 ? <Empty>No countermeasures match these filters.</Empty> : (
          <Table columns={[{ label: 'ID' }, { label: 'Countermeasure' }, { label: 'Tactic' }, { label: 'Category', className: 'hidden lg:table-cell' }, { label: 'Counters ATT&CK', className: 'text-center' }, { label: '', className: 'hidden xl:table-cell' }]}>
            {p.slice.map((t) => (
              <tr key={t.id} className={ROW}>
                <td className={TD}><IdLink to={`/d3fend/${t.id}`}>{t.id}</IdLink></td>
                <td className={`${TD} max-w-xl`}>
                  <Link to={`/d3fend/${t.id}`} className="font-medium text-zinc-100 hover:text-sky-200">{t.name}</Link>
                  {t.definition && <p className="mt-0.5 line-clamp-1 text-xs text-zinc-500">{t.definition}</p>}
                </td>
                <td className={TD}><Chip tone={d3fendTactic(t.tactic).tone}>{t.tactic}</Chip></td>
                <td className={`${TD} hidden text-zinc-400 lg:table-cell`}>{t.parent ? <Link to={`/d3fend/${t.parent}`} className="hover:text-sky-200">{index.byId.get(t.parent)?.name ?? t.parent}</Link> : '—'}</td>
                <td className={`${TD} text-center`}>{(t.attack_count ?? 0) > 0 ? <CountBadge n={t.attack_count!} /> : <span className="text-zinc-600">—</span>}</td>
                <td className={`${TD} hidden text-right xl:table-cell`}><ViewDetails to={`/d3fend/${t.id}`} /></td>
              </tr>
            ))}
          </Table>
        )}
        <Pager {...p} noun="countermeasures" />
      </section>
    </D3fendShell>
  )
}

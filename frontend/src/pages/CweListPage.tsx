import { Bug } from 'lucide-react'
import { useMemo } from 'react'
import { Link, useSearchParams } from 'react-router'
import { AboutCard, Chip, CountBadge, Empty, ErrorPanel, FilterSelect, IdLink, Loading, Pager, ROW, StatCard, TD, Table, Toolbar, usePaged, ViewDetails } from '../components/AttackKit'
import { CweShell } from '../components/KbShells'
import { abstractionTone, CWE_ABSTRACTIONS, STATUS_TONE, useCweIndex } from '../lib/mitrekb'

// CweListPage is the weaknesses table (/cwe/weaknesses). Filters live in the
// URL so overview breakdowns can link straight to a filtered view.

const SORTS = [{ value: 'cves', label: 'Most CVEs' }, { value: 'capec', label: 'Most attack patterns' }, { value: 'id', label: 'CWE ID' }, { value: 'name', label: 'Name (A–Z)' }]

export function CweListPage() {
  const index = useCweIndex()
  const [params, setParams] = useSearchParams()
  const q = params.get('q') ?? ''
  const abstraction = params.get('abstraction') ?? ''
  const status = params.get('status') ?? ''
  const scope = params.get('scope') ?? ''
  const sort = params.get('sort') ?? ''

  const set = (k: string, v: string) => setParams((p) => { const n = new URLSearchParams(p); if (v) n.set(k, v); else n.delete(k); return n }, { replace: true })

  const items = useMemo(() => index.data?.items ?? [], [index.data])
  const statuses = useMemo(() => [...new Set(items.map((c) => c.status).filter(Boolean) as string[])].sort(), [items])
  const scopes = useMemo(() => [...new Set(items.flatMap((c) => c.scopes))].sort(), [items])

  const rows = useMemo(() => {
    const s = q.trim().toLowerCase()
    const num = s.replace(/^cwe-?/, '')
    const out = items.filter((c) => (!s || c.id.toLowerCase() === `cwe-${num}` || c.name.toLowerCase().includes(s) || (c.description ?? '').toLowerCase().includes(s))
      && (!abstraction || c.abstraction === abstraction)
      && (!status || c.status === status)
      && (!scope || c.scopes.includes(scope)))
    const idNum = (id: string) => Number(id.replace('CWE-', ''))
    if (sort === 'capec') out.sort((a, b) => b.capec_count - a.capec_count || b.cve_count - a.cve_count)
    else if (sort === 'id') out.sort((a, b) => idNum(a.id) - idNum(b.id))
    else if (sort === 'name') out.sort((a, b) => a.name.localeCompare(b.name))
    else out.sort((a, b) => b.cve_count - a.cve_count || idNum(a.id) - idNum(b.id))
    return out
  }, [items, q, abstraction, status, scope, sort])

  const p = usePaged(rows, 25)
  const filtering = !!(q || abstraction || status || scope || sort)

  return (
    <CweShell title="MITRE CWE — Weaknesses" subtitle="Every weakness in the dictionary, ranked by how many tracked CVEs are classified under it." url="https://cwe.mitre.org/data/index.html" crumbs={[{ label: 'Weaknesses' }]}>
      <Toolbar query={q} onQuery={(v) => { set('q', v); p.setPage(1) }} placeholder="Search by CWE ID, name or description (79, injection, race condition)…" onClear={() => setParams({}, { replace: true })} canClear={filtering}>
        <FilterSelect label="Abstraction" value={abstraction} onChange={(v) => { set('abstraction', v); p.setPage(1) }} options={CWE_ABSTRACTIONS.map((a) => ({ value: a.key, label: a.key }))} />
        <FilterSelect label="Status" value={status} onChange={(v) => { set('status', v); p.setPage(1) }} options={statuses.map((x) => ({ value: x, label: x }))} />
        <FilterSelect label="Impact" value={scope} onChange={(v) => { set('scope', v); p.setPage(1) }} options={scopes.map((x) => ({ value: x, label: x }))} />
        <FilterSelect label="Sort" value={sort} onChange={(v) => set('sort', v)} options={SORTS} />
      </Toolbar>

      <div className="grid gap-3 lg:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
        <StatCard icon={Bug} tone="rose" value={index.data ? rows.length.toLocaleString() : '—'} label={filtering ? `Matching of ${items.length.toLocaleString()} weaknesses` : 'Total weaknesses'} />
        <AboutCard beside title="About CWE weaknesses" href="https://cwe.mitre.org/documents/glossary/">A weakness is a condition in software, firmware or hardware that, under certain circumstances, could contribute to a vulnerability.</AboutCard>
      </div>

      <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
        {index.isPending ? <div className="p-5"><Loading /></div> : index.isError ? <div className="p-5"><ErrorPanel error={index.error} /></div> : rows.length === 0 ? <Empty>No weaknesses match these filters.</Empty> : (
          <Table columns={[{ label: 'CWE ID' }, { label: 'Weakness' }, { label: 'Abstraction', className: 'hidden md:table-cell' }, { label: 'Status', className: 'hidden lg:table-cell' }, { label: 'Impact', className: 'hidden xl:table-cell' }, { label: 'CVEs', className: 'text-center' }, { label: 'CAPEC', className: 'hidden sm:table-cell text-center' }, { label: '', className: 'hidden lg:table-cell' }]}>
            {p.slice.map((c) => (
              <tr key={c.id} className={ROW}>
                <td className={TD}><IdLink to={`/cwe/${c.id}`}>{c.id}</IdLink></td>
                <td className={`${TD} max-w-xl`}>
                  <Link to={`/cwe/${c.id}`} className="font-medium text-zinc-100 hover:text-sky-200">{c.name}</Link>
                  {c.description && <p className="mt-0.5 line-clamp-1 text-xs text-zinc-500">{c.description}</p>}
                </td>
                <td className={`${TD} hidden md:table-cell`}>{c.abstraction ? <Chip tone={abstractionTone(CWE_ABSTRACTIONS, c.abstraction)}>{c.abstraction}</Chip> : <span className="text-zinc-600">—</span>}</td>
                <td className={`${TD} hidden lg:table-cell`}>{c.status ? <Chip tone={STATUS_TONE[c.status] ?? 'zinc'}>{c.status}</Chip> : <span className="text-zinc-600">—</span>}</td>
                <td className={`${TD} hidden xl:table-cell`}>
                  <span className="flex flex-wrap gap-1">
                    {c.scopes.slice(0, 2).map((sc) => <Chip key={sc}>{sc}</Chip>)}
                    {c.scopes.length > 2 && <span className="text-xs text-zinc-500">+{c.scopes.length - 2}</span>}
                  </span>
                </td>
                <td className={`${TD} text-center`}><CountBadge n={c.cve_count} /></td>
                <td className={`${TD} hidden text-center text-zinc-300 tabular-nums sm:table-cell`}>{c.capec_count || <span className="text-zinc-600">—</span>}</td>
                <td className={`${TD} hidden text-right lg:table-cell`}><ViewDetails to={`/cwe/${c.id}`} /></td>
              </tr>
            ))}
          </Table>
        )}
        <Pager {...p} noun="weaknesses" />
      </section>
    </CweShell>
  )
}

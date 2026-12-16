import { Swords } from 'lucide-react'
import { useMemo } from 'react'
import { Link, useSearchParams } from 'react-router'
import { AboutCard, Chip, CountBadge, Empty, ErrorPanel, FilterSelect, IdLink, Loading, Pager, ROW, StatCard, TD, Table, Toolbar, usePaged, ViewDetails } from '../components/AttackKit'
import { CapecShell } from '../components/KbShells'
import { abstractionTone, CAPEC_ABSTRACTIONS, SEVERITIES, severityTone, useCapecIndex } from '../lib/mitrekb'

// CapecListPage is the attack-patterns table (/capec/patterns), filterable by
// severity, likelihood and abstraction; filters live in the URL.

const SORTS = [{ value: 'attack', label: 'Most ATT&CK techniques' }, { value: 'cwe', label: 'Most weaknesses' }, { value: 'id', label: 'CAPEC ID' }, { value: 'name', label: 'Name (A–Z)' }]
const RANK = new Map(SEVERITIES.map((s, i) => [s.key, i]))
const capecNum = (id: string) => Number(id.replace('CAPEC-', ''))

export function CapecListPage() {
  const index = useCapecIndex()
  const [params, setParams] = useSearchParams()
  const q = params.get('q') ?? ''
  const severity = params.get('severity') ?? ''
  const likelihood = params.get('likelihood') ?? ''
  const abstraction = params.get('abstraction') ?? ''
  const sort = params.get('sort') ?? ''

  const set = (k: string, v: string) => setParams((p) => { const n = new URLSearchParams(p); if (v) n.set(k, v); else n.delete(k); return n }, { replace: true })

  const items = useMemo(() => index.data?.items ?? [], [index.data])

  const rows = useMemo(() => {
    const s = q.trim().toLowerCase()
    const num = s.replace(/^capec-?/, '')
    const sevOk = (v: string | null) => !severity || (severity === 'high-plus' ? v === 'High' || v === 'Very High' : v === severity)
    const out = items.filter((c) => (!s || c.id.toLowerCase() === `capec-${num}` || c.name.toLowerCase().includes(s) || (c.description ?? '').toLowerCase().includes(s))
      && sevOk(c.severity)
      && (!likelihood || c.likelihood === likelihood)
      && (!abstraction || c.abstraction === abstraction))
    if (sort === 'attack') out.sort((a, b) => b.attack_count - a.attack_count || capecNum(a.id) - capecNum(b.id))
    else if (sort === 'cwe') out.sort((a, b) => b.cwe_count - a.cwe_count || capecNum(a.id) - capecNum(b.id))
    else if (sort === 'id') out.sort((a, b) => capecNum(a.id) - capecNum(b.id))
    else if (sort === 'name') out.sort((a, b) => a.name.localeCompare(b.name))
    else out.sort((a, b) => (RANK.get(a.severity ?? '') ?? 9) - (RANK.get(b.severity ?? '') ?? 9) || capecNum(a.id) - capecNum(b.id))
    return out
  }, [items, q, severity, likelihood, abstraction, sort])

  const p = usePaged(rows, 25)
  const filtering = !!(q || severity || likelihood || abstraction || sort)
  const levels = SEVERITIES.map((s) => ({ value: s.key, label: s.key }))

  return (
    <CapecShell title="MITRE CAPEC — Attack Patterns" subtitle="Every attack pattern, ranked by typical severity, with the weaknesses and ATT&CK techniques it links to." url="https://capec.mitre.org/data/index.html" crumbs={[{ label: 'Attack Patterns' }]}>
      <Toolbar query={q} onQuery={(v) => { set('q', v); p.setPage(1) }} placeholder="Search by CAPEC ID, name or description (66, SQL injection, phishing)…" onClear={() => setParams({}, { replace: true })} canClear={filtering}>
        <FilterSelect label="Severity" value={severity} onChange={(v) => { set('severity', v); p.setPage(1) }} options={[{ value: 'high-plus', label: 'High or above' }, ...levels]} />
        <FilterSelect label="Likelihood" value={likelihood} onChange={(v) => { set('likelihood', v); p.setPage(1) }} options={levels} />
        <FilterSelect label="Abstraction" value={abstraction} onChange={(v) => { set('abstraction', v); p.setPage(1) }} options={CAPEC_ABSTRACTIONS.map((a) => ({ value: a.key, label: a.key }))} />
        <FilterSelect label="Sort" value={sort} onChange={(v) => set('sort', v)} options={SORTS} />
      </Toolbar>

      <div className="grid gap-3 lg:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
        <StatCard icon={Swords} tone="amber" value={index.data ? rows.length.toLocaleString() : '—'} label={filtering ? `Matching of ${items.length.toLocaleString()} patterns` : 'Total attack patterns'} />
        <AboutCard beside title="About CAPEC attack patterns" href="https://capec.mitre.org/about/glossary.html">An attack pattern describes the common approach adversaries take to exploit a weakness — the method, not a specific incident.</AboutCard>
      </div>

      <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
        {index.isPending ? <div className="p-5"><Loading /></div> : index.isError ? <div className="p-5"><ErrorPanel error={index.error} /></div> : rows.length === 0 ? <Empty>No attack patterns match these filters.</Empty> : (
          <Table columns={[{ label: 'CAPEC ID' }, { label: 'Attack pattern' }, { label: 'Severity' }, { label: 'Likelihood', className: 'hidden lg:table-cell' }, { label: 'Abstraction', className: 'hidden md:table-cell' }, { label: 'CWE', className: 'hidden sm:table-cell text-center' }, { label: 'ATT&CK', className: 'text-center' }, { label: '', className: 'hidden xl:table-cell' }]}>
            {p.slice.map((c) => (
              <tr key={c.id} className={ROW}>
                <td className={TD}><IdLink to={`/capec/${c.id}`}>{c.id}</IdLink></td>
                <td className={`${TD} max-w-xl`}>
                  <Link to={`/capec/${c.id}`} className="font-medium text-zinc-100 hover:text-sky-200">{c.name}</Link>
                  {c.description && <p className="mt-0.5 line-clamp-1 text-xs text-zinc-500">{c.description}</p>}
                </td>
                <td className={TD}>{c.severity ? <Chip tone={severityTone(c.severity)}>{c.severity}</Chip> : <span className="text-zinc-600">—</span>}</td>
                <td className={`${TD} hidden text-zinc-300 lg:table-cell`}>{c.likelihood ?? <span className="text-zinc-600">—</span>}</td>
                <td className={`${TD} hidden md:table-cell`}>{c.abstraction ? <Chip tone={abstractionTone(CAPEC_ABSTRACTIONS, c.abstraction)}>{c.abstraction}</Chip> : <span className="text-zinc-600">—</span>}</td>
                <td className={`${TD} hidden text-center text-zinc-300 tabular-nums sm:table-cell`}>{c.cwe_count || <span className="text-zinc-600">—</span>}</td>
                <td className={`${TD} text-center`}><CountBadge n={c.attack_count} /></td>
                <td className={`${TD} hidden text-right xl:table-cell`}><ViewDetails to={`/capec/${c.id}`} /></td>
              </tr>
            ))}
          </Table>
        )}
        <Pager {...p} noun="attack patterns" />
      </section>
    </CapecShell>
  )
}

import { ArrowLeft, ArrowRight, Bug, Crosshair, Flame, Info, Link2, ListOrdered, ShieldAlert, ShieldCheck } from 'lucide-react'
import { Link, useParams } from 'react-router'
import { ActionLink, Chip, CountBadge, DetailHero, Empty, ExtLink, FactList, IdLink, Panel, ROW, SideCard, TD, Table } from '../components/AttackKit'
import { OwaspShell } from '../components/KbShells'
import { owaspRisk } from '../lib/owasp'
import { explorerLink } from '../lib/query'
import { abstractionTone, CWE_ABSTRACTIONS, useCweIndex } from '../lib/mitrekb'

// OwaspDetailPage: one OWASP Top 10 risk (/owasp/:list/:slug) — what it is, an
// example attack, impact, prevention, and the CWE weaknesses it maps to with
// how many tracked CVEs each has.

export function OwaspDetailPage() {
  const { list = '', slug = '' } = useParams()
  const cwes = useCweIndex()
  const found = owaspRisk(list, slug)
  if (!found) return <OwaspShell title="OWASP Top 10 — Risk Details" crumbs={[{ label: 'Top 10', to: '/owasp/top10' }, { label: 'Not found' }]}><Empty>Unknown OWASP risk.</Empty></OwaspShell>

  const { list: l, risk: r } = found
  const idx = l.risks.findIndex((x) => x.slug === r.slug)
  const prev = l.risks[idx - 1]
  const next = l.risks[idx + 1]
  const listLabel = `${l.name}${l.year ? ` ${l.year}` : ''}`
  const listTo = l.id === 'web' ? '/owasp/top10' : `/owasp/top10?list=${l.id}`
  const cveTotal = r.cwes.reduce((n, c) => n + (cwes.byId.get(`CWE-${c}`)?.cve_count ?? 0), 0)

  return (
    <OwaspShell title="OWASP Top 10 — Risk Details" subtitle={`${r.code} — ${r.name}, from the OWASP ${listLabel} Top 10.`} url={l.url} crumbs={[{ label: 'Top 10', to: '/owasp/top10' }, { label: listLabel, to: listTo }, { label: r.code }]}>
      <DetailHero
        icon={ShieldAlert}
        tone="rose"
        title={<>{r.code} <span className="text-zinc-500">–</span> {r.name}</>}
        badges={<Chip tone="sky">{listLabel}</Chip>}
        description={r.summary}
        side={
          <SideCard icon={ListOrdered} title="Rank" action={<ActionLink href={l.url}>OWASP page</ActionLink>}>
            <div className="text-4xl font-bold tracking-tight text-rose-400">#{idx + 1}<span className="ml-1 text-base font-medium text-zinc-500">of {l.risks.length}</span></div>
            <div className="mt-3"><FactList rows={[['List', listLabel], ['Mapped CWEs', r.cwes.length], ['Tracked CVEs (via CWE)', cwes.data ? cveTotal.toLocaleString() : '—']]} /></div>
          </SideCard>
        }
      />

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_24rem]">
        <div className="min-w-0 space-y-5">
          <Panel title="Overview" icon={Info}><p className="text-sm leading-relaxed text-zinc-300">{r.detail}</p></Panel>
          <div className="grid gap-5 lg:grid-cols-2">
            <Panel title="Example Attack" icon={Crosshair}><p className="text-sm leading-relaxed text-zinc-300">{r.example}</p></Panel>
            <Panel title="Impact" icon={Flame}><p className="text-sm leading-relaxed text-zinc-300">{r.impact}</p></Panel>
          </div>
          <Panel title={`How to Prevent (${r.prevent.length})`} icon={ShieldCheck}>
            <ul className="space-y-2.5">
              {r.prevent.map((p) => <li key={p} className="flex gap-3 text-sm text-zinc-300"><ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />{p}</li>)}
            </ul>
          </Panel>
          <Panel title={`Mapped Weaknesses (${r.cwes.length})`} icon={Bug} flush>
            {r.cwes.length === 0 ? <Empty>No CWE mapping for this risk.</Empty> : (
              <Table columns={[{ label: 'CWE ID' }, { label: 'Weakness' }, { label: 'Abstraction', className: 'hidden md:table-cell' }, { label: 'Tracked CVEs', className: 'text-center' }, { label: '', className: 'hidden sm:table-cell' }]}>
                {r.cwes.map((c) => {
                  const id = `CWE-${c}`
                  const w = cwes.byId.get(id)
                  return (
                    <tr key={c} className={ROW}>
                      <td className={TD}><IdLink to={`/cwe/${id}`}>{id}</IdLink></td>
                      <td className={TD}><Link to={`/cwe/${id}`} className="text-zinc-200 hover:text-sky-200">{w?.name ?? id}</Link></td>
                      <td className={`${TD} hidden md:table-cell`}>{w?.abstraction ? <Chip tone={abstractionTone(CWE_ABSTRACTIONS, w.abstraction)}>{w.abstraction}</Chip> : <span className="text-zinc-600">—</span>}</td>
                      <td className={`${TD} text-center`}>{w ? <CountBadge n={w.cve_count} /> : <span className="text-zinc-600">—</span>}</td>
                      <td className={`${TD} hidden text-right sm:table-cell`}><ActionLink to={explorerLink(`cwe:${id}`)}>CVEs</ActionLink></td>
                    </tr>
                  )
                })}
              </Table>
            )}
          </Panel>
        </div>
        <div className="space-y-5">
          <Panel title={`${listLabel} Top 10`} icon={ListOrdered}>
            <ol className="space-y-1">
              {l.risks.map((x, i) => (
                <li key={x.slug}>
                  <Link to={`/owasp/${l.id}/${x.slug}`} aria-current={x.slug === r.slug ? 'page' : undefined} className={`flex items-center gap-3 rounded-lg px-2 py-1.5 text-sm transition-colors ${x.slug === r.slug ? 'bg-sky-500/10 text-white ring-1 ring-sky-400/30' : 'text-zinc-300 hover:bg-zinc-800/60'}`}>
                    <span className="w-5 shrink-0 text-right font-mono text-xs text-zinc-500">{i + 1}</span>
                    <span className="min-w-0 flex-1 truncate">{x.name}</span>
                  </Link>
                </li>
              ))}
            </ol>
          </Panel>
          <Panel title="References" icon={Link2}>
            <ExtLink href={l.url}>OWASP {listLabel} Top 10</ExtLink>
          </Panel>
        </div>
      </div>

      <div className="flex items-center justify-between gap-3">
        {prev ? <Link to={`/owasp/${l.id}/${prev.slug}`} className="inline-flex items-center gap-2 rounded-lg border border-zinc-800 bg-zinc-900/60 px-4 py-2 text-sm text-zinc-300 transition-colors hover:border-sky-500/40 hover:text-white"><ArrowLeft className="h-4 w-4" />{prev.name}</Link> : <span />}
        {next ? <Link to={`/owasp/${l.id}/${next.slug}`} className="inline-flex items-center gap-2 rounded-lg border border-zinc-800 bg-zinc-900/60 px-4 py-2 text-sm text-zinc-300 transition-colors hover:border-sky-500/40 hover:text-white">{next.name}<ArrowRight className="h-4 w-4" /></Link> : <span />}
      </div>
    </OwaspShell>
  )
}

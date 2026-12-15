import { useQuery } from '@tanstack/react-query'
import { AlertTriangle, Bug, CodeXml, GitBranch, Image, Info, Link2, Network, Radar, ShieldAlert, ShieldCheck, Swords, Target } from 'lucide-react'
import { Link, useParams } from 'react-router'
import { api } from '../api/client'
import type { CWEDetail } from '../api/types'
import { ActionLink, Chip, CountBadge, DetailHero, Empty, ErrorPanel, ExtLink, FactList, IdLink, LinkRows, Loading, Panel, ROW, SectionTabs, SideCard, TD, Table, useTab } from '../components/AttackKit'
import type { SectionTab } from '../components/AttackKit'
import { CweShell } from '../components/KbShells'
import { explorerLink } from '../lib/query'
import { abstractionTone, CWE_ABSTRACTIONS, cweNum, severityTone, STATUS_TONE, useCweIndex } from '../lib/mitrekb'

// CweDetailPage: one CWE weakness (/cwe/:id) — description and consequences,
// code examples, how to detect and mitigate it, the CVEs observed with it, the
// attack patterns that exploit it, and where standards cover it.

export function CweDetailPage() {
  const { id = '' } = useParams()
  const q = useQuery({ queryKey: ['cwe-detail', id], queryFn: () => api.cweDetail(id) })
  const capec = useQuery({ queryKey: ['cwe-capec', id], queryFn: () => api.cweCapec(id) })
  const standards = useQuery({ queryKey: ['cwe-standards', id], queryFn: () => api.cweStandards(id) })
  const index = useCweIndex()

  const det: CWEDetail['detail'] = q.data?.detail ?? {}
  const patterns = capec.data?.items ?? []
  const stdTopics = standards.data?.items ?? []
  const tabs: SectionTab[] = [
    { key: 'overview', label: 'Overview', icon: Info },
    { key: 'examples', label: 'Code examples', icon: CodeXml, count: det.demos?.length ?? 0 },
    { key: 'defend', label: 'Mitigation & detection', icon: ShieldCheck, count: (det.mitigations?.length ?? 0) + (det.detection?.length ?? 0) },
    { key: 'observed', label: 'Observed CVEs', icon: Target, count: det.observed?.length ?? 0 },
    { key: 'capec', label: 'Attack patterns', icon: Swords, count: patterns.length },
    { key: 'standards', label: 'Standards', icon: Network, count: stdTopics.length },
  ]
  const [tab, setTab] = useTab(tabs)

  const crumbs = [{ label: 'Weaknesses', to: '/cwe/weaknesses' }, { label: q.data?.id ?? id }]
  if (q.isPending) return <CweShell title="MITRE CWE — Weakness Details" crumbs={crumbs}><Loading /></CweShell>
  if (q.isError || !q.data) return <CweShell title="MITRE CWE — Weakness Details" crumbs={crumbs}><ErrorPanel error={q.error} /></CweShell>

  const d = q.data
  const num = cweNum(d.id)
  const mitreUrl = `https://cwe.mitre.org/data/definitions/${num}.html`
  const deprecated = ['deprecated', 'obsolete'].includes((det.status ?? '').toLowerCase())
  const related = det.related ?? []

  return (
    <CweShell title="MITRE CWE — Weakness Details" subtitle={`Detailed information about weakness ${d.id} — ${d.name}.`} url={mitreUrl} crumbs={crumbs}>
      <DetailHero
        icon={Bug}
        tone="rose"
        title={<>{d.id} <span className="text-zinc-500">–</span> {d.name}</>}
        badges={<>
          {det.abstraction && <Chip tone={abstractionTone(CWE_ABSTRACTIONS, det.abstraction)}>{det.abstraction}</Chip>}
          {det.status && <Chip tone={STATUS_TONE[det.status] ?? 'zinc'}>{det.status}</Chip>}
        </>}
        description={d.description}
        side={
          <SideCard icon={Target} title="Tracked CVEs" action={<ActionLink to={explorerLink(`cwe:${d.id}`)}>View CVEs</ActionLink>}>
            <div className="text-4xl font-bold tracking-tight text-sky-400 tabular-nums">{d.cve_count.toLocaleString()}</div>
            <div className="mt-3"><FactList rows={[
              ['Abstraction', det.abstraction ?? '—'],
              ['Likelihood of exploit', det.likelihood ?? '—'],
              ['Attack patterns', patterns.length],
              ['Observed examples', det.observed?.length ?? 0],
            ]} /></div>
          </SideCard>
        }
      >
        {det.alternates && det.alternates.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="mr-1 text-sm text-zinc-500">Also known as:</span>
            {det.alternates.map((a) => <span key={a.term} title={a.description}><Chip>{a.term}</Chip></span>)}
          </div>
        )}
      </DetailHero>

      {deprecated && (
        <div className="flex items-start gap-3 rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-red-200">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          <span>This weakness has been <strong>{det.status?.toLowerCase()}</strong> in the CWE dictionary. It is kept for reference and mapping continuity.</span>
        </div>
      )}

      <SectionTabs tabs={tabs} active={tab} onChange={setTab} />

      {tab === 'overview' && (
        <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_24rem]">
          <div className="min-w-0 space-y-5">
            <Panel title="Description" icon={Info}>
              <div className="space-y-3 text-sm leading-relaxed">
                {d.description && <p className="text-zinc-200">{d.description}</p>}
                {det.extended && <p className="whitespace-pre-line text-zinc-400">{det.extended}</p>}
                {!d.description && !det.extended && <p className="text-zinc-500">No description published.</p>}
              </div>
            </Panel>
            {det.consequences && det.consequences.length > 0 && (
              <Panel title={`Common Consequences (${det.consequences.length})`} icon={ShieldAlert}>
                <div className="grid gap-3 md:grid-cols-2">
                  {det.consequences.map((c, i) => (
                    <div key={i} className="rounded-lg border border-zinc-800 bg-zinc-950/40 p-3.5">
                      <div className="flex flex-wrap gap-1">{c.scopes?.map((s) => <Chip key={s} tone="rose">{s}</Chip>)}</div>
                      <ul className="mt-2 space-y-0.5 text-sm text-zinc-200">{c.impacts?.map((im) => <li key={im}>{im}</li>)}</ul>
                      {c.note && <p className="mt-1.5 line-clamp-4 text-xs text-zinc-500">{c.note}</p>}
                    </div>
                  ))}
                </div>
              </Panel>
            )}
            {det.has_diagram && (
              <Panel title="Diagram" icon={Image}>
                <img src={`/api/v1/cwes/${encodeURIComponent(d.id)}/diagram`} alt={`Diagram illustrating ${d.name}`} loading="lazy" className="mx-auto max-h-[28rem] w-auto rounded-lg bg-white p-3" />
                <p className="mt-2 text-center text-xs text-zinc-500">Illustration from the CWE knowledge base</p>
              </Panel>
            )}
          </div>
          <div className="space-y-5">
            <Panel title="Related Weaknesses" icon={GitBranch}>
              {related.length === 0 ? <p className="text-sm text-zinc-500">None recorded.</p> : (
                <ul className="space-y-1">
                  {related.slice(0, 10).map((r, i) => (
                    <li key={i}>
                      <Link to={`/cwe/${r.cwe}`} className="group flex items-center gap-2.5 rounded-lg px-2 py-1.5 transition-colors hover:bg-zinc-800/60">
                        <span className="w-20 shrink-0 text-[11px] font-medium text-zinc-500">{r.nature}</span>
                        <span className="font-mono text-xs text-sky-400">{r.cwe}</span>
                        <span className="min-w-0 flex-1 truncate text-sm text-zinc-200 group-hover:text-white">{index.byId.get(r.cwe)?.name ?? ''}</span>
                      </Link>
                    </li>
                  ))}
                  {related.length > 10 && <li className="px-2 pt-1 text-xs text-zinc-500">+{related.length - 10} more</li>}
                </ul>
              )}
            </Panel>
            <Panel title="Attack Patterns (CAPEC)" icon={Swords} action={patterns.length > 6 ? <ActionLink onClick={() => setTab('capec')}>View all</ActionLink> : undefined}>
              <LinkRows icon={Swords} tone="amber" items={patterns.map((p) => ({ to: `/capec/${p.id}`, id: p.id, name: p.name }))} empty="No attack patterns reference this weakness." />
            </Panel>
            <Panel title="References" icon={Link2}>
              <ExtLink href={mitreUrl}>MITRE CWE — {d.id}</ExtLink>
            </Panel>
          </div>
        </div>
      )}

      {tab === 'examples' && (
        <Panel title={`Demonstrative Examples (${det.demos?.length ?? 0})`} icon={CodeXml}>
          {!det.demos?.length ? <Empty>No code examples published.</Empty> : (
            <div className="space-y-6">
              {det.demos.map((demo, i) => (
                <div key={i} className="space-y-2.5">
                  <div className="text-xs font-semibold tracking-wider text-zinc-500 uppercase">Example {i + 1}</div>
                  {demo.blocks.map((b, j) => b.kind === 'code' ? (
                    <div key={j} className={`overflow-hidden rounded-lg border ${natureBorder(b.nature)}`}>
                      <div className="flex items-center gap-2 border-b border-zinc-800 bg-zinc-900/70 px-3 py-1.5 text-xs">
                        {b.nature && <span className={natureClass(b.nature)}>{b.nature}</span>}
                        {b.language && <span className="font-mono text-zinc-500">{b.language}</span>}
                      </div>
                      <pre className="overflow-x-auto bg-zinc-950/60 px-3 py-2.5 text-xs leading-relaxed text-zinc-200"><code>{b.text}</code></pre>
                    </div>
                  ) : <p key={j} className="text-sm leading-relaxed text-zinc-300">{b.text}</p>)}
                  {i < det.demos!.length - 1 && <div className="border-b border-zinc-800/60 pt-3" />}
                </div>
              ))}
            </div>
          )}
        </Panel>
      )}

      {tab === 'defend' && (
        <div className="grid gap-5 xl:grid-cols-2">
          <Panel title={`Potential Mitigations (${det.mitigations?.length ?? 0})`} icon={ShieldCheck}>
            {!det.mitigations?.length ? <p className="text-sm text-zinc-500">No mitigations published.</p> : (
              <ul className="space-y-3">
                {det.mitigations.map((m, i) => (
                  <li key={i} className="flex gap-3 text-sm">
                    <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                    <span className="min-w-0">
                      {m.phase && <span className="mb-0.5 block text-xs font-semibold text-sky-300">{m.phase}</span>}
                      <span className="whitespace-pre-line text-zinc-300">{m.description}</span>
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </Panel>
          <Panel title={`Detection Methods (${det.detection?.length ?? 0})`} icon={Radar}>
            {!det.detection?.length ? <p className="text-sm text-zinc-500">No detection methods published.</p> : (
              <ul className="space-y-3">
                {det.detection.map((m, i) => (
                  <li key={i} className="flex gap-3 text-sm">
                    <Radar className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" />
                    <span className="min-w-0"><span className="block font-medium text-zinc-100">{m.method}</span>{m.description && <span className="whitespace-pre-line text-zinc-400">{m.description}</span>}</span>
                  </li>
                ))}
              </ul>
            )}
          </Panel>
        </div>
      )}

      {tab === 'observed' && (
        <Panel title={`Observed Examples (${det.observed?.length ?? 0})`} icon={Target} flush>
          {!det.observed?.length ? <Empty>No observed examples published.</Empty> : (
            <Table columns={[{ label: 'Reference' }, { label: 'Description' }]}>
              {det.observed.map((o) => (
                <tr key={o.reference} className={ROW}>
                  <td className={`${TD} w-44 align-top`}>{o.reference.startsWith('CVE-') ? <IdLink to={`/cves/${o.reference}`}>{o.reference}</IdLink> : <span className="font-mono text-sm text-zinc-400">{o.reference}</span>}</td>
                  <td className={`${TD} text-zinc-300`}>{o.description}</td>
                </tr>
              ))}
            </Table>
          )}
        </Panel>
      )}

      {tab === 'capec' && (
        <Panel title={`Attack Patterns That Exploit This (${patterns.length})`} icon={Swords} flush>
          {capec.isPending ? <div className="p-5"><Loading /></div> : patterns.length === 0 ? <Empty>No CAPEC attack patterns reference this weakness.</Empty> : (
            <Table columns={[{ label: 'CAPEC ID' }, { label: 'Attack pattern' }, { label: 'Severity' }, { label: 'Abstraction', className: 'hidden md:table-cell' }, { label: 'ATT&CK', className: 'hidden sm:table-cell text-center' }]}>
              {patterns.map((p) => (
                <tr key={p.id} className={ROW}>
                  <td className={TD}><IdLink to={`/capec/${p.id}`}>{p.id}</IdLink></td>
                  <td className={TD}><Link to={`/capec/${p.id}`} className="text-zinc-200 hover:text-sky-200">{p.name}</Link></td>
                  <td className={TD}>{p.severity ? <Chip tone={severityTone(p.severity)}>{p.severity}</Chip> : <span className="text-zinc-600">—</span>}</td>
                  <td className={`${TD} hidden text-zinc-400 md:table-cell`}>{p.abstraction ?? '—'}</td>
                  <td className={`${TD} hidden text-center sm:table-cell`}><CountBadge n={p.attack.length} /></td>
                </tr>
              ))}
            </Table>
          )}
        </Panel>
      )}

      {tab === 'standards' && (
        <Panel title="Covered Across Standards (OpenCRE)" icon={Network}>
          {stdTopics.length === 0 ? <Empty>No OpenCRE cross-references for this weakness.</Empty> : (
            <>
              <p className="mb-4 text-xs text-zinc-500">Security requirements that map to this weakness, cross-referenced by OpenCRE to where each is covered in other standards.</p>
              <ul className="space-y-4">
                {stdTopics.map((t) => (
                  <li key={t.id} className="rounded-lg border border-zinc-800 bg-zinc-950/40 p-3.5">
                    <div className="text-sm font-medium text-zinc-100">{t.name}</div>
                    <div className="mt-2 flex flex-wrap gap-1.5">
                      {t.standards.filter((s) => s.name !== 'CWE').map((s, i) => {
                        const label = s.section ? `${s.name} · ${s.section.length > 60 ? s.section.slice(0, 60) + '…' : s.section}` : s.name
                        if (s.name.toLowerCase().startsWith('asvs')) return <Chip key={i} tone="cyan" to="/owasp/asvs">{label}</Chip>
                        if (s.hyperlink) return <a key={i} href={s.hyperlink} target="_blank" rel="noreferrer" title={s.section}><Chip>{label}</Chip></a>
                        return <span key={i} title={s.section}><Chip>{label}</Chip></span>
                      })}
                    </div>
                  </li>
                ))}
              </ul>
            </>
          )}
        </Panel>
      )}
    </CweShell>
  )
}

// Example-code labels by role: Bad = insecure code, Good = the fixed version.
function natureClass(nature: string): string {
  const n = nature.toLowerCase()
  if (n === 'bad' || n === 'attack') return 'font-semibold text-red-300'
  if (n === 'good') return 'font-semibold text-emerald-300'
  return 'font-medium text-zinc-300'
}

function natureBorder(nature?: string): string {
  const n = (nature ?? '').toLowerCase()
  if (n === 'bad' || n === 'attack') return 'border-red-500/30'
  if (n === 'good') return 'border-emerald-500/30'
  return 'border-zinc-800'
}

import { useQuery } from '@tanstack/react-query'
import { BarChart3, FolderTree, Grid3x3, Info, Link2, ShieldCheck } from 'lucide-react'
import { Link, useParams } from 'react-router'
import { api } from '../api/client'
import { AttackHeatmap } from '../components/AttackHeatmap'
import { TacticSpread } from '../components/AttackEntity'
import { ActionLink, Chip, CountBadge, DetailHero, Empty, ErrorPanel, ExtLink, FactList, IdLink, LinkRows, Loading, Panel, ROW, SectionTabs, SideCard, TacticPill, TD, Table, useTab } from '../components/AttackKit'
import type { SectionTab } from '../components/AttackKit'
import { D3fendShell } from '../components/KbShells'
import { useTechniqueIndex } from '../lib/attack'
import { d3fendTactic, d3fendUrl, useD3fendIndex } from '../lib/mitrekb'

// D3fendDetailPage: one D3FEND countermeasure or category (/d3fend/:id) — its
// definition, place in the taxonomy, and the ATT&CK techniques it counters.

export function D3fendDetailPage() {
  const { id = '' } = useParams()
  const q = useQuery({ queryKey: ['d3fend-detail', id], queryFn: () => api.d3fendDetail(id) })
  const attack = useQuery({ queryKey: ['d3fend-attack', id], queryFn: () => api.d3fendAttack(id) })
  const techniques = useTechniqueIndex()
  const index = useD3fendIndex()

  const counters = attack.data?.items ?? []
  const children = q.data?.children ?? []
  const isBranch = q.data?.technique.is_branch ?? false
  const tabs: SectionTab[] = [
    { key: 'overview', label: 'Overview', icon: Info },
    // D3FEND maps ATT&CK to countermeasures, not to categories.
    ...(isBranch ? [{ key: 'techniques', label: 'Techniques', icon: ShieldCheck, count: children.length }] : [
      { key: 'attack', label: 'Counters ATT&CK', icon: Grid3x3, count: counters.length },
      { key: 'matrix', label: 'Matrix', icon: BarChart3 },
    ]),
  ]
  const [tab, setTab] = useTab(tabs)

  const crumbsFor = (label: string) => [{ label: 'Countermeasures', to: '/d3fend/techniques' }, { label }]
  if (q.isPending) return <D3fendShell title="MITRE D3FEND — Countermeasure Details" crumbs={crumbsFor(id)}><Loading /></D3fendShell>
  if (q.isError || !q.data) return <D3fendShell title="MITRE D3FEND — Countermeasure Details" crumbs={crumbsFor(id)}><ErrorPanel error={q.error} /></D3fendShell>

  const { technique: t, parent } = q.data
  const tac = d3fendTactic(t.tactic)
  const url = d3fendUrl(t.name)
  const siblings = parent ? (index.data?.items ?? []).filter((x) => x.parent === parent.id && x.id !== t.id) : []
  const counterIds = counters.map((c) => c.id)
  const mappedKids = children.filter((c) => (index.byId.get(c.id)?.attack_count ?? 0) > 0).length

  return (
    <D3fendShell
      title={isBranch ? 'MITRE D3FEND — Category Details' : 'MITRE D3FEND — Countermeasure Details'}
      subtitle={`Detailed information about ${isBranch ? 'category' : 'countermeasure'} ${t.id} — ${t.name}.`}
      url={url}
      crumbs={[{ label: 'Countermeasures', to: '/d3fend/techniques' }, ...(parent ? [{ label: parent.name, to: `/d3fend/${parent.id}` }] : []), { label: t.id }]}
    >
      <DetailHero
        icon={tac.icon}
        tone={tac.tone}
        title={<>{t.id} <span className="text-zinc-500">–</span> {t.name}</>}
        badges={<>
          <Chip tone={tac.tone}>{t.tactic}</Chip>
          {isBranch && <Chip>Category</Chip>}
        </>}
        description={t.definition}
        side={isBranch ? (
          <SideCard icon={ShieldCheck} title="Countermeasures" action={<ActionLink href={url}>View in D3FEND</ActionLink>}>
            <div className="text-4xl font-bold tracking-tight text-sky-400 tabular-nums">{children.length}</div>
            <div className="mt-3"><FactList rows={[['Tactic', t.tactic], ['Mapped to ATT&CK', `${mappedKids} of ${children.length}`]]} /></div>
          </SideCard>
        ) : (
          <SideCard icon={Grid3x3} title="Counters ATT&CK" action={<ActionLink href={url}>View in D3FEND</ActionLink>}>
            <div className="text-4xl font-bold tracking-tight text-sky-400 tabular-nums">{attack.isPending ? '—' : counters.length}</div>
            <div className="mt-3"><FactList rows={[
              ['Tactic', t.tactic],
              ['Category', parent ? <Link key="p" to={`/d3fend/${parent.id}`} className="text-sky-400 hover:text-sky-300">{parent.name}</Link> : '—'],
              ['Sub-techniques', children.length],
            ]} /></div>
          </SideCard>
        )}
      />

      <SectionTabs tabs={tabs} active={tab} onChange={setTab} />

      {tab === 'overview' && (
        <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_24rem]">
          <div className="min-w-0 space-y-5">
            <Panel title="Definition" icon={Info}>
              <p className="text-sm leading-relaxed text-zinc-300">{t.definition || (isBranch ? `A D3FEND category grouping ${children.length} countermeasures under the ${t.tactic} tactic.` : 'No definition published.')}</p>
              <p className="mt-3 text-xs text-zinc-500">{tac.key}: {tac.blurb}</p>
            </Panel>
            {!isBranch && (
              <Panel title={`ATT&CK Techniques Countered (${counters.length})`} icon={Grid3x3} flush action={counters.length > 6 ? <ActionLink onClick={() => setTab('attack')}>View all</ActionLink> : undefined}>
                <CounterTable rows={counters.slice(0, 6)} tactics={(tid) => techniques.byId.get(tid)?.tactics ?? []} loading={attack.isPending} />
              </Panel>
            )}
          </div>
          <div className="space-y-5">
            <Panel title={isBranch ? 'Techniques in this Category' : 'Sub-techniques'} icon={FolderTree} action={isBranch && children.length > 6 ? <ActionLink onClick={() => setTab('techniques')}>View all</ActionLink> : undefined}>
              <LinkRows icon={ShieldCheck} tone={tac.tone} items={children.map((c) => ({ to: `/d3fend/${c.id}`, id: c.id, name: c.name }))} empty={isBranch ? 'No techniques.' : 'No sub-techniques.'} />
            </Panel>
            {parent && (
              <Panel title={`Also in ${parent.name}`} icon={FolderTree}>
                <LinkRows icon={ShieldCheck} tone="zinc" items={siblings.map((c) => ({ to: `/d3fend/${c.id}`, id: c.id, name: c.name }))} empty="No other techniques." />
              </Panel>
            )}
            {counterIds.length > 0 && <Panel title="Countered Techniques by Tactic" icon={BarChart3}><TacticSpread ids={counterIds} /></Panel>}
            <Panel title="References" icon={Link2}>
              <ExtLink href={url}>MITRE D3FEND — {t.name}</ExtLink>
            </Panel>
          </div>
        </div>
      )}

      {tab === 'techniques' && (
        <Panel title={`Techniques in ${t.name} (${children.length})`} icon={ShieldCheck} flush>
          {children.length === 0 ? <Empty>No techniques.</Empty> : (
            <Table columns={[{ label: 'ID' }, { label: 'Countermeasure' }, { label: 'Counters ATT&CK', className: 'text-center' }]}>
              {children.map((c) => {
                const n = index.byId.get(c.id)?.attack_count ?? 0
                return (
                  <tr key={c.id} className={ROW}>
                    <td className={TD}><IdLink to={`/d3fend/${c.id}`}>{c.id}</IdLink></td>
                    <td className={TD}><Link to={`/d3fend/${c.id}`} className="text-zinc-200 hover:text-sky-200">{c.name}</Link>{c.definition && <p className="mt-0.5 line-clamp-1 text-xs text-zinc-500">{c.definition}</p>}</td>
                    <td className={`${TD} text-center`}>{n > 0 ? <CountBadge n={n} /> : <span className="text-zinc-600">—</span>}</td>
                  </tr>
                )
              })}
            </Table>
          )}
        </Panel>
      )}

      {tab === 'attack' && (
        <Panel title={`ATT&CK Techniques Countered (${counters.length})`} icon={Grid3x3} flush>
          <CounterTable rows={counters} tactics={(tid) => techniques.byId.get(tid)?.tactics ?? []} loading={attack.isPending} />
        </Panel>
      )}

      {tab === 'matrix' && <AttackHeatmap highlight={counterIds} caption={`ATT&CK techniques countered by ${t.name}`} />}
    </D3fendShell>
  )
}

function CounterTable({ rows, tactics, loading }: { rows: { id: string; name: string }[]; tactics: (id: string) => string[]; loading: boolean }) {
  if (loading) return <div className="p-5"><Loading /></div>
  if (rows.length === 0) return <Empty>D3FEND links no ATT&CK techniques to this entry.</Empty>
  return (
    <Table columns={[{ label: 'Technique ID' }, { label: 'Technique' }, { label: 'Tactic' }]}>
      {rows.map((a) => (
        <tr key={a.id} className={ROW}>
          <td className={TD}><IdLink to={`/attack/techniques/${a.id}`}>{a.id}</IdLink></td>
          <td className={TD}><Link to={`/attack/techniques/${a.id}`} className="text-zinc-200 hover:text-sky-200">{a.name}</Link></td>
          <td className={TD}><span className="flex flex-wrap gap-1">{tactics(a.id).slice(0, 2).map((s) => <TacticPill key={s} shortname={s} />)}</span></td>
        </tr>
      ))}
    </Table>
  )
}

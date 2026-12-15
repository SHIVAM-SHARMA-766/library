import { useQuery } from '@tanstack/react-query'
import { BarChart3, Calendar, Clock3, Grid3x3, Info, Link2 } from 'lucide-react'
import { useParams } from 'react-router'
import { api } from '../api/client'
import { AttackHeatmap } from '../components/AttackHeatmap'
import { RefTable, TacticSpread, TechniqueTable, Timeline } from '../components/AttackEntity'
import { ActionLink, AttackShell, Chip, DetailHero, ErrorPanel, ExtLink, FactList, IdLink, Loading, Panel, Prose, ROW, SectionTabs, SideCard, TD, Table, useTab, Empty } from '../components/AttackKit'
import type { SectionTab } from '../components/AttackKit'
import { ENTITY, fmtDate, fmtMonth, useAttackNames, useAttackDomain } from '../lib/attack'

// AttackCampaignPage: one ATT&CK campaign (/attack/campaigns/:id) — its active
// window, attributed groups, software and techniques.

function months(a?: string, b?: string) {
  if (!a || !b) return null
  const d1 = new Date(a), d2 = new Date(b)
  if (Number.isNaN(d1.getTime()) || Number.isNaN(d2.getTime())) return null
  const n = (d2.getUTCFullYear() - d1.getUTCFullYear()) * 12 + d2.getUTCMonth() - d1.getUTCMonth()
  return n <= 0 ? 'Under a month' : n < 12 ? `${n} month${n === 1 ? '' : 's'}` : `${(n / 12).toFixed(1)} years`
}

export function AttackCampaignPage() {
  const { base, domain } = useAttackDomain()
  const { id = '' } = useParams()
  const q = useQuery({ queryKey: ['attack-campaign', domain, id], queryFn: () => api.attackCampaign(domain, id) })
  const names = useAttackNames()

  const c = q.data
  const tabs: SectionTab[] = [
    { key: 'overview', label: 'Overview', icon: Info },
    { key: 'techniques', label: 'Techniques', icon: ENTITY.technique.icon, count: c?.techniques.length },
    { key: 'groups', label: 'Groups', icon: ENTITY.group.icon, count: c?.groups.length },
    { key: 'software', label: 'Software', icon: ENTITY.software.icon, count: c?.software.length },
    { key: 'matrix', label: 'Matrix', icon: Grid3x3 },
  ]
  const [tab, setTab] = useTab(tabs)

  const crumbs = [{ label: 'Campaigns', to: `${base}/campaigns` }, { label: c?.name ?? id }]
  if (q.isPending) return <AttackShell title="MITRE ATT&CK — Campaign Detail" crumbs={crumbs}><Loading /></AttackShell>
  if (q.isError || !c) return <AttackShell title="MITRE ATT&CK — Campaign Detail" crumbs={crumbs}><ErrorPanel error={q.error} /></AttackShell>

  const groupItems = c.groups.map((g) => ({ to: `${base}/groups/${g}`, id: g, name: names.group.get(g) ?? g }))
  const swItems = c.software.map((s) => ({ to: `${base}/software/${s}`, id: s, name: names.sw.get(s) ?? s }))
  const timeline = [
    ...(c.first_seen ? [{ date: fmtDate(c.first_seen), label: 'First observed activity' }] : []),
    ...(c.last_seen ? [{ date: fmtDate(c.last_seen), label: 'Last known activity' }] : []),
  ]

  return (
    <AttackShell title="MITRE ATT&CK — Campaign Detail" subtitle={`Intelligence on ${c.name} (${c.id}).`} url={c.url} crumbs={crumbs}>
      <DetailHero
        icon={ENTITY.campaign.icon}
        tone="fuchsia"
        title={<>{c.name} <span className="text-zinc-500">({c.id})</span></>}
        description={c.description}
        side={
          <SideCard icon={Calendar} title="Active Window">
            <FactList rows={[['First seen', fmtMonth(c.first_seen) || '—'], ['Last seen', fmtMonth(c.last_seen) || '—'], ['Duration', months(c.first_seen, c.last_seen) ?? '—'], ...(c.aliases.filter((a) => a !== c.name).length ? [['Aliases', c.aliases.filter((a) => a !== c.name).join(', ')] as [string, string]] : [])]} />
          </SideCard>
        }
      >
        <div className="flex flex-wrap gap-2">
          <Chip tone="violet"><ENTITY.group.icon className="h-3.5 w-3.5" />Groups: {groupItems.length ? groupItems.map((g) => g.name).join(', ') : 'unattributed'}</Chip>
          <Chip tone="emerald"><ENTITY.software.icon className="h-3.5 w-3.5" />Software: {swItems.length}</Chip>
          <Chip tone="red"><ENTITY.tactic.icon className="h-3.5 w-3.5" />Techniques: {c.techniques.length}</Chip>
        </div>
      </DetailHero>

      <SectionTabs tabs={tabs} active={tab} onChange={setTab} />

      {tab === 'overview' && (
        <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_24rem]">
          <div className="min-w-0 space-y-5">
            <Panel title="Campaign Overview" icon={Info}><Prose text={c.description} /></Panel>
            <Panel title="Associated Threat Groups" icon={ENTITY.group.icon} flush>
              {groupItems.length === 0 ? <Empty>No group attribution published.</Empty> : (
                <Table columns={[{ label: 'Group' }, { label: 'ID' }]}>
                  {groupItems.map((g) => (
                    <tr key={g.id} className={ROW}>
                      <td className={TD}><Chip tone="violet" to={g.to}>{g.name}</Chip></td>
                      <td className={TD}><IdLink to={g.to}>{g.id}</IdLink></td>
                    </tr>
                  ))}
                </Table>
              )}
            </Panel>
            <Panel title={`Techniques Used in This Campaign (${c.techniques.length})`} icon={ENTITY.technique.icon} flush action={<ActionLink onClick={() => setTab('techniques')}>View all</ActionLink>}>
              <TechniqueTable ids={c.techniques} limit={5} />
            </Panel>
            <Panel title="Associated Software and Malware" icon={ENTITY.software.icon}>
              {swItems.length === 0 ? <p className="text-sm text-zinc-500">No software recorded.</p> : (
                <div className="flex flex-wrap gap-1.5">{swItems.map((s) => <Chip key={s.id} tone="sky" to={s.to}>{s.name} <span className="font-mono text-sky-500">{s.id}</span></Chip>)}</div>
              )}
            </Panel>
          </div>
          <div className="space-y-5">
            <Panel title="Campaign Timeline" icon={Clock3}><Timeline items={timeline} empty="No dates published." /></Panel>
            <Panel title="Techniques by Tactic" icon={BarChart3}><TacticSpread ids={c.techniques} /></Panel>
            <Panel title="References" icon={Link2}>
              {c.url ? <ExtLink href={c.url}>MITRE ATT&CK — {c.id}</ExtLink> : <p className="text-sm text-zinc-500">No reference URL.</p>}
            </Panel>
          </div>
        </div>
      )}

      {tab === 'techniques' && <Panel title={`Techniques used in ${c.name} (${c.techniques.length})`} flush><TechniqueTable ids={c.techniques} describe /></Panel>}
      {tab === 'groups' && <RefTable title="Attributed groups" items={groupItems} empty="No group attribution published." />}
      {tab === 'software' && <RefTable title="Software used" items={swItems} empty="No software recorded." />}
      {tab === 'matrix' && <AttackHeatmap highlight={c.techniques} caption={`Techniques used in ${c.name}`} />}
    </AttackShell>
  )
}

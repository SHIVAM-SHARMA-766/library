import { useQuery } from '@tanstack/react-query'
import { BarChart3, Grid3x3, Info, Link2 } from 'lucide-react'
import { useMemo } from 'react'
import { useParams } from 'react-router'
import { api } from '../api/client'
import { AttackHeatmap } from '../components/AttackHeatmap'
import { RefTable, SoftwareType, TacticSpread, TechniqueTable } from '../components/AttackEntity'
import { ActionLink, AttackShell, Chip, DetailHero, ErrorPanel, ExtLink, FactList, LinkRows, Loading, Panel, PlatformIcons, PlatformChips, Prose, SectionTabs, SideCard, useTab } from '../components/AttackKit'
import type { SectionTab } from '../components/AttackKit'
import { ENTITY, fmtDate, useAttackNames, useAttackDomain } from '../lib/attack'

// AttackSoftwarePage: one ATT&CK software entry (/attack/software/:id) — malware
// or tool, the techniques it implements, and who uses it.

export function AttackSoftwarePage() {
  const { base, domain } = useAttackDomain()
  const { id = '' } = useParams()
  const q = useQuery({ queryKey: ['attack-software', domain, id], queryFn: () => api.attackSoftware(domain, id) })
  const campaigns = useQuery({ queryKey: ['attack-list', domain, 'campaigns'], queryFn: () => api.attackCampaigns(domain) })
  const names = useAttackNames()

  const own = useMemo(() => (campaigns.data?.items ?? []).filter((c) => c.software?.includes(id)), [campaigns.data, id])

  const s = q.data
  const tabs: SectionTab[] = [
    { key: 'overview', label: 'Overview', icon: Info },
    { key: 'techniques', label: 'Techniques', icon: ENTITY.technique.icon, count: s?.techniques.length },
    { key: 'groups', label: 'Groups', icon: ENTITY.group.icon, count: s?.groups.length },
    { key: 'campaigns', label: 'Campaigns', icon: ENTITY.campaign.icon, count: own.length },
    { key: 'matrix', label: 'Matrix', icon: Grid3x3 },
  ]
  const [tab, setTab] = useTab(tabs)

  const crumbs = [{ label: 'Software', to: `${base}/software` }, { label: s?.name ?? id }]
  if (q.isPending) return <AttackShell title="MITRE ATT&CK — Software Details" crumbs={crumbs}><Loading /></AttackShell>
  if (q.isError || !s) return <AttackShell title="MITRE ATT&CK — Software Details" crumbs={crumbs}><ErrorPanel error={q.error} /></AttackShell>

  const aliases = s.aliases.filter((a) => a !== s.name)
  const groupItems = s.groups.map((g) => ({ to: `${base}/groups/${g}`, id: g, name: names.group.get(g) ?? g }))
  const campItems = own.map((c) => ({ to: `${base}/campaigns/${c.id}`, id: c.id, name: c.name }))

  return (
    <AttackShell title="MITRE ATT&CK — Software Details" subtitle={`Detailed information about ${s.name} (${s.id}).`} url={s.url} crumbs={crumbs}>
      <DetailHero
        icon={ENTITY.software.icon}
        tone="emerald"
        title={<>{s.name} <span className="text-zinc-500">–</span> {s.id}</>}
        badges={<SoftwareType type={s.type} />}
        description={s.description}
        side={
          <SideCard title="Software Overview">
            <FactList rows={[
              ['Type', s.type ? s.type[0].toUpperCase() + s.type.slice(1) : '—'],
              ['Platforms', <PlatformIcons key="p" platforms={s.platforms} max={6} />],
              ['Groups', s.groups.length],
              ['Techniques', s.techniques.length],
              ...(aliases.length ? [['Aliases', aliases.join(', ')] as [string, string]] : []),
            ]} />
          </SideCard>
        }
      >
        <PlatformChips platforms={s.platforms} />
      </DetailHero>

      <SectionTabs tabs={tabs} active={tab} onChange={setTab} />

      {tab === 'overview' && (
        <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_24rem]">
          <div className="min-w-0 space-y-5">
            <Panel title="Overview" icon={Info}><Prose text={s.description} /></Panel>
            <Panel title={`Associated Techniques (${s.techniques.length})`} icon={ENTITY.technique.icon} flush action={<ActionLink onClick={() => setTab('techniques')}>View all</ActionLink>}>
              <TechniqueTable ids={s.techniques} limit={5} />
            </Panel>
            <Panel title="Groups Known to Use This Software" icon={ENTITY.group.icon} action={s.groups.length > 0 ? <ActionLink onClick={() => setTab('groups')}>View all</ActionLink> : undefined}>
              {groupItems.length === 0 ? <p className="text-sm text-zinc-500">No groups attributed.</p> : (
                <div className="flex flex-wrap gap-1.5">{groupItems.map((g) => <Chip key={g.id} tone="violet" to={g.to}>{g.name}</Chip>)}</div>
              )}
            </Panel>
          </div>
          <div className="space-y-5">
            <Panel title="Associated Campaigns" icon={ENTITY.campaign.icon}>
              {own.length === 0 ? <p className="text-sm text-zinc-500">No campaigns recorded.</p> : (
                <LinkRows icon={ENTITY.campaign.icon} tone="fuchsia" items={own.map((c) => ({ to: `${base}/campaigns/${c.id}`, id: c.id, name: `${c.name}${c.first_seen ? ` (${fmtDate(c.first_seen).slice(0, 4)}–${fmtDate(c.last_seen).slice(0, 4)})` : ''}` }))} />
              )}
            </Panel>
            <Panel title="Techniques by Tactic" icon={BarChart3}><TacticSpread ids={s.techniques} /></Panel>
            <Panel title="External References" icon={Link2}>
              {s.url ? <ExtLink href={s.url}>MITRE ATT&CK — {s.id}</ExtLink> : <p className="text-sm text-zinc-500">No reference URL.</p>}
            </Panel>
          </div>
        </div>
      )}

      {tab === 'techniques' && <Panel title={`Techniques implemented by ${s.name} (${s.techniques.length})`} flush><TechniqueTable ids={s.techniques} describe /></Panel>}
      {tab === 'groups' && <RefTable title={`Groups using ${s.name}`} items={groupItems} empty="No groups attributed." />}
      {tab === 'campaigns' && <RefTable title={`Campaigns using ${s.name}`} items={campItems} empty="No campaigns recorded." />}
      {tab === 'matrix' && <AttackHeatmap highlight={s.techniques} caption={`Techniques implemented by ${s.name}`} />}
    </AttackShell>
  )
}

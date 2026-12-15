import { useQuery } from '@tanstack/react-query'
import { BarChart3, Clock3, Fingerprint, Grid3x3, Info, Link2 } from 'lucide-react'
import { useMemo } from 'react'
import { useParams } from 'react-router'
import { api } from '../api/client'
import { AttackHeatmap } from '../components/AttackHeatmap'
import { RefTable, TacticSpread, TechniqueTable, Timeline } from '../components/AttackEntity'
import { ActionLink, AttackShell, Chip, DetailHero, ErrorPanel, ExtLink, FactList, LinkRows, Loading, Panel, Prose, SectionTabs, SideCard, useTab } from '../components/AttackKit'
import type { SectionTab } from '../components/AttackKit'
import { ENTITY, fmtDate, useAttackNames, useAttackDomain } from '../lib/attack'

// AttackGroupPage: one ATT&CK threat group (/attack/groups/:id) — aliases, the
// techniques and software it uses, and the campaigns attributed to it.

export function AttackGroupPage() {
  const { base, domain } = useAttackDomain()
  const { id = '' } = useParams()
  const q = useQuery({ queryKey: ['attack-group', domain, id], queryFn: () => api.attackGroup(domain, id) })
  const campaigns = useQuery({ queryKey: ['attack-list', domain, 'campaigns'], queryFn: () => api.attackCampaigns(domain) })
  const names = useAttackNames()

  const own = useMemo(() => (campaigns.data?.items ?? []).filter((c) => c.groups?.includes(id)).sort((a, b) => (a.first_seen ?? '').localeCompare(b.first_seen ?? '')), [campaigns.data, id])

  const g = q.data
  const tabs: SectionTab[] = [
    { key: 'overview', label: 'Overview', icon: Info },
    { key: 'techniques', label: 'Techniques', icon: ENTITY.technique.icon, count: g?.techniques.length },
    { key: 'software', label: 'Software', icon: ENTITY.software.icon, count: g?.software.length },
    { key: 'campaigns', label: 'Campaigns', icon: ENTITY.campaign.icon, count: own.length },
    { key: 'matrix', label: 'Matrix', icon: Grid3x3 },
  ]
  const [tab, setTab] = useTab(tabs)

  const crumbs = [{ label: 'Groups', to: `${base}/groups` }, { label: g?.name ?? id }]
  if (q.isPending) return <AttackShell title="MITRE ATT&CK — Group Details" crumbs={crumbs}><Loading /></AttackShell>
  if (q.isError || !g) return <AttackShell title="MITRE ATT&CK — Group Details" crumbs={crumbs}><ErrorPanel error={q.error} /></AttackShell>

  const aliases = g.aliases.filter((a) => a !== g.name)
  const swItems = g.software.map((s) => ({ to: `${base}/software/${s}`, id: s, name: names.sw.get(s) ?? s }))
  const campItems = own.map((c) => ({ to: `${base}/campaigns/${c.id}`, id: c.id, name: c.name }))
  const timeline = own.filter((c) => c.first_seen).map((c) => ({ date: fmtDate(c.first_seen).slice(0, 7), label: c.name, sub: c.last_seen ? `Active until ${fmtDate(c.last_seen)}` : undefined, to: `${base}/campaigns/${c.id}` }))

  return (
    <AttackShell title="MITRE ATT&CK — Group Details" subtitle={`Detailed information about threat group ${g.name} (${g.id}).`} url={g.url} crumbs={crumbs}>
      <DetailHero
        icon={ENTITY.group.icon}
        tone="violet"
        title={<>{g.name} <span className="text-zinc-500">–</span> {g.id}</>}
        description={g.description}
        side={
          <SideCard icon={Fingerprint} title="Group ID" action={g.url ? <ActionLink href={g.url}>View in ATT&CK</ActionLink> : undefined}>
            <div className="font-mono text-4xl font-bold tracking-tight text-sky-400">{g.id}</div>
            <div className="mt-3"><FactList rows={[['Techniques', g.techniques.length], ['Software', g.software.length], ['Campaigns', own.length]]} /></div>
          </SideCard>
        }
      >
        {aliases.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="mr-1 text-sm text-zinc-500">Aliases:</span>
            {aliases.map((a, i) => <Chip key={a} tone={i === 0 ? 'red' : 'zinc'}>{a}</Chip>)}
          </div>
        )}
      </DetailHero>

      <SectionTabs tabs={tabs} active={tab} onChange={setTab} />

      {tab === 'overview' && (
        <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_24rem]">
          <div className="min-w-0 space-y-5">
            <Panel title="Overview" icon={Info}><Prose text={g.description} /></Panel>
            <Panel title={`Associated Techniques (${g.techniques.length})`} icon={ENTITY.technique.icon} flush action={<ActionLink onClick={() => setTab('techniques')}>View all</ActionLink>}>
              <TechniqueTable ids={g.techniques} limit={5} />
            </Panel>
            <div className="grid gap-5 md:grid-cols-2">
              <Panel title="Malware and Tools" icon={ENTITY.software.icon} action={g.software.length > 6 ? <ActionLink onClick={() => setTab('software')}>View all</ActionLink> : undefined}>
                <LinkRows icon={ENTITY.software.icon} tone="emerald" items={swItems} empty="No software recorded." />
              </Panel>
              <Panel title="Known Campaigns" icon={ENTITY.campaign.icon} action={own.length > 6 ? <ActionLink onClick={() => setTab('campaigns')}>View all</ActionLink> : undefined}>
                <LinkRows icon={ENTITY.campaign.icon} tone="fuchsia" items={campItems} empty="No campaigns attributed." />
              </Panel>
            </div>
          </div>
          <div className="space-y-5">
            <Panel title="Timeline of Known Activity" icon={Clock3}>
              <Timeline items={timeline} empty="No dated campaigns attributed to this group." />
            </Panel>
            <Panel title="Techniques by Tactic" icon={BarChart3}><TacticSpread ids={g.techniques} /></Panel>
            <Panel title="References" icon={Link2}>
              {g.url ? <ExtLink href={g.url}>{g.name} ({g.id}) — MITRE ATT&CK</ExtLink> : <p className="text-sm text-zinc-500">No reference URL.</p>}
            </Panel>
          </div>
        </div>
      )}

      {tab === 'techniques' && <Panel title={`Techniques used by ${g.name} (${g.techniques.length})`} flush><TechniqueTable ids={g.techniques} describe /></Panel>}
      {tab === 'software' && <RefTable title={`Software used by ${g.name}`} items={swItems} empty="No software recorded." />}
      {tab === 'campaigns' && <RefTable title={`Campaigns attributed to ${g.name}`} items={campItems} empty="No campaigns attributed." />}
      {tab === 'matrix' && <AttackHeatmap highlight={g.techniques} caption={`Techniques used by ${g.name}`} />}
    </AttackShell>
  )
}

import { useQuery } from '@tanstack/react-query'
import { BarChart3, Grid3x3, Info, Link2 } from 'lucide-react'
import { useParams } from 'react-router'
import { api } from '../api/client'
import { AttackHeatmap } from '../components/AttackHeatmap'
import { TacticSpread, TechniqueTable } from '../components/AttackEntity'
import { ActionLink, AttackShell, Chip, DetailHero, ErrorPanel, ExtLink, Loading, Panel, Prose, SectionTabs, SideCard, useTab } from '../components/AttackKit'
import type { SectionTab } from '../components/AttackKit'
import { ENTITY, useAttackDomain } from '../lib/attack'

// AttackMitigationPage: one ATT&CK mitigation (/attack/mitigations/:id) — the
// defensive measure and the techniques it counters.

export function AttackMitigationPage() {
  const { base, domain } = useAttackDomain()
  const { id = '' } = useParams()
  const q = useQuery({ queryKey: ['attack-mitigation', domain, id], queryFn: () => api.attackMitigation(domain, id) })

  const m = q.data
  const tabs: SectionTab[] = [
    { key: 'overview', label: 'Overview', icon: Info },
    { key: 'techniques', label: 'Mitigated Techniques', icon: ENTITY.technique.icon, count: m?.techniques.length },
    { key: 'matrix', label: 'Matrix', icon: Grid3x3 },
  ]
  const [tab, setTab] = useTab(tabs)

  const crumbs = [{ label: 'Mitigations', to: `${base}/mitigations` }, { label: m?.name ?? id }]
  if (q.isPending) return <AttackShell title="MITRE ATT&CK — Mitigation Details" crumbs={crumbs}><Loading /></AttackShell>
  if (q.isError || !m) return <AttackShell title="MITRE ATT&CK — Mitigation Details" crumbs={crumbs}><ErrorPanel error={q.error} /></AttackShell>

  return (
    <AttackShell title="MITRE ATT&CK — Mitigation Details" subtitle={`Defensive guidance for ${m.name} (${m.id}).`} url={m.url} crumbs={crumbs}>
      <DetailHero
        icon={ENTITY.mitigation.icon}
        tone="amber"
        title={<>{m.name} <span className="text-zinc-500">({m.id})</span></>}
        badges={<Chip tone="emerald"><ENTITY.mitigation.icon className="h-3.5 w-3.5" />Mitigation</Chip>}
        description={m.description}
        side={
          <SideCard icon={Link2} title="Associated Techniques">
            <div className="text-4xl font-bold tracking-tight text-sky-400 tabular-nums">{m.techniques.length}</div>
            <div className="text-sm text-zinc-400">techniques countered</div>
          </SideCard>
        }
      />

      <SectionTabs tabs={tabs} active={tab} onChange={setTab} />

      {tab === 'overview' && (
        <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_24rem]">
          <div className="min-w-0 space-y-5">
            <Panel title="Overview" icon={Info}><Prose text={m.description} /></Panel>
            <Panel title={`Associated ATT&CK Techniques (${m.techniques.length})`} icon={ENTITY.technique.icon} flush action={<ActionLink onClick={() => setTab('techniques')}>View all</ActionLink>}>
              <TechniqueTable ids={m.techniques} limit={6} describe />
            </Panel>
          </div>
          <div className="space-y-5">
            <Panel title="Coverage by Tactic" icon={BarChart3}><TacticSpread ids={m.techniques} /></Panel>
            <Panel title="References" icon={Link2}>
              {m.url ? <ExtLink href={m.url}>MITRE ATT&CK — {m.id}</ExtLink> : <p className="text-sm text-zinc-500">No reference URL.</p>}
            </Panel>
          </div>
        </div>
      )}

      {tab === 'techniques' && <Panel title={`Techniques mitigated by ${m.name} (${m.techniques.length})`} flush><TechniqueTable ids={m.techniques} describe /></Panel>}
      {tab === 'matrix' && <AttackHeatmap highlight={m.techniques} caption={`Techniques addressed by ${m.name}`} />}
    </AttackShell>
  )
}

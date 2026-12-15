import { useQuery } from '@tanstack/react-query'
import { Boxes, Info, Link2, ListTree, ShieldCheck } from 'lucide-react'
import { useMemo } from 'react'
import { useParams } from 'react-router'
import { api } from '../api/client'
import {
  ActionLink, AttackShell, CountBadge, DetailHero, Empty, ErrorPanel, ExtLink, FactList, IdLink, LinkRows, Loading, Pager,
  Panel, PlatformIcons, Prose, ROW, SectionTabs, StatCard, TD, Table, usePaged, useTab,
} from '../components/AttackKit'
import type { SectionTab } from '../components/AttackKit'
import { cleanText, ENTITY, tacticMeta, useTechniqueIndex, useAttackDomain } from '../lib/attack'

// AttackTacticPage: one ATT&CK tactic (/attack/tactics/:id) — the adversary
// goal, the techniques that achieve it, and the mitigations that recur across
// those techniques.

export function AttackTacticPage() {
  const { base, domain, label } = useAttackDomain()
  const { id = '' } = useParams()
  const matrix = useQuery({ queryKey: ['attack-matrix', domain], queryFn: () => api.attackMatrix(domain) })
  const index = useTechniqueIndex()
  const mitList = useQuery({ queryKey: ['attack-list', domain, 'mitigations'], queryFn: () => api.attackMitigations(domain) })

  const tactic = matrix.data?.tactics.find((t) => t.id === id)

  const { techs, subCount, mits, platforms } = useMemo(() => {
    const rows = (index.data?.items ?? []).filter((t) => tactic && t.tactics.includes(tactic.shortname))
    const techs = rows.filter((t) => !t.is_sub).sort((a, b) => b.group_count - a.group_count || a.name.localeCompare(b.name))
    const freq = new Map<string, number>()
    const plats = new Set<string>()
    for (const t of techs) {
      t.mitigations.forEach((m) => freq.set(m, (freq.get(m) ?? 0) + 1))
      t.platforms.forEach((p) => plats.add(p))
    }
    const mits = [...freq.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    return { techs, subCount: rows.length - techs.length, mits, platforms: plats }
  }, [index.data, tactic])

  const mitName = useMemo(() => new Map((mitList.data?.items ?? []).map((m) => [m.id, m.name])), [mitList.data])

  const tabs: SectionTab[] = [
    { key: 'overview', label: 'Overview', icon: Info },
    { key: 'techniques', label: 'Techniques', icon: Boxes, count: techs.length },
    { key: 'mitigations', label: 'Mitigations', icon: ShieldCheck, count: mits.length },
  ]
  const [tab, setTab] = useTab(tabs)

  if (matrix.isPending) return <AttackShell title="MITRE ATT&CK — Tactics" crumbs={[{ label: 'Tactics', to: `${base}/tactics` }, { label: id }]}><Loading /></AttackShell>
  if (matrix.isError) return <AttackShell title="MITRE ATT&CK — Tactics" crumbs={[{ label: 'Tactics', to: `${base}/tactics` }, { label: id }]}><ErrorPanel error={matrix.error} /></AttackShell>
  if (!tactic) return <AttackShell title="MITRE ATT&CK — Tactics" crumbs={[{ label: 'Tactics', to: `${base}/tactics` }, { label: id }]}><Empty>Unknown tactic.</Empty></AttackShell>

  const m = tacticMeta(tactic.shortname)
  const blurb = cleanText(tactic.description).split('\n')[0]

  return (
    <AttackShell title={`MITRE ATT&CK ${label}`} subtitle={blurb} url={tactic.url} crumbs={[{ label: 'Tactics', to: `${base}/tactics` }, { label: tactic.name }]}>
      <div className="grid gap-4 2xl:grid-cols-[minmax(0,1fr)_minmax(0,40rem)]">
        <DetailHero icon={m.icon} tone={m.tone} title={tactic.name} badges={<span className="rounded-md bg-zinc-800 px-2 py-0.5 font-mono text-sm text-zinc-300">{tactic.id}</span>} description={blurb} />
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 2xl:grid-cols-2">
          <StatCard icon={ENTITY.technique.icon} tone="sky" value={techs.length} label="Techniques" />
          <StatCard icon={ListTree} tone="violet" value={subCount} label="Sub-techniques" />
          <StatCard icon={ENTITY.mitigation.icon} tone="amber" value={mits.length} label="Mitigations" />
          <StatCard icon={ENTITY.datasource.icon} tone="cyan" value={platforms.size} label="Platforms" />
        </div>
      </div>

      <SectionTabs tabs={tabs} active={tab} onChange={setTab} />

      {tab === 'overview' && (
        <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_24rem]">
          <div className="min-w-0 space-y-5">
            <Panel title="Overview"><Prose text={tactic.description} /></Panel>
            <Panel title={`Related Techniques (${techs.length})`} flush action={<ActionLink onClick={() => setTab('techniques')}>View all techniques</ActionLink>}>
              {index.isPending ? <div className="p-5"><Loading /></div> : <TechTable rows={techs.slice(0, 6)} />}
            </Panel>
          </div>
          <div className="space-y-5">
            <Panel title="Related Mitigations" icon={ShieldCheck} action={mits.length > 5 ? <ActionLink onClick={() => setTab('mitigations')}>View all</ActionLink> : undefined}>
              <LinkRows icon={ShieldCheck} tone="emerald" limit={5} items={mits.map(([mid]) => ({ to: `${base}/mitigations/${mid}`, id: mid, name: mitName.get(mid) ?? mid }))} />
            </Panel>
            <Panel title="Additional Information" icon={Info}>
              <FactList rows={[['Tactic ID', tactic.id], ['Short name', <code key="s" className="text-xs text-zinc-300">{tactic.shortname}</code>], ['Kill-chain stage', `${tactic.order + 1} of ${matrix.data!.tactics.length}`], ['Techniques', `${techs.length} (+${subCount} sub)`]]} />
            </Panel>
            {tactic.url && (
              <Panel title="References" icon={Link2}>
                <ExtLink href={tactic.url}>MITRE ATT&CK — {tactic.name}</ExtLink>
              </Panel>
            )}
          </div>
        </div>
      )}

      {tab === 'techniques' && (
        <Panel title={`Techniques (${techs.length})`} flush>
          <PagedTechTable rows={techs} />
        </Panel>
      )}

      {tab === 'mitigations' && (
        <Panel title={`Mitigations across ${tactic.name} techniques`} flush>
          {mits.length === 0 ? <Empty>No mitigations mapped.</Empty> : (
            <Table columns={[{ label: 'ID' }, { label: 'Mitigation' }, { label: 'Techniques countered', className: 'text-right' }]}>
              {mits.map(([mid, c]) => (
                <tr key={mid} className={ROW}>
                  <td className={TD}><IdLink to={`${base}/mitigations/${mid}`}>{mid}</IdLink></td>
                  <td className={`${TD} text-zinc-200`}>{mitName.get(mid) ?? mid}</td>
                  <td className={`${TD} text-right`}><CountBadge n={c} suffix={`of ${techs.length}`} /></td>
                </tr>
              ))}
            </Table>
          )}
        </Panel>
      )}
    </AttackShell>
  )
}

type Row = { id: string; name: string; summary?: string; platforms: string[]; group_count: number }

function TechTable({ rows }: { rows: Row[] }) {
  const { base } = useAttackDomain()
  if (rows.length === 0) return <Empty>No techniques.</Empty>
  return (
    <Table columns={[{ label: 'Technique ID' }, { label: 'Technique name' }, { label: 'Description', className: 'hidden lg:table-cell' }, { label: 'Platforms' }, { label: 'Groups', className: 'text-right' }]}>
      {rows.map((t) => (
        <tr key={t.id} className={ROW}>
          <td className={TD}><IdLink to={`${base}/techniques/${t.id}`}>{t.id}</IdLink></td>
          <td className={`${TD} text-zinc-200`}>{t.name}</td>
          <td className={`${TD} hidden max-w-md lg:table-cell`}><span className="line-clamp-1 text-zinc-400">{cleanText(t.summary)}</span></td>
          <td className={TD}><PlatformIcons platforms={t.platforms} /></td>
          <td className={`${TD} text-right`}><CountBadge n={t.group_count} /></td>
        </tr>
      ))}
    </Table>
  )
}

function PagedTechTable({ rows }: { rows: Row[] }) {
  const p = usePaged(rows, 25)
  return <><TechTable rows={p.slice} /><Pager {...p} noun="techniques" /></>
}

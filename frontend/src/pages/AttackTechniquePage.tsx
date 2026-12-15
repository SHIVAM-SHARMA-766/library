import { useQuery } from '@tanstack/react-query'
import { Bug, Info, Link2, ListTree, Radar, Shield, ShieldCheck, Swords } from 'lucide-react'
import { Link, useParams } from 'react-router'
import { api } from '../api/client'
import {
  ActionLink, AttackShell, Chip, DetailHero, Empty, ErrorPanel, ExtLink, IconTile, IdLink, LinkRows, Loading, Panel,
  PlatformChips, Prose, ROW, SectionTabs, StatCard, TacticPill, TD, Table, useTab,
} from '../components/AttackKit'
import type { SectionTab } from '../components/AttackKit'
import { RefTable } from '../components/AttackEntity'
import { capecSeverityTone } from '../lib/capec'
import { cleanText, ENTITY, tacticMeta, useAttackNames, useTechniqueIndex, useAttackDomain } from '../lib/attack'

// AttackTechniquePage: one ATT&CK technique or sub-technique
// (/attack/techniques/:id) — what it is, who uses it, what counters it, and the
// tracked CVEs mapped to it.

export function AttackTechniquePage() {
  const { base, domain } = useAttackDomain()
  const { id = '' } = useParams()
  const q = useQuery({ queryKey: ['attack-technique', domain, id], queryFn: () => api.attackTechnique(domain, id) })
  // CAPEC, 800-53, D3FEND, CAR and CVE mappings exist for Enterprise technique ids only.
  const ent = domain === 'enterprise'
  const capec = useQuery({ queryKey: ['technique-capec', id], queryFn: () => api.techniqueCapec(id), enabled: ent })
  const controls = useQuery({ queryKey: ['technique-controls', id], queryFn: () => api.techniqueControls(id), enabled: ent })
  const d3fend = useQuery({ queryKey: ['technique-d3fend', id], queryFn: () => api.techniqueD3fend(id), enabled: ent })
  const car = useQuery({ queryKey: ['technique-car', id], queryFn: () => api.techniqueCAR(id), enabled: ent })
  const names = useAttackNames()
  const index = useTechniqueIndex()

  const t = q.data?.technique
  const subs = q.data?.sub_techniques ?? []
  const groups = t?.groups ?? []
  const software = t?.software ?? []
  const mits = t?.mitigations ?? []
  const cves = q.data?.cves ?? []
  const defenseCount = (d3fend.data?.items.length ?? 0) + (car.data?.items.length ?? 0) + (controls.data?.items.length ?? 0) + (capec.data?.items.length ?? 0)

  const tabs: SectionTab[] = [
    { key: 'overview', label: 'Overview', icon: Info },
    ...(!t?.is_sub ? [{ key: 'subs', label: 'Sub-techniques', icon: ListTree, count: subs.length }] : []),
    { key: 'mitigations', label: 'Mitigations', icon: ShieldCheck, count: mits.length },
    { key: 'groups', label: 'Groups', icon: ENTITY.group.icon, count: groups.length },
    { key: 'software', label: 'Software', icon: ENTITY.software.icon, count: software.length },
    ...(ent ? [
      { key: 'defenses', label: 'Detection & defenses', icon: Radar, count: defenseCount },
      { key: 'cves', label: 'CVEs', icon: Bug, count: cves.length },
    ] : []),
  ]
  const [tab, setTab] = useTab(tabs)

  const crumbsFor = (label: string) => [{ label: 'Techniques', to: `${base}/techniques` }, { label }]
  if (q.isPending) return <AttackShell title="MITRE ATT&CK — Technique Details" crumbs={crumbsFor(id)}><Loading /></AttackShell>
  if (q.isError || !t) return <AttackShell title="MITRE ATT&CK — Technique Details" crumbs={crumbsFor(id)}><ErrorPanel error={q.error} /></AttackShell>

  const m = tacticMeta(t.tactics[0] ?? '')
  const parent = t.parent ? index.byId.get(t.parent) : undefined
  const groupItems = groups.map((g) => ({ to: `${base}/groups/${g}`, id: g, name: names.group.get(g) ?? g }))
  const swItems = software.map((s) => ({ to: `${base}/software/${s}`, id: s, name: names.sw.get(s) ?? s }))

  return (
    <AttackShell
      title={t.is_sub ? 'MITRE ATT&CK — Sub-technique Details' : 'MITRE ATT&CK — Technique Details'}
      subtitle={`Detailed information about ${t.is_sub ? 'sub-technique' : 'technique'} ${t.id} — ${t.name}.`}
      url={t.url}
      crumbs={[{ label: 'Techniques', to: `${base}/techniques` }, ...(t.parent ? [{ label: t.parent, to: `${base}/techniques/${t.parent}` }] : []), { label: t.id }]}
    >
      <DetailHero
        icon={m.icon}
        tone={m.tone}
        title={<>{t.id} <span className="text-zinc-500">–</span> {t.name}</>}
        badges={t.tactics.map((s) => <TacticPill key={s} shortname={s} />)}
        description={t.description}
        side={t.is_sub ? (
          <div className="flex flex-col justify-center rounded-xl border border-zinc-800 bg-zinc-900/50 p-5">
            <div className="flex items-start gap-4">
              <IconTile icon={ENTITY.technique.icon} tone="sky" size="lg" />
              <div className="min-w-0 flex-1">
                <div className="text-xs font-medium tracking-wider text-zinc-500 uppercase">Parent technique</div>
                <div className="font-mono text-lg font-semibold text-white">{t.parent}</div>
                <div className="text-sm font-medium text-zinc-200">{parent?.name ?? names.technique.get(t.parent ?? '') ?? ''}</div>
                {parent?.summary && <p className="mt-1 line-clamp-2 text-xs text-zinc-500">{cleanText(parent.summary)}</p>}
              </div>
            </div>
            <div className="mt-3"><ActionLink to={`${base}/techniques/${t.parent}`}>View parent</ActionLink></div>
          </div>
        ) : (
          <div className="grid grid-cols-2 gap-3">
            <StatCard icon={ListTree} tone="sky" value={subs.length} label="Sub-techniques" />
            <StatCard icon={ENTITY.group.icon} tone="violet" value={groups.length} label="Groups" />
            <StatCard icon={ENTITY.software.icon} tone="emerald" value={software.length} label="Software" />
            <StatCard icon={ENTITY.mitigation.icon} tone="amber" value={mits.length} label="Mitigations" />
          </div>
        )}
      >
        <PlatformChips platforms={t.platforms} />
      </DetailHero>

      <SectionTabs tabs={tabs} active={tab} onChange={setTab} />

      {tab === 'overview' && (
        <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_24rem]">
          <div className="min-w-0 space-y-5">
            <Panel title="Description" icon={Info}><Prose text={t.description} /></Panel>
            {t.detection && <Panel title="Detection guidance" icon={Radar}><Prose text={t.detection} /></Panel>}
            <Panel title="Mitigations" icon={ShieldCheck} action={mits.length > 4 ? <ActionLink onClick={() => setTab('mitigations')}>View all {mits.length}</ActionLink> : undefined}>
              {mits.length === 0 ? <p className="text-sm text-zinc-500">No ATT&CK mitigations — this technique is hard to prevent with configuration alone; focus on detection.</p> : (
                <ul className="space-y-2.5">
                  {mits.slice(0, 4).map((x) => (
                    <li key={x.id} className="flex gap-3 text-sm">
                      <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                      <span className="min-w-0"><Link to={`${base}/mitigations/${x.id}`} className="font-medium text-zinc-100 hover:text-sky-200">{x.name}</Link> <span className="font-mono text-xs text-zinc-500">{x.id}</span>
                        {x.description && <span className="line-clamp-2 text-zinc-400">{cleanText(x.description)}</span>}</span>
                    </li>
                  ))}
                </ul>
              )}
            </Panel>
            {(t.data_sources?.length ?? 0) > 0 && (
              <Panel title="Data sources" icon={ENTITY.datasource.icon}>
                <div className="flex flex-wrap gap-1.5">{t.data_sources!.map((d) => <Chip key={d}>{d}</Chip>)}</div>
              </Panel>
            )}
          </div>
          <div className="space-y-5">
            {!t.is_sub && (
              <Panel title="Associated Sub-techniques" icon={ListTree} action={subs.length > 6 ? <ActionLink onClick={() => setTab('subs')}>View all</ActionLink> : undefined}>
                <LinkRows icon={ENTITY.technique.icon} tone="sky" items={subs.map((s) => ({ to: `${base}/techniques/${s.id}`, id: s.id, name: s.name }))} empty="No sub-techniques." />
              </Panel>
            )}
            <Panel title="Associated Groups" icon={ENTITY.group.icon} action={groups.length > 6 ? <ActionLink onClick={() => setTab('groups')}>View all</ActionLink> : undefined}>
              <LinkRows icon={ENTITY.group.icon} tone="violet" items={groupItems} empty="No groups attributed." />
            </Panel>
            <Panel title="Associated Software" icon={ENTITY.software.icon} action={software.length > 6 ? <ActionLink onClick={() => setTab('software')}>View all</ActionLink> : undefined}>
              <LinkRows icon={ENTITY.software.icon} tone="emerald" items={swItems} empty="No software recorded." />
            </Panel>
            <Panel title="External References" icon={Link2}>
              {t.url ? <ExtLink href={t.url}>MITRE ATT&CK — {t.id}</ExtLink> : <p className="text-sm text-zinc-500">No reference URL.</p>}
            </Panel>
          </div>
        </div>
      )}

      {tab === 'subs' && (
        <Panel title={`Sub-techniques (${subs.length})`} flush>
          {subs.length === 0 ? <Empty>This technique has no sub-techniques.</Empty> : (
            <Table columns={[{ label: 'ID' }, { label: 'Name' }, { label: 'Description', className: 'hidden lg:table-cell' }]}>
              {subs.map((s) => (
                <tr key={s.id} className={ROW}>
                  <td className={TD}><IdLink to={`${base}/techniques/${s.id}`}>{s.id}</IdLink></td>
                  <td className={`${TD} text-zinc-200`}>{s.name}</td>
                  <td className={`${TD} hidden max-w-xl lg:table-cell`}><span className="line-clamp-2 text-zinc-400">{cleanText(index.byId.get(s.id)?.summary ?? s.description)}</span></td>
                </tr>
              ))}
            </Table>
          )}
        </Panel>
      )}

      {tab === 'mitigations' && (
        <Panel title={`Mitigations (${mits.length})`} flush>
          {mits.length === 0 ? <Empty>No ATT&CK mitigations map to this technique.</Empty> : (
            <Table columns={[{ label: 'ID' }, { label: 'Mitigation' }, { label: 'How it applies here', className: 'hidden md:table-cell' }]}>
              {mits.map((x) => (
                <tr key={x.id} className={ROW}>
                  <td className={`${TD} align-top`}><IdLink to={`${base}/mitigations/${x.id}`}>{x.id}</IdLink></td>
                  <td className={`${TD} align-top font-medium text-zinc-100`}>{x.name}</td>
                  <td className={`${TD} hidden text-zinc-400 md:table-cell`}>{cleanText(x.description)}</td>
                </tr>
              ))}
            </Table>
          )}
        </Panel>
      )}

      {tab === 'groups' && <RefTable title="Groups using this technique" items={groupItems} empty="No groups attributed." />}
      {tab === 'software' && <RefTable title="Software implementing this technique" items={swItems} empty="No software recorded." />}

      {tab === 'defenses' && (
        <div className="grid gap-5 lg:grid-cols-2">
          <Panel title={`Detection analytics — MITRE CAR (${car.data?.items.length ?? 0})`} icon={Radar}>
            {(car.data?.items.length ?? 0) === 0 ? <p className="text-sm text-zinc-500">No CAR analytics for this technique.</p> : (
              <LinkRows icon={Radar} tone="amber" limit={50} items={car.data!.items.map((a) => ({ to: `/car/${a.id}`, id: a.id, name: a.name }))} />
            )}
          </Panel>
          <Panel title={`D3FEND countermeasures (${d3fend.data?.items.length ?? 0})`} icon={Shield}>
            {(d3fend.data?.items.length ?? 0) === 0 ? <p className="text-sm text-zinc-500">No D3FEND techniques mapped.</p> : (
              <div className="flex flex-wrap gap-1.5">{d3fend.data!.items.map((c) => <Chip key={c.id} tone="emerald" to={`/d3fend/${c.id}`}>{c.name}</Chip>)}</div>
            )}
          </Panel>
          <Panel title={`NIST 800-53 controls (${controls.data?.items.length ?? 0})`} icon={ShieldCheck}>
            {(controls.data?.items.length ?? 0) === 0 ? <p className="text-sm text-zinc-500">No controls mapped.</p> : (
              <div className="flex flex-wrap gap-1.5">{controls.data!.items.map((c) => <Chip key={c.id} to={`/compliance/frameworks/nist-800-53/${encodeURIComponent(c.id)}`}><span className="font-mono text-emerald-300">{c.id}</span> {c.name}</Chip>)}</div>
            )}
          </Panel>
          <Panel title={`Attack patterns — CAPEC (${capec.data?.items.length ?? 0})`} icon={Swords}>
            {(capec.data?.items.length ?? 0) === 0 ? <p className="text-sm text-zinc-500">No CAPEC patterns mapped.</p> : (
              <ul className="space-y-1.5 text-sm">{capec.data!.items.map((p) => (
                <li key={p.id} className="flex flex-wrap items-center gap-2">
                  <IdLink to={`/capec/${p.id}`}>{p.id}</IdLink><span className="text-zinc-300">{p.name}</span>
                  {p.severity && <Chip tone={capecSeverityTone(p.severity)}>{p.severity}</Chip>}
                </li>
              ))}</ul>
            )}
          </Panel>
        </div>
      )}

      {tab === 'cves' && (
        <Panel title={`Tracked CVEs mapped to this technique (${cves.length})`} icon={Bug}>
          {cves.length === 0 ? <p className="text-sm text-zinc-500">None of the tracked KEV CVEs map to this technique yet.</p> : (
            <div className="flex flex-wrap gap-1.5">{cves.map((c) => <Link key={c} to={`/cves/${c}`} className="rounded-md bg-zinc-800 px-2 py-1 font-mono text-xs text-sky-300 ring-1 ring-zinc-700/60 hover:bg-zinc-700">{c}</Link>)}</div>
          )}
        </Panel>
      )}
    </AttackShell>
  )
}

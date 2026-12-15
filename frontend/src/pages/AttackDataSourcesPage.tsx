import { useQuery } from '@tanstack/react-query'
import { Info, Link2, Monitor } from 'lucide-react'
import { useMemo, useState } from 'react'
import { Link, useParams } from 'react-router'
import { api } from '../api/client'
import {
  AboutCard, ActionLink, AttackShell, DetailHero, Empty, ErrorPanel, ExtLink, FilterSelect, IdLink, Loading, Pager, Panel,
  PlatformChips, PlatformIcons, Prose, ROW, SideCard, StatCard, TD, Table, Toolbar, usePaged, ViewDetails,
} from '../components/AttackKit'
import { cleanText, ENTITY, useAttackDomain } from '../lib/attack'

// AttackDataSourcesPage lists the ATT&CK data sources (/attack/datasources) —
// the telemetry categories used to detect techniques; AttackDataSourcePage is
// one source's detail.

function useDataSources() {
  const { domain } = useAttackDomain()
  return useQuery({ queryKey: ['attack-datasources', domain], queryFn: () => api.attackDataSources(domain) })
}

export function AttackDataSourcesPage() {
  const { base } = useAttackDomain()
  const list = useDataSources()
  const [q, setQ] = useState('')
  const [platform, setPlatform] = useState('')

  const items = list.data?.items ?? []
  const platforms = useMemo(() => [...new Set(items.flatMap((d) => d.platforms ?? []))].sort(), [items])
  const rows = useMemo(() => {
    const s = q.trim().toLowerCase()
    return items.filter((d) => (!s || d.name.toLowerCase().includes(s) || d.id.toLowerCase().includes(s) || (d.description ?? '').toLowerCase().includes(s))
      && (!platform || d.platforms?.includes(platform)))
  }, [items, q, platform])
  const p = usePaged(rows, 25)

  return (
    <AttackShell title="MITRE ATT&CK — Data Sources" subtitle="The telemetry an organisation can collect to gain visibility into ATT&CK techniques." url="https://attack.mitre.org/datasources/" crumbs={[{ label: 'Data Sources' }]}>
      <Toolbar query={q} onQuery={(v) => { setQ(v); p.setPage(1) }} placeholder="Search data sources…" onClear={() => { setQ(''); setPlatform('') }} canClear={!!q || !!platform}>
        <FilterSelect label="Platform" value={platform} onChange={(v) => { setPlatform(v); p.setPage(1) }} options={platforms.map((x) => ({ value: x, label: x }))} />
      </Toolbar>

      <div className="grid gap-3 lg:grid-cols-[1fr_1fr_2fr]">
        <StatCard icon={ENTITY.datasource.icon} tone="cyan" value={list.data ? items.length : '—'} label="Total data sources" />
        <StatCard icon={Monitor} tone="sky" value={platforms.length || '—'} label="Platforms covered" />
        <AboutCard title="About Data Sources" href="https://attack.mitre.org/datasources/">Each data source groups related data components — the specific events (process creation, file modification…) a sensor records.</AboutCard>
      </div>

      <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
        {list.isPending ? <div className="p-5"><Loading /></div> : list.isError ? <div className="p-5"><ErrorPanel error={list.error} /></div> : rows.length === 0 ? <Empty>No data sources match.</Empty> : (
          <Table columns={[{ label: 'Data source ID' }, { label: 'Data source name' }, { label: 'Platforms', className: 'hidden md:table-cell' }, { label: 'Description', className: 'hidden lg:table-cell' }, { label: '', className: 'hidden sm:table-cell' }]}>
            {p.slice.map((d) => (
              <tr key={d.id} className={ROW}>
                <td className={TD}><IdLink to={`${base}/datasources/${d.id}`}>{d.id}</IdLink></td>
                <td className={TD}><Link to={`${base}/datasources/${d.id}`} className="font-medium whitespace-nowrap text-zinc-100 hover:text-sky-200">{d.name}</Link></td>
                <td className={`${TD} hidden md:table-cell`}><PlatformIcons platforms={d.platforms} max={5} /></td>
                <td className={`${TD} hidden max-w-xl lg:table-cell`}><span className="line-clamp-2 text-zinc-400">{cleanText(d.description)}</span></td>
                <td className={`${TD} hidden text-right sm:table-cell`}><ViewDetails to={`${base}/datasources/${d.id}`} /></td>
              </tr>
            ))}
          </Table>
        )}
        <Pager {...p} noun="data sources" />
      </section>
    </AttackShell>
  )
}

export function AttackDataSourcePage() {
  const { base } = useAttackDomain()
  const { id = '' } = useParams()
  const list = useDataSources()
  const d = list.data?.items.find((x) => x.id === id)
  const crumbs = [{ label: 'Data Sources', to: `${base}/datasources` }, { label: d?.name ?? id }]

  if (list.isPending) return <AttackShell title="MITRE ATT&CK — Data Source Detail" crumbs={crumbs}><Loading /></AttackShell>
  if (list.isError) return <AttackShell title="MITRE ATT&CK — Data Source Detail" crumbs={crumbs}><ErrorPanel error={list.error} /></AttackShell>
  if (!d) return <AttackShell title="MITRE ATT&CK — Data Source Detail" crumbs={crumbs}><Empty>Unknown data source.</Empty></AttackShell>

  return (
    <AttackShell title="MITRE ATT&CK — Data Source Detail" subtitle={`Detailed information about the ${d.name} data source (${d.id}).`} url={d.url} crumbs={crumbs}>
      <DetailHero
        icon={ENTITY.datasource.icon}
        tone="cyan"
        title={<>{d.name} <span className="text-zinc-500">–</span> {d.id}</>}
        description={d.description}
        side={
          <SideCard title="Data Source" action={d.url ? <ActionLink href={d.url}>View in ATT&CK</ActionLink> : undefined}>
            <div className="text-3xl font-bold tracking-tight text-sky-400">{d.name}</div>
            <div className="text-sm text-zinc-400">{d.platforms?.length ?? 0} platforms</div>
          </SideCard>
        }
      >
        <PlatformChips platforms={d.platforms} />
      </DetailHero>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_24rem]">
        <div className="min-w-0 space-y-5">
          <Panel title="Overview" icon={Info}><Prose text={d.description} /></Panel>
          <Panel title="Detection in practice" icon={ENTITY.technique.icon}>
            <p className="text-sm text-zinc-400">Browse the techniques this telemetry helps detect on MITRE's page for {d.name}, which lists its data components and the detections built on them.</p>
            {d.url && <div className="mt-3"><ActionLink href={d.url}>Data components on attack.mitre.org</ActionLink></div>}
          </Panel>
        </div>
        <div className="space-y-5">
          <Panel title="Relevant Platforms" icon={Monitor}>
            {d.platforms?.length ? <PlatformChips platforms={d.platforms} /> : <p className="text-sm text-zinc-500">No platforms listed.</p>}
          </Panel>
          <Panel title="External References" icon={Link2}>
            {d.url ? <ExtLink href={d.url}>MITRE ATT&CK — {d.name} ({d.id})</ExtLink> : <p className="text-sm text-zinc-500">No reference URL.</p>}
          </Panel>
        </div>
      </div>
    </AttackShell>
  )
}

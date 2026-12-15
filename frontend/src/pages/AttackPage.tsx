import { useQuery } from '@tanstack/react-query'
import { ArrowRight, CheckCircle2, Info, TrendingUp } from 'lucide-react'
import { useMemo } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import { ActionLink, AttackShell, CountBadge, ErrorPanel, FactList, IconTile, IdLink, Loading, Panel, PlatformIcons, ROW, StatCard, TacticPill, TD, Table } from '../components/AttackKit'
import { ENTITY, tacticMeta, useTechniqueIndex, useAttackDomain } from '../lib/attack'

// AttackPage is one ATT&CK matrix's overview (/attack, /attack/ics, /attack/mobile): headline counts, what
// the framework is, the tactic stages, and the techniques most groups rely on.

export function AttackPage() {
  const { base, domain, label, blurb, url } = useAttackDomain()
  const matrix = useQuery({ queryKey: ['attack-matrix', domain], queryFn: () => api.attackMatrix(domain) })
  const techniques = useTechniqueIndex()
  const groups = useQuery({ queryKey: ['attack-groups-list', domain], queryFn: () => api.attackGroups(domain) })
  const software = useQuery({ queryKey: ['attack-software-list', domain], queryFn: () => api.attackSoftwareList(domain) })
  const mitigations = useQuery({ queryKey: ['attack-list', domain, 'mitigations'], queryFn: () => api.attackMitigations(domain) })
  const campaigns = useQuery({ queryKey: ['attack-list', domain, 'campaigns'], queryFn: () => api.attackCampaigns(domain) })
  const datasources = useQuery({ queryKey: ['attack-datasources', domain], queryFn: () => api.attackDataSources(domain) })

  const perTactic = useMemo(() => {
    const m = new Map<string, number>()
    for (const t of matrix.data?.techniques ?? []) if (!t.is_sub) for (const s of t.tactics) m.set(s, (m.get(s) ?? 0) + 1)
    return m
  }, [matrix.data])

  const { tops, subs, topUsed } = useMemo(() => {
    const rows = techniques.data?.items ?? []
    const tops = rows.filter((t) => !t.is_sub)
    const topUsed = [...tops].sort((a, b) => b.group_count - a.group_count || a.id.localeCompare(b.id)).slice(0, 6)
    return { tops, subs: rows.length - tops.length, topUsed }
  }, [techniques.data])

  const n = (x?: { items: unknown[] }) => (x ? x.items.length.toLocaleString() : '—')

  return (
    <AttackShell title={`MITRE ATT&CK ${label}`} subtitle={`Adversary tactics, techniques and procedures observed against ${blurb.charAt(0).toLowerCase()}${blurb.slice(1)}`} url={url}>
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-5">
        <StatCard icon={ENTITY.tactic.icon} tone="red" value={matrix.data?.tactics.length ?? '—'} label="Tactics" to={`${base}/tactics`} />
        <StatCard icon={ENTITY.technique.icon} tone="sky" value={tops.length ? tops.length.toLocaleString() : '—'} label="Techniques" to={`${base}/techniques`} />
        <StatCard icon={ENTITY.group.icon} tone="violet" value={n(groups.data)} label="Groups" to={`${base}/groups`} />
        <StatCard icon={ENTITY.software.icon} tone="emerald" value={n(software.data)} label="Software" to={`${base}/software`} />
        <StatCard icon={ENTITY.mitigation.icon} tone="amber" value={n(mitigations.data)} label="Mitigations" to={`${base}/mitigations`} />
      </div>

      <section className="grid overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40 lg:grid-cols-[minmax(0,1fr)_20rem]">
        <div className="p-5">
          <div className="flex items-center gap-2.5">
            <span className="h-4 w-1 rounded-full bg-sky-500" />
            <h2 className="text-[15px] font-semibold text-zinc-100">ATT&CK Framework Overview</h2>
          </div>
          <div className="mt-4 flex flex-col gap-5 sm:flex-row sm:items-center">
            <div className="flex shrink-0 flex-col items-start rounded-xl bg-gradient-to-br from-red-950/50 to-zinc-950 px-6 py-5 ring-1 ring-red-900/40">
              <span className="text-3xl leading-none font-black tracking-tight text-red-600">MITRE</span>
              <span className="text-3xl leading-tight font-black tracking-tight text-red-600">ATT&CK<sup className="text-xs">®</sup></span>
            </div>
            <div className="space-y-3 text-sm leading-relaxed text-zinc-300">
              <p>MITRE ATT&CK is a globally accessible knowledge base of adversary tactics and techniques based on real-world observations. Defenders use it to understand how adversaries operate, improve detection and response, and share knowledge across the security community.</p>
              <p className="text-zinc-400">It is organised into tactics (the adversary's goal), techniques and sub-techniques (how the goal is achieved), and the groups, software and campaigns observed using them, across Enterprise, ICS and Mobile.</p>
            </div>
          </div>
        </div>
        <div className="border-t border-zinc-800 p-5 lg:border-t-0 lg:border-l">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-zinc-100">Key highlights</h3>
            <ActionLink href="https://attack.mitre.org/resources/">Learn more</ActionLink>
          </div>
          <ul className="mt-3 space-y-2.5 text-sm text-zinc-300">
            {['Real-world adversary behaviour', 'Technique ↔ group, software and mitigation mappings', 'Enterprise, ICS and Mobile coverage', domain === 'enterprise' ? 'Linked here to CVEs, CAPEC, D3FEND and NIST 800-53' : 'Shared groups and software link across matrices'].map((h) => (
              <li key={h} className="flex items-start gap-2.5"><CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" />{h}</li>
            ))}
          </ul>
        </div>
      </section>

      <Panel title="Tactics Overview" action={<ActionLink to={`${base}/tactics`}>View all tactics</ActionLink>}>
        {matrix.isPending ? <Loading /> : matrix.isError ? <ErrorPanel error={matrix.error} /> : (
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-4">
            {matrix.data!.tactics.map((t) => {
              const m = tacticMeta(t.shortname)
              return (
                <Link key={t.id} to={`${base}/tactics/${t.id}`} className="group flex items-start gap-3.5 rounded-xl border border-zinc-800 bg-zinc-950/40 p-4 transition-colors hover:border-zinc-700 hover:bg-zinc-900">
                  <IconTile icon={m.icon} tone={m.tone} />
                  <div className="min-w-0 flex-1">
                    <div className="text-sm leading-snug font-semibold text-zinc-100 group-hover:text-white">{t.name}</div>
                    <div className="text-xs font-medium text-sky-400">{perTactic.get(t.shortname) ?? 0} techniques</div>
                    <div className="mt-1 text-xs text-zinc-500">{m.blurb}</div>
                  </div>
                  <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full border border-zinc-700 text-zinc-400 transition-colors group-hover:border-sky-500/50 group-hover:text-sky-300"><ArrowRight className="h-3.5 w-3.5" /></span>
                </Link>
              )
            })}
          </div>
        )}
      </Panel>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_26rem]">
        <Panel title="Most-used techniques" icon={TrendingUp} flush action={<ActionLink to={`${base}/techniques?sort=groups`}>All techniques</ActionLink>}>
          {techniques.isPending ? <div className="p-5"><Loading /></div> : techniques.isError ? <div className="p-5"><ErrorPanel error={techniques.error} /></div> : (
            <Table columns={[{ label: 'ID' }, { label: 'Name' }, { label: 'Tactic' }, { label: 'Platforms', className: 'hidden md:table-cell' }, { label: 'Used by groups', className: 'text-right' }]}>
              {topUsed.map((t) => (
                <tr key={t.id} className={ROW}>
                  <td className={TD}><IdLink to={`${base}/techniques/${t.id}`}>{t.id}</IdLink></td>
                  <td className={`${TD} text-zinc-200`}>{t.name}</td>
                  <td className={TD}>{t.tactics[0] && <TacticPill shortname={t.tactics[0]} />}</td>
                  <td className={`${TD} hidden md:table-cell`}><PlatformIcons platforms={t.platforms} /></td>
                  <td className={`${TD} text-right`}><CountBadge n={t.group_count} /></td>
                </tr>
              ))}
            </Table>
          )}
        </Panel>

        <Panel title="Framework Information" icon={Info}>
          <FactList rows={[
            ['Matrix', label],
            ['Scope', blurb],
            ['Tactics', matrix.data?.tactics.length ?? '—'],
            ['Techniques', tops.length ? `${tops.length.toLocaleString()} + ${subs.toLocaleString()} sub-techniques` : '—'],
            ['Campaigns', n(campaigns.data)],
            ['Data sources', n(datasources.data)],
            ['Source', <a key="s" href="https://attack.mitre.org/" target="_blank" rel="noreferrer" className="text-sky-400 hover:text-sky-300">attack.mitre.org</a>],
          ]} />
          <p className="mt-4 rounded-lg bg-zinc-800/60 px-3 py-2 text-xs text-zinc-400">Synced from MITRE's STIX bundle with the other knowledge-base sources.</p>
        </Panel>
      </div>
    </AttackShell>
  )
}

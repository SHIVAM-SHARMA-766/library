import { useQuery } from '@tanstack/react-query'
import { BarChart3, ChevronDown, ChevronRight, Grid3x3, Lightbulb, ListTree, Network } from 'lucide-react'
import { useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import { Link, useSearchParams } from 'react-router'
import { api } from '../api/client'
import type { AttackTechniqueRow } from '../api/types'
import {
  ActionLink, AttackShell, CountBadge, Empty, ErrorPanel, FilterSelect, IconTile, IdLink, Loading, Pager, Panel,
  PlatformIcons, ROW, StatCard, TacticPill, TD, Table, Toolbar, usePaged, ViewDetails,
} from '../components/AttackKit'
import { cleanText, ENTITY, tacticLabel, useTechniqueIndex, useAttackDomain } from '../lib/attack'

// AttackTechniquesPage is a matrix's techniques table (<base>/techniques):
// filter by tactic/platform, sort by usage, and a ?view=sub tree of
// sub-techniques grouped under their parent.

type Sort = '' | 'name' | 'groups' | 'software'

export function AttackTechniquesPage() {
  const { base, domain, label } = useAttackDomain()
  const index = useTechniqueIndex()
  const matrix = useQuery({ queryKey: ['attack-matrix', domain], queryFn: () => api.attackMatrix(domain) })
  const [params, setParams] = useSearchParams()
  const view = params.get('view') === 'sub' ? 'sub' : 'all'
  const sort = (params.get('sort') ?? '') as Sort
  const [q, setQ] = useState('')
  const [tactic, setTactic] = useState('')
  const [platform, setPlatform] = useState('')

  const setParam = (k: string, v: string) => setParams((p) => { const n = new URLSearchParams(p); if (v) n.set(k, v); else n.delete(k); return n }, { replace: true })

  const all = index.data?.items ?? []
  const nameById = useMemo(() => new Map(all.map((t) => [t.id, t.name])), [all])
  const platforms = useMemo(() => [...new Set(all.flatMap((t) => t.platforms))].sort(), [all])

  const matches = (t: AttackTechniqueRow) => {
    const s = q.trim().toLowerCase()
    return (!s || t.id.toLowerCase().includes(s) || t.name.toLowerCase().includes(s) || (t.summary ?? '').toLowerCase().includes(s))
      && (!tactic || t.tactics.includes(tactic))
      && (!platform || t.platforms.includes(platform))
  }

  const sorter = (a: AttackTechniqueRow, b: AttackTechniqueRow) =>
    sort === 'name' ? a.name.localeCompare(b.name)
      : sort === 'groups' ? b.group_count - a.group_count || a.id.localeCompare(b.id)
        : sort === 'software' ? b.software_count - a.software_count || a.id.localeCompare(b.id)
          : a.id.localeCompare(b.id)

  const tops = useMemo(() => all.filter((t) => !t.is_sub), [all])
  const subsByParent = useMemo(() => {
    const m = new Map<string, AttackTechniqueRow[]>()
    for (const t of all) if (t.is_sub && t.parent) { if (!m.has(t.parent)) m.set(t.parent, []); m.get(t.parent)!.push(t) }
    return m
  }, [all])

  // eslint-disable-next-line react-hooks/exhaustive-deps
  const flat = useMemo(() => tops.filter(matches).sort(sorter), [tops, q, tactic, platform, sort])
  const tree = useMemo(() => tops
    .filter((p) => subsByParent.has(p.id))
    .map((p) => ({ parent: p, subs: subsByParent.get(p.id)!.filter((s) => matches(s) || matches(p)) }))
    .filter((g) => g.subs.length > 0)
    .sort((a, b) => sorter(a.parent, b.parent)),
  // eslint-disable-next-line react-hooks/exhaustive-deps
  [tops, subsByParent, q, tactic, platform, sort])

  const insights = useMemo(() => {
    const perTactic = new Map<string, number>()
    for (const t of tops) for (const s of t.tactics) perTactic.set(s, (perTactic.get(s) ?? 0) + 1)
    const top = [...perTactic.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6)
    const withMit = tops.filter((t) => t.mitigations.length > 0).length
    const used = tops.filter((t) => t.group_count > 0).length
    const mostUsed = [...tops].sort((a, b) => b.group_count - a.group_count)[0]
    return { top, withMit, used, mostUsed }
  }, [tops])

  const subTotal = all.length - tops.length
  const filtering = !!q || !!tactic || !!platform || !!sort
  const clear = () => { setQ(''); setTactic(''); setPlatform(''); setParam('sort', '') }

  return (
    <AttackShell
      title={view === 'sub' ? 'MITRE ATT&CK — Sub-techniques' : 'MITRE ATT&CK — Techniques'}
      subtitle={view === 'sub' ? 'Sub-techniques give finer-grained descriptions of how adversaries carry out a parent technique.' : `Every ${label} technique, with its tactics, platforms, mitigations and how widely groups and software use it.`}
      url={`https://attack.mitre.org/techniques/${domain}/`}
      crumbs={view === 'sub' ? [{ label: 'Techniques', to: `${base}/techniques` }, { label: 'Sub-techniques' }] : [{ label: 'Techniques' }]}
    >
      <Toolbar query={q} onQuery={setQ} placeholder="Search by technique name, ID or description…" onClear={clear} canClear={filtering}>
        <FilterSelect label="Tactic" value={tactic} onChange={setTactic} options={(matrix.data?.tactics ?? []).map((t) => ({ value: t.shortname, label: t.name }))} />
        <FilterSelect label="Platform" value={platform} onChange={setPlatform} options={platforms.map((p) => ({ value: p, label: p }))} />
        <FilterSelect label="Sort" value={sort} onChange={(v) => setParam('sort', v)} options={[{ value: 'name', label: 'Name (A–Z)' }, { value: 'groups', label: 'Most used by groups' }, { value: 'software', label: 'Most used by software' }]} />
        <div className="ml-auto flex rounded-lg border border-zinc-800 bg-zinc-900/70 p-0.5">
          {[{ k: 'all', label: 'Techniques', icon: ENTITY.technique.icon }, { k: 'sub', label: 'Sub-techniques', icon: ListTree }].map(({ k, label, icon: Icon }) => (
            <button key={k} type="button" onClick={() => setParam('view', k === 'sub' ? 'sub' : '')} aria-pressed={view === k} className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 text-sm transition-colors ${view === k ? 'bg-sky-500/15 text-sky-200' : 'text-zinc-400 hover:text-zinc-200'}`}>
              <Icon className="h-4 w-4" />{label}
            </button>
          ))}
        </div>
      </Toolbar>

      <div className="grid gap-3 md:grid-cols-[1fr_1fr_1.4fr]">
        <StatCard icon={ENTITY.technique.icon} tone="sky" value={tops.length ? tops.length.toLocaleString() : '—'} label="Total techniques" />
        <StatCard icon={ListTree} tone="violet" value={subTotal ? subTotal.toLocaleString() : '—'} label={view === 'sub' ? `Sub-techniques under ${subsByParent.size} parents` : 'Sub-techniques'} />
        <div className="flex items-center gap-4 rounded-xl border border-zinc-800 bg-zinc-900/50 px-4 py-4">
          <IconTile icon={Grid3x3} tone="indigo" />
          <div className="min-w-0 flex-1">
            <div className="font-semibold text-zinc-100">MITRE ATT&CK {label}</div>
            <div className="text-sm text-zinc-400">{matrix.data?.tactics.length ?? '—'} tactics · synced from MITRE STIX</div>
          </div>
          <ActionLink to={`${base}/tactics?view=matrix`}>View matrix</ActionLink>
        </div>
      </div>

      {index.isPending ? <Loading /> : index.isError ? <ErrorPanel error={index.error} /> : view === 'all'
        ? <FlatTable rows={flat} subsByParent={subsByParent} />
        : <TreeTable groups={tree} expandAll={filtering} nameById={nameById} />}

      {view === 'all' && !index.isPending && tops.length > 0 && (
        <div className="grid gap-5 lg:grid-cols-2">
          <Panel title="Coverage insights" icon={Lightbulb}>
            <ul className="space-y-3 text-sm text-zinc-300">
              <Insight><b className="text-white">{Math.round((insights.withMit / tops.length) * 100)}%</b> of techniques have at least one ATT&CK mitigation; {tops.length - insights.withMit} have none.</Insight>
              <Insight><b className="text-white">{Math.round((insights.used / tops.length) * 100)}%</b> of techniques are attributed to at least one threat group.</Insight>
              {insights.mostUsed && <Insight><Link to={`${base}/techniques/${insights.mostUsed.id}`} className="font-medium text-sky-300 hover:text-sky-200">{insights.mostUsed.name} ({insights.mostUsed.id})</Link> is the most widely used — by {insights.mostUsed.group_count} groups.</Insight>}
            </ul>
          </Panel>
          <Panel title="Top tactics by technique count" icon={BarChart3}>
            <TacticBars rows={insights.top} />
          </Panel>
        </div>
      )}
    </AttackShell>
  )
}

function Insight({ children }: { children: ReactNode }) {
  return <li className="flex gap-2.5"><span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-sky-400" /><span>{children}</span></li>
}

// Single-series horizontal bars: one hue, value labels in text ink.
function TacticBars({ rows }: { rows: [string, number][] }) {
  const max = Math.max(1, ...rows.map((r) => r[1]))
  return (
    <ul className="space-y-2.5">
      {rows.map(([s, n]) => (
        <li key={s} className="grid grid-cols-[9rem_1fr_2.5rem] items-center gap-3 text-sm" title={`${tacticLabel(s)}: ${n} techniques`}>
          <span className="truncate text-zinc-300">{tacticLabel(s)}</span>
          <span className="h-2.5 overflow-hidden rounded-full bg-zinc-800/80">
            <span className="block h-full rounded-full bg-sky-500" style={{ width: `${(n / max) * 100}%` }} />
          </span>
          <span className="text-right text-zinc-300 tabular-nums">{n}</span>
        </li>
      ))}
    </ul>
  )
}

function MitIds({ ids }: { ids: string[] }) {
  const { base } = useAttackDomain()
  if (ids.length === 0) return <span className="text-zinc-600">—</span>
  return (
    <span className="inline-flex items-center gap-1 whitespace-nowrap rounded-full bg-sky-500/10 px-2.5 py-0.5 font-mono text-xs ring-1 ring-sky-500/25">
      {ids.slice(0, 2).map((m, i) => <Link key={m} to={`${base}/mitigations/${m}`} className={i === 0 ? 'text-sky-200 hover:text-white' : 'text-sky-400 hover:text-white'}>{m}{i < Math.min(ids.length, 2) - 1 ? ',' : ''}</Link>)}
      {ids.length > 2 && <span className="text-sky-500">+{ids.length - 2}</span>}
    </span>
  )
}

function Tactics({ list }: { list: string[] }) {
  return (
    <span className="flex flex-wrap gap-1">
      {list.slice(0, 2).map((s) => <TacticPill key={s} shortname={s} />)}
      {list.length > 2 && <span className="text-xs text-zinc-500">+{list.length - 2}</span>}
    </span>
  )
}

function FlatTable({ rows, subsByParent }: { rows: AttackTechniqueRow[]; subsByParent: Map<string, AttackTechniqueRow[]> }) {
  const { base } = useAttackDomain()
  const p = usePaged(rows, 25)
  return (
    <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
      {rows.length === 0 ? <Empty>No techniques match these filters.</Empty> : (
        <Table columns={[{ label: 'Technique ID' }, { label: 'Technique name' }, { label: 'Tactic' }, { label: 'Platforms', className: 'hidden md:table-cell' }, { label: 'Mitigations', className: 'hidden lg:table-cell' }, { label: 'Groups', className: 'text-center' }, { label: 'Software', className: 'hidden sm:table-cell text-center' }, { label: '', className: 'hidden xl:table-cell' }]}>
          {p.slice.map((t) => {
            const subs = subsByParent.get(t.id)?.length ?? 0
            return (
              <tr key={t.id} className={ROW}>
                <td className={TD}><IdLink to={`${base}/techniques/${t.id}`}>{t.id}</IdLink></td>
                <td className={TD}>
                  <Link to={`${base}/techniques/${t.id}`} className="text-zinc-100 hover:text-sky-200">{t.name}</Link>
                  {subs > 0 && <span className="ml-2 text-xs text-zinc-500">{subs} sub</span>}
                </td>
                <td className={TD}><Tactics list={t.tactics} /></td>
                <td className={`${TD} hidden md:table-cell`}><PlatformIcons platforms={t.platforms} /></td>
                <td className={`${TD} hidden lg:table-cell`}><MitIds ids={t.mitigations} /></td>
                <td className={`${TD} text-center`}><CountBadge n={t.group_count} /></td>
                <td className={`${TD} hidden text-center sm:table-cell`}><CountBadge n={t.software_count} /></td>
                <td className={`${TD} hidden text-right xl:table-cell`}><ViewDetails to={`${base}/techniques/${t.id}`} /></td>
              </tr>
            )
          })}
        </Table>
      )}
      <Pager {...p} noun="techniques" />
    </section>
  )
}

function TreeTable({ groups, expandAll, nameById }: { groups: { parent: AttackTechniqueRow; subs: AttackTechniqueRow[] }[]; expandAll: boolean; nameById: Map<string, string> }) {
  const { base } = useAttackDomain()
  const p = usePaged(groups, 10)
  const [open, setOpen] = useState<Set<string>>(new Set())
  const toggle = (id: string) => setOpen((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n })
  const subCount = groups.reduce((a, g) => a + g.subs.length, 0)

  return (
    <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
      {groups.length === 0 ? <Empty>No sub-techniques match these filters.</Empty> : (
        <>
          <div className="flex items-center gap-2 border-b border-zinc-800/70 px-4 py-2.5 text-xs text-zinc-500">
            <Network className="h-3.5 w-3.5" />{subCount} sub-techniques under {groups.length} parent techniques
            <button type="button" onClick={() => setOpen(new Set(p.slice.map((g) => g.parent.id)))} className="ml-auto text-sky-400 hover:text-sky-300">Expand page</button>
            <button type="button" onClick={() => setOpen(new Set())} className="text-sky-400 hover:text-sky-300">Collapse</button>
          </div>
          <Table columns={[{ label: 'Sub-technique ID' }, { label: 'Name' }, { label: 'Parent', className: 'hidden md:table-cell' }, { label: 'Tactic' }, { label: 'Platforms', className: 'hidden md:table-cell' }, { label: 'Description', className: 'hidden xl:table-cell' }, { label: '', className: 'hidden lg:table-cell' }]}>
            {p.slice.map(({ parent, subs }) => {
              const isOpen = expandAll || open.has(parent.id)
              const Chevron = isOpen ? ChevronDown : ChevronRight
              return [
                <tr key={parent.id} className="bg-sky-500/[0.05] transition-colors hover:bg-sky-500/[0.08]">
                  <td className={TD}>
                    <button type="button" onClick={() => toggle(parent.id)} aria-expanded={isOpen} className="flex items-center gap-2">
                      <Chevron className="h-4 w-4 text-sky-400" />
                      <span className="font-mono text-sm font-medium text-sky-400">{parent.id}</span>
                    </button>
                  </td>
                  <td className={TD}><Link to={`${base}/techniques/${parent.id}`} className="font-semibold text-zinc-100 hover:text-sky-200">{parent.name}</Link> <span className="ml-1 text-xs text-zinc-500">{subs.length}</span></td>
                  <td className={`${TD} hidden md:table-cell`} />
                  <td className={TD}><Tactics list={parent.tactics} /></td>
                  <td className={`${TD} hidden md:table-cell`}><PlatformIcons platforms={parent.platforms} /></td>
                  <td className={`${TD} hidden max-w-sm xl:table-cell`}><span className="line-clamp-1 text-zinc-400">{cleanText(parent.summary)}</span></td>
                  <td className={`${TD} hidden lg:table-cell`} />
                </tr>,
                ...(isOpen ? subs.map((s, i) => (
                  <tr key={s.id} className={ROW}>
                    <td className={TD}>
                      <span className="flex items-center gap-2 pl-2">
                        <span className="text-zinc-700">{i === subs.length - 1 ? '└─' : '├─'}</span>
                        <IdLink to={`${base}/techniques/${s.id}`}>{s.id}</IdLink>
                      </span>
                    </td>
                    <td className={`${TD} text-zinc-200`}>{s.name}</td>
                    <td className={`${TD} hidden md:table-cell`}><Link to={`${base}/techniques/${parent.id}`} title={nameById.get(parent.id)} className="font-mono text-sm text-sky-400 hover:text-sky-300">{parent.id}</Link></td>
                    <td className={TD}><Tactics list={s.tactics} /></td>
                    <td className={`${TD} hidden md:table-cell`}><PlatformIcons platforms={s.platforms} /></td>
                    <td className={`${TD} hidden max-w-sm xl:table-cell`}><span className="line-clamp-1 text-zinc-400">{cleanText(s.summary)}</span></td>
                    <td className={`${TD} hidden text-right lg:table-cell`}><ViewDetails to={`${base}/techniques/${s.id}`} /></td>
                  </tr>
                )) : []),
              ]
            })}
          </Table>
        </>
      )}
      <Pager {...p} noun="parent techniques" />
    </section>
  )
}

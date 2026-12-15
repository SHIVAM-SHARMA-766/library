import { BarChart3, CheckCircle2, FolderTree, Grid3x3, Layers, ShieldCheck, TrendingUp } from 'lucide-react'
import { useMemo } from 'react'
import { Link } from 'react-router'
import type { D3fendTechnique } from '../api/types'
import { ActionLink, BarList, Chip, CountBadge, ErrorPanel, IconTile, IdLink, Loading, Panel, ROW, StatCard, TD, Table } from '../components/AttackKit'
import { D3fendShell } from '../components/KbShells'
import { TONE } from '../lib/attack'
import { D3FEND_TACTICS, d3fendTactic, useD3fendIndex } from '../lib/mitrekb'

// D3fendPage is the D3FEND overview (/d3fend): the seven defensive tactics, the
// full countermeasure matrix, and the countermeasures that counter the most
// ATT&CK techniques.

export function D3fendPage() {
  const index = useD3fendIndex()
  const items = useMemo(() => index.data?.items ?? [], [index.data])

  const s = useMemo(() => {
    const tree = new Map<string, { branch: D3fendTechnique; kids: D3fendTechnique[] }[]>()
    const kidsOf = new Map<string, D3fendTechnique[]>()
    for (const t of items) {
      if (!t.parent) continue
      if (!kidsOf.has(t.parent)) kidsOf.set(t.parent, [])
      kidsOf.get(t.parent)!.push(t)
    }
    for (const tac of D3FEND_TACTICS) {
      tree.set(tac.key, items.filter((t) => t.is_branch && t.tactic === tac.key).map((b) => ({ branch: b, kids: kidsOf.get(b.id) ?? [] })))
    }
    const techs = items.filter((t) => !t.is_branch)
    return {
      tree,
      techs,
      perTactic: new Map(D3FEND_TACTICS.map((t) => [t.key, techs.filter((x) => x.tactic === t.key).length])),
      mappedPerTactic: D3FEND_TACTICS.map((t) => ({ label: t.key, value: techs.filter((x) => x.tactic === t.key && (x.attack_count ?? 0) > 0).length, tone: t.tone, icon: t.icon, to: `/d3fend/techniques?tactic=${t.key}&mapped=1` })),
      mapped: techs.filter((t) => (t.attack_count ?? 0) > 0).length,
      branches: items.filter((t) => t.is_branch).length,
      top: [...techs].sort((a, b) => (b.attack_count ?? 0) - (a.attack_count ?? 0)).slice(0, 8),
    }
  }, [items])

  const n = (v: number) => (index.data ? v.toLocaleString() : '—')

  return (
    <D3fendShell title="MITRE D3FEND — Defensive Countermeasures" subtitle="A knowledge graph of cybersecurity countermeasures — the defender's counterpart to ATT&CK.">
      <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        <StatCard icon={Layers} tone="sky" value={7} label="Defensive tactics" />
        <StatCard icon={ShieldCheck} tone="emerald" value={n(s.techs.length)} label="Countermeasures" to="/d3fend/techniques" />
        <StatCard icon={FolderTree} tone="violet" value={n(s.branches)} label="Technique categories" />
        <StatCard icon={Grid3x3} tone="red" value={n(s.mapped)} label="Mapped to ATT&CK" to="/d3fend/techniques?mapped=1" />
      </div>

      <section className="grid overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40 lg:grid-cols-[minmax(0,1fr)_20rem]">
        <div className="p-5">
          <div className="flex items-center gap-2.5">
            <span className="h-4 w-1 rounded-full bg-sky-500" />
            <h2 className="text-[15px] font-semibold text-zinc-100">D3FEND Overview</h2>
          </div>
          <div className="mt-4 flex flex-col gap-5 sm:flex-row sm:items-center">
            <div className="flex shrink-0 flex-col items-start rounded-xl bg-gradient-to-br from-red-950/50 to-zinc-950 px-6 py-5 ring-1 ring-red-900/40">
              <span className="text-3xl leading-none font-black tracking-tight text-red-600">MITRE</span>
              <span className="text-3xl leading-tight font-black tracking-tight text-red-600">D3FEND<sup className="text-xs">™</sup></span>
            </div>
            <div className="space-y-3 text-sm leading-relaxed text-zinc-300">
              <p>D3FEND catalogues what defenders do. Where ATT&CK describes adversary behaviour, D3FEND describes the countermeasures — from modelling the environment, through hardening and detection, to isolating, deceiving, evicting and restoring.</p>
              <p className="text-zinc-400">Each countermeasure is linked to the ATT&CK techniques it counters, so you can go from an adversary technique straight to the defences that address it.</p>
            </div>
          </div>
        </div>
        <div className="border-t border-zinc-800 p-5 lg:border-t-0 lg:border-l">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-zinc-100">Key highlights</h3>
            <ActionLink href="https://d3fend.mitre.org/about/">Learn more</ActionLink>
          </div>
          <ul className="mt-3 space-y-2.5 text-sm text-zinc-300">
            {['Seven defensive tactics', 'Precise definitions for each countermeasure', 'Countermeasure ↔ ATT&CK technique mappings', 'Shown on every ATT&CK technique page here'].map((h) => (
              <li key={h} className="flex items-start gap-2.5"><CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" />{h}</li>
            ))}
          </ul>
        </div>
      </section>

      <Panel title="Defensive Tactics" icon={Layers} action={<ActionLink to="/d3fend/techniques">All countermeasures</ActionLink>}>
        {index.isPending ? <Loading /> : index.isError ? <ErrorPanel error={index.error} /> : (
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {D3FEND_TACTICS.map((t) => (
              <Link key={t.key} to={`/d3fend/techniques?tactic=${t.key}`} className="group relative flex items-start gap-3.5 overflow-hidden rounded-xl border border-zinc-800 bg-zinc-950/40 p-4 pl-5 transition-colors hover:border-zinc-700 hover:bg-zinc-900">
                <span className={`absolute inset-y-0 left-0 w-1 ${TONE[t.tone].bar}`} />
                <IconTile icon={t.icon} tone={t.tone} />
                <div className="min-w-0 flex-1">
                  <div className="text-sm font-semibold text-zinc-100 group-hover:text-white">{t.key}</div>
                  <div className="text-xs font-medium text-sky-400">{s.perTactic.get(t.key) ?? 0} countermeasures</div>
                  <div className="mt-1 text-xs text-zinc-500">{t.blurb}</div>
                </div>
              </Link>
            ))}
          </div>
        )}
      </Panel>

      <Panel title="D3FEND Matrix" icon={Grid3x3} flush>
        {index.isPending ? <div className="p-5"><Loading /></div> : (
          <div className="overflow-x-auto p-3">
            <div className="flex gap-2" style={{ minWidth: 'max-content' }}>
              {D3FEND_TACTICS.map((tac) => {
                const Icon = tac.icon
                return (
                  <div key={tac.key} className="w-56 shrink-0">
                    <div className="relative mb-2 overflow-hidden rounded-lg bg-zinc-900 px-3 py-2 ring-1 ring-zinc-800">
                      <span className={`absolute inset-x-0 top-0 h-0.5 ${TONE[tac.tone].bar}`} />
                      <div className="flex items-center gap-1.5"><Icon className={`h-3.5 w-3.5 ${TONE[tac.tone].text}`} /><span className="text-xs font-semibold text-zinc-100">{tac.key}</span></div>
                      <div className="text-[11px] text-zinc-500">{s.perTactic.get(tac.key) ?? 0} countermeasures</div>
                    </div>
                    <div className="max-h-[36rem] space-y-2.5 overflow-y-auto pr-0.5">
                      {(s.tree.get(tac.key) ?? []).map(({ branch, kids }) => (
                        <div key={branch.id}>
                          <Link to={`/d3fend/${branch.id}`} className={`block px-1 pb-1 text-[11px] font-semibold tracking-wide uppercase hover:text-white ${TONE[tac.tone].text}`}>{branch.name}</Link>
                          <div className="space-y-1">
                            {kids.map((k) => (
                              <Link key={k.id} to={`/d3fend/${k.id}`} title={`${k.id} ${k.name}`} className="flex items-center justify-between gap-2 rounded-md bg-zinc-900/60 px-2 py-1.5 text-xs leading-snug text-zinc-300 ring-1 ring-zinc-800/60 transition-colors hover:bg-zinc-800 hover:text-sky-200">
                                <span className="min-w-0">{k.name}</span>
                                {(k.attack_count ?? 0) > 0 && <span className="shrink-0 rounded bg-red-500/10 px-1 text-[10px] text-red-300 tabular-nums" title={`Counters ${k.attack_count} ATT&CK techniques`}>{k.attack_count}</span>}
                              </Link>
                            ))}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )
              })}
            </div>
            <p className="mt-3 px-1 text-xs text-zinc-500"><span className="rounded bg-red-500/10 px-1 text-red-300">n</span> = ATT&CK techniques the countermeasure counters.</p>
          </div>
        )}
      </Panel>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_26rem]">
        <Panel title="Countermeasures covering most ATT&CK techniques" icon={TrendingUp} flush action={<ActionLink to="/d3fend/techniques?sort=attack">View all</ActionLink>}>
          {index.isPending ? <div className="p-5"><Loading /></div> : (
            <Table columns={[{ label: 'ID' }, { label: 'Countermeasure' }, { label: 'Tactic', className: 'hidden md:table-cell' }, { label: 'Counters', className: 'text-center' }]}>
              {s.top.map((t) => (
                <tr key={t.id} className={ROW}>
                  <td className={TD}><IdLink to={`/d3fend/${t.id}`}>{t.id}</IdLink></td>
                  <td className={TD}><Link to={`/d3fend/${t.id}`} className="text-zinc-200 hover:text-sky-200">{t.name}</Link></td>
                  <td className={`${TD} hidden md:table-cell`}><Chip tone={d3fendTactic(t.tactic).tone}>{t.tactic}</Chip></td>
                  <td className={`${TD} text-center`}><CountBadge n={t.attack_count ?? 0} suffix="techniques" /></td>
                </tr>
              ))}
            </Table>
          )}
        </Panel>
        <Panel title="ATT&CK-mapped countermeasures by tactic" icon={BarChart3}>
          <p className="mb-3 text-xs text-zinc-500">Countermeasures in each tactic that D3FEND links to at least one ATT&CK technique.</p>
          <BarList rows={s.mappedPerTactic} labelWidth="6.5rem" />
        </Panel>
      </div>
    </D3fendShell>
  )
}

import { useQuery } from '@tanstack/react-query'
import { Bug, Eye, Flame, Grid3x3, Info, Link2, ListChecks, ListOrdered, ShieldCheck, Swords } from 'lucide-react'
import type { ReactNode } from 'react'
import { Link, useParams } from 'react-router'
import { api } from '../api/client'
import { ActionLink, Chip, CountBadge, DetailHero, Empty, ErrorPanel, ExtLink, FactList, IdLink, LinkRows, Loading, Panel, ROW, SectionTabs, SideCard, TacticPill, TD, Table, useTab } from '../components/AttackKit'
import type { SectionTab } from '../components/AttackKit'
import { CapecShell } from '../components/KbShells'
import { TONE, useTechniqueIndex } from '../lib/attack'
import { abstractionTone, CAPEC_ABSTRACTIONS, severityTone, useCweIndex } from '../lib/mitrekb'

// CapecDetailPage: one CAPEC attack pattern (/capec/:id) — how the attack runs,
// what it needs, how to spot and stop it, and the weaknesses (CWE) and
// techniques (ATT&CK) it connects.

export function CapecDetailPage() {
  const { id = '' } = useParams()
  const q = useQuery({ queryKey: ['capec-detail', id], queryFn: () => api.capecDetail(id) })
  const cwes = useCweIndex()
  const techniques = useTechniqueIndex()

  const c = q.data
  const tabs: SectionTab[] = [
    { key: 'overview', label: 'Overview', icon: Info },
    { key: 'flow', label: 'Execution flow', icon: ListOrdered, count: c?.execution_flow.length ?? 0 },
    { key: 'defend', label: 'Mitigations & indicators', icon: ShieldCheck, count: (c?.mitigations.length ?? 0) + (c?.indicators.length ?? 0) },
    { key: 'cwe', label: 'Weaknesses', icon: Bug, count: c?.cwes.length ?? 0 },
    { key: 'attack', label: 'ATT&CK', icon: Grid3x3, count: c?.attack.length ?? 0 },
  ]
  const [tab, setTab] = useTab(tabs)

  const crumbs = [{ label: 'Attack Patterns', to: '/capec/patterns' }, { label: c?.id ?? id }]
  if (q.isPending) return <CapecShell title="MITRE CAPEC — Attack Pattern Details" crumbs={crumbs}><Loading /></CapecShell>
  if (q.isError || !c) return <CapecShell title="MITRE CAPEC — Attack Pattern Details" crumbs={crumbs}><ErrorPanel error={q.error} /></CapecShell>

  const mitreUrl = `https://capec.mitre.org/data/definitions/${c.id.replace('CAPEC-', '')}.html`
  const sevTone = severityTone(c.severity)
  const cweItems = c.cwes.map((w) => ({ to: `/cwe/${w}`, id: w, name: cwes.byId.get(w)?.name ?? '' }))
  const atkItems = c.attack.map((t) => ({ to: `/attack/techniques/${t.id}`, id: t.id, name: t.name }))

  return (
    <CapecShell title="MITRE CAPEC — Attack Pattern Details" subtitle={`Detailed information about attack pattern ${c.id} — ${c.name}.`} url={mitreUrl} crumbs={crumbs}>
      <DetailHero
        icon={Swords}
        tone="amber"
        title={<>{c.id} <span className="text-zinc-500">–</span> {c.name}</>}
        badges={<>
          {c.severity && <Chip tone={sevTone}><Flame className="h-3.5 w-3.5" />{c.severity}</Chip>}
          {c.abstraction && <Chip tone={abstractionTone(CAPEC_ABSTRACTIONS, c.abstraction)}>{c.abstraction}</Chip>}
        </>}
        description={c.description ?? undefined}
        side={
          <SideCard icon={Flame} title="Typical Severity">
            <div className={`text-3xl font-bold tracking-tight ${c.severity ? TONE[sevTone].text : 'text-zinc-500'}`}>{c.severity ?? 'Unrated'}</div>
            <div className="mt-3"><FactList rows={[
              ['Likelihood of attack', c.likelihood ?? '—'],
              ['Abstraction', c.abstraction ?? '—'],
              ['Weaknesses (CWE)', c.cwes.length],
              ['ATT&CK techniques', c.attack.length],
            ]} /></div>
          </SideCard>
        }
      />

      <SectionTabs tabs={tabs} active={tab} onChange={setTab} />

      {tab === 'overview' && (
        <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_24rem]">
          <div className="min-w-0 space-y-5">
            <Panel title="Description" icon={Info}>
              <p className="text-sm leading-relaxed whitespace-pre-line text-zinc-300">{c.description || 'No description published.'}</p>
            </Panel>
            <Panel title="Execution Flow" icon={ListOrdered} action={c.execution_flow.length > 4 ? <ActionLink onClick={() => setTab('flow')}>All {c.execution_flow.length} steps</ActionLink> : undefined}>
              <Flow steps={c.execution_flow.slice(0, 4)} />
            </Panel>
            <Panel title={`Prerequisites (${c.prerequisites.length})`} icon={ListChecks}>
              <Bullets items={c.prerequisites} dot="bg-sky-400" empty="No prerequisites published." />
            </Panel>
          </div>
          <div className="space-y-5">
            <Panel title="Related Weaknesses (CWE)" icon={Bug} action={c.cwes.length > 6 ? <ActionLink onClick={() => setTab('cwe')}>View all</ActionLink> : undefined}>
              <LinkRows icon={Bug} tone="rose" items={cweItems} empty="No weaknesses linked." />
            </Panel>
            <Panel title="Mapped ATT&CK Techniques" icon={Grid3x3} action={c.attack.length > 6 ? <ActionLink onClick={() => setTab('attack')}>View all</ActionLink> : undefined}>
              <LinkRows icon={Grid3x3} tone="violet" items={atkItems} empty="Not mapped to ATT&CK." />
            </Panel>
            <Panel title="References" icon={Link2}>
              <ExtLink href={mitreUrl}>MITRE CAPEC — {c.id}</ExtLink>
            </Panel>
          </div>
        </div>
      )}

      {tab === 'flow' && (
        <Panel title={`Execution Flow (${c.execution_flow.length} steps)`} icon={ListOrdered}>
          {c.execution_flow.length === 0 ? <Empty>No execution flow published.</Empty> : <Flow steps={c.execution_flow} />}
        </Panel>
      )}

      {tab === 'defend' && (
        <div className="grid gap-5 xl:grid-cols-2">
          <Panel title={`Mitigations (${c.mitigations.length})`} icon={ShieldCheck}>
            <Bullets items={c.mitigations} icon={<ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />} empty="No mitigations published." />
          </Panel>
          <Panel title={`Indicators of Attack (${c.indicators.length})`} icon={Eye}>
            <Bullets items={c.indicators} icon={<Eye className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />} empty="No indicators published." />
          </Panel>
        </div>
      )}

      {tab === 'cwe' && (
        <Panel title={`Weaknesses This Pattern Exploits (${c.cwes.length})`} icon={Bug} flush>
          {c.cwes.length === 0 ? <Empty>No weaknesses linked.</Empty> : (
            <Table columns={[{ label: 'CWE ID' }, { label: 'Weakness' }, { label: 'Abstraction', className: 'hidden md:table-cell' }, { label: 'Tracked CVEs', className: 'text-center' }]}>
              {c.cwes.map((w) => {
                const row = cwes.byId.get(w)
                return (
                  <tr key={w} className={ROW}>
                    <td className={TD}><IdLink to={`/cwe/${w}`}>{w}</IdLink></td>
                    <td className={TD}><Link to={`/cwe/${w}`} className="text-zinc-200 hover:text-sky-200">{row?.name ?? w}</Link></td>
                    <td className={`${TD} hidden text-zinc-400 md:table-cell`}>{row?.abstraction ?? '—'}</td>
                    <td className={`${TD} text-center`}>{row ? <CountBadge n={row.cve_count} /> : <span className="text-zinc-600">—</span>}</td>
                  </tr>
                )
              })}
            </Table>
          )}
        </Panel>
      )}

      {tab === 'attack' && (
        <Panel title={`Mapped ATT&CK Techniques (${c.attack.length})`} icon={Grid3x3} flush>
          {c.attack.length === 0 ? <Empty>This pattern is not mapped to ATT&CK.</Empty> : (
            <Table columns={[{ label: 'Technique ID' }, { label: 'Technique' }, { label: 'Tactic' }]}>
              {c.attack.map((t) => (
                <tr key={t.id} className={ROW}>
                  <td className={TD}><IdLink to={`/attack/techniques/${t.id}`}>{t.id}</IdLink></td>
                  <td className={TD}><Link to={`/attack/techniques/${t.id}`} className="text-zinc-200 hover:text-sky-200">{t.name}</Link></td>
                  <td className={TD}><span className="flex flex-wrap gap-1">{(techniques.byId.get(t.id)?.tactics ?? []).map((s) => <TacticPill key={s} shortname={s} />)}</span></td>
                </tr>
              ))}
            </Table>
          )}
        </Panel>
      )}
    </CapecShell>
  )
}

function Flow({ steps }: { steps: string[] }) {
  if (steps.length === 0) return <p className="text-sm text-zinc-500">No execution flow published.</p>
  return (
    <ol className="relative space-y-4 before:absolute before:top-3 before:bottom-3 before:left-[13px] before:w-px before:bg-sky-500/25">
      {steps.map((step, i) => (
        <li key={i} className="relative flex gap-4">
          <span className="z-10 flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-sky-500/15 text-xs font-semibold text-sky-300 ring-1 ring-sky-400/40">{i + 1}</span>
          <p className="pt-1 text-sm leading-relaxed whitespace-pre-line text-zinc-300">{step}</p>
        </li>
      ))}
    </ol>
  )
}

function Bullets({ items, dot = 'bg-zinc-500', icon, empty }: { items: string[]; dot?: string; icon?: ReactNode; empty: string }) {
  if (items.length === 0) return <p className="text-sm text-zinc-500">{empty}</p>
  return (
    <ul className="space-y-2.5">
      {items.map((p, i) => (
        <li key={i} className="flex gap-3 text-sm leading-relaxed text-zinc-300">
          {icon ?? <span className={`mt-2 h-1.5 w-1.5 shrink-0 rounded-full ${dot}`} />}
          <span className="whitespace-pre-line">{p}</span>
        </li>
      ))}
    </ul>
  )
}

import { useQuery } from '@tanstack/react-query'
import { ArrowRight, BookOpen, Bug, ChevronRight, Crosshair, Microscope, Network, Shield, ShieldCheck, Swords, Target } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import type { CveLibLink, CveLibrary } from '../api/types'
import { TONE } from '../lib/attack'
import type { Tone } from '../lib/attack'
import { abstractionTone, CWE_ABSTRACTIONS, d3fendTactic, severityTone } from '../lib/mitrekb'
import { OWASP_LISTS } from '../lib/owasp'
import { fmtNumber } from '../lib/format'
import { Chip, Empty, ErrorPanel, IconTile, Loading, ROW, TD, Table, TacticPill } from './AttackKit'

// CveLibraryTab maps a CVE onto the knowledge base: the weaknesses (CWE) it
// is an instance of, the attack patterns (CAPEC) that exploit them, the
// ATT&CK techniques an attacker uses, and what answers those techniques:
// D3FEND countermeasures, CAR analytics and NIST 800-53 controls.

const STEPS: { key: keyof CveLibrary; label: string; sub: string; icon: LucideIcon; tone: Tone }[] = [
  { key: 'cwes', label: 'Weaknesses', sub: 'CWE', icon: Bug, tone: 'rose' },
  { key: 'capec', label: 'Attack patterns', sub: 'CAPEC', icon: Swords, tone: 'orange' },
  { key: 'techniques', label: 'Techniques', sub: 'ATT&CK', icon: Crosshair, tone: 'red' },
  { key: 'd3fend', label: 'Countermeasures', sub: 'D3FEND', icon: Shield, tone: 'emerald' },
  { key: 'car', label: 'Analytics', sub: 'CAR', icon: Microscope, tone: 'sky' },
  { key: 'controls', label: 'Controls', sub: 'NIST 800-53', icon: ShieldCheck, tone: 'indigo' },
]

const MAPPING_LABEL: Record<string, string> = {
  exploitation_technique: 'Exploitation',
  primary_impact: 'Primary impact',
  secondary_impact: 'Secondary impact',
  uncategorized: 'Mapped',
}

const cweNumber = (id: string) => Number(id.replace(/^CWE-/, ''))

// OWASP Top 10 risks whose CWE list includes one of the CVE's CWEs.
function owaspFor(cweIds: string[]) {
  const nums = new Set(cweIds.map(cweNumber))
  return OWASP_LISTS.flatMap((l) => l.risks.filter((r) => r.cwes.some((n) => nums.has(n))).map((r) => ({ list: l, risk: r, cwes: r.cwes.filter((n) => nums.has(n)) })))
}

export function CveLibraryTab({ id }: { id: string }) {
  const q = useQuery({ queryKey: ['cve-library', id], queryFn: () => api.getCveLibrary(id), staleTime: 5 * 60_000 })
  if (q.isPending) return <Loading />
  if (q.isError) return <ErrorPanel error={q.error} />
  const lib = q.data
  if (lib.cwes.length === 0 && lib.techniques.length === 0) {
    return (
      <Section icon={BookOpen} tone="amber" title="Knowledge base mapping">
        <Empty>This CVE has no weakness (CWE) classification or ATT&CK mapping yet, so it can’t be linked into the Library.</Empty>
      </Section>
    )
  }
  const owasp = owaspFor(lib.cwes.map((w) => w.id))
  const jump = (k: string) => document.getElementById(`lib-${k}`)?.scrollIntoView({ behavior: 'smooth', block: 'start' })

  return (
    <div className="space-y-5">
      <Chain lib={lib} onJump={jump} />

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_22rem]">
        <Section id="lib-cwes" icon={Bug} tone="rose" title="Weaknesses" sub="CWE — the kind of flaw this CVE is">
          {lib.cwes.length === 0 ? <Empty>No CWE assigned.</Empty> : (
            <div className="grid gap-3 p-5 sm:grid-cols-2">
              {lib.cwes.map((w) => (
                <Link key={w.id} to={`/cwe/${w.id}`} className="group flex gap-3.5 rounded-xl border border-zinc-800 bg-zinc-950/40 p-4 transition-colors hover:border-rose-500/30 hover:bg-zinc-900">
                  <IconTile icon={Bug} tone="rose" />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-sm font-semibold text-rose-300">{w.id}</span>
                      {w.abstraction && <Chip tone={abstractionTone(CWE_ABSTRACTIONS, w.abstraction)}>{w.abstraction}</Chip>}
                    </div>
                    <div className="mt-1 line-clamp-2 text-sm font-medium text-zinc-100 group-hover:text-white">{w.name}</div>
                    <div className="mt-1.5 text-xs text-zinc-500"><span className="text-zinc-300 tabular-nums">{fmtNumber(w.cve_count)}</span> CVEs share this weakness</div>
                  </div>
                </Link>
              ))}
            </div>
          )}
        </Section>

        <Section icon={Target} tone="violet" title="OWASP Top 10" sub="Risks covering these CWEs">
          {owasp.length === 0 ? <p className="p-5 text-sm text-zinc-500">None of the OWASP Top 10 lists name these CWEs.</p> : (
            <ul className="divide-y divide-zinc-800/70">
              {owasp.map(({ list, risk, cwes }) => (
                <li key={list.id + risk.slug}>
                  <Link to={`/owasp/${list.id}/${risk.slug}`} className="group flex items-start gap-3 px-5 py-3 transition-colors hover:bg-zinc-800/40">
                    <span className="mt-0.5 shrink-0 rounded-md bg-violet-500/10 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-violet-300 ring-1 ring-violet-500/25">{risk.code}</span>
                    <span className="min-w-0 flex-1">
                      <span className="block text-sm font-medium text-zinc-200 group-hover:text-white">{risk.name}</span>
                      <span className="block text-xs text-zinc-500">{list.name}{list.year && ` ${list.year}`} · via {cwes.map((n) => `CWE-${n}`).join(', ')}</span>
                    </span>
                    <ChevronRight className="mt-1 h-4 w-4 shrink-0 text-zinc-600 group-hover:text-zinc-300" />
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Section>
      </div>

      {lib.mappings.length > 0 && <HowExploited lib={lib} />}

      <Section id="lib-capec" icon={Swords} tone="orange" title="Attack patterns" sub="CAPEC — how attackers exploit these weaknesses, most specific first · click to expand" count={lib.capec.length}>
        {lib.capec.length === 0 ? <Empty>No CAPEC pattern targets these weaknesses.</Empty> : <CapecTable rows={lib.capec} />}
      </Section>

      <Section id="lib-techniques" icon={Crosshair} tone="red" title="ATT&CK techniques" sub="Direct: CTID’s mapping of this CVE · Via CAPEC: reached through an attack pattern" count={lib.techniques.length}>
        {lib.techniques.length === 0 ? <Empty>No ATT&CK technique linked.</Empty> : <TechniqueTable rows={lib.techniques} />}
      </Section>

      <div className="grid gap-5 lg:grid-cols-3">
        <Section id="lib-d3fend" icon={Shield} tone="emerald" title="D3FEND" sub="Countermeasures to the techniques" count={lib.d3fend.length}>
          <D3fendList rows={lib.d3fend} />
        </Section>
        <Section id="lib-car" icon={Microscope} tone="sky" title="CAR analytics" sub="Detections for the techniques" count={lib.car.length}>
          <LinkList rows={lib.car} to={(l) => `/car/${l.id}`} tone="sky" empty="No CAR analytic covers these techniques." />
        </Section>
        <Section id="lib-controls" icon={ShieldCheck} tone="indigo" title="NIST 800-53" sub="Controls that mitigate the techniques" count={lib.controls.length}>
          <LinkList rows={lib.controls} to={(l) => `/compliance/frameworks/nist-800-53/${encodeURIComponent(l.id)}`} tone="indigo" empty="No 800-53 control is mapped to these techniques." />
        </Section>
      </div>

      {lib.standards.length > 0 && (
        <Section icon={Network} tone="teal" title="Standards" sub="OpenCRE topics that cover these weaknesses" count={lib.standards.length}>
          <div className="grid gap-3 p-5 md:grid-cols-2">
            {lib.standards.slice(0, 12).map((t) => {
              const names = [...new Set(t.standards.map((s) => s.name))]
              return (
                <div key={t.id} className="rounded-xl border border-zinc-800 bg-zinc-950/40 p-4">
                  <div className="text-sm font-medium text-zinc-100">{t.name}</div>
                  <div className="mt-0.5 text-xs text-zinc-500">{t.group}</div>
                  <div className="mt-2.5 flex flex-wrap gap-1.5">{names.slice(0, 6).map((n) => <Chip key={n} tone="teal">{n}</Chip>)}</div>
                </div>
              )
            })}
          </div>
          <div className="border-t border-zinc-800/70 px-5 py-3 text-right"><Link to="/compliance/opencre" className="inline-flex items-center gap-1 text-sm text-teal-300 hover:text-teal-200">Open OpenCRE <ArrowRight className="h-3.5 w-3.5" /></Link></div>
        </Section>
      )}
    </div>
  )
}

// Chain: the path from flaw to defence, one tile per knowledge base.
function Chain({ lib, onJump }: { lib: CveLibrary; onJump: (k: string) => void }) {
  return (
    <section className="rounded-xl border border-zinc-800 bg-gradient-to-br from-zinc-900/80 to-zinc-950 p-5">
      <div className="flex items-center gap-2.5">
        <BookOpen className="h-[18px] w-[18px] text-amber-400" />
        <h2 className="text-[15px] font-semibold text-zinc-100">From flaw to defence</h2>
        <span className="text-xs text-zinc-500">How this CVE connects across the knowledge base</span>
      </div>
      <div className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-3 xl:grid-cols-6">
        {STEPS.map((s, i) => {
          const n = (lib[s.key] as unknown[]).length
          const Icon = s.icon
          return (
            <button key={s.key} onClick={() => onJump(s.key)} disabled={!n}
              className="group relative flex items-center gap-3 rounded-xl border border-zinc-800 bg-zinc-950/50 p-3 text-left transition-colors enabled:hover:border-zinc-700 enabled:hover:bg-zinc-900 disabled:opacity-45">
              <span className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl ring-1 ${TONE[s.tone].tile}`}><Icon className={`h-5 w-5 ${TONE[s.tone].text}`} /></span>
              <span className="min-w-0">
                <span className="block text-xl leading-tight font-bold text-white tabular-nums">{n}</span>
                <span className="block truncate text-xs font-medium text-zinc-300">{s.label}</span>
                <span className="block truncate text-[10px] tracking-wider text-zinc-500 uppercase">{s.sub}</span>
              </span>
              {i < STEPS.length - 1 && <ChevronRight className="absolute top-1/2 -right-2.5 z-10 hidden h-4 w-4 -translate-y-1/2 text-zinc-600 xl:block" />}
            </button>
          )
        })}
      </div>
    </section>
  )
}

function Section({ id, icon: Icon, tone, title, sub, count, children }: { id?: string; icon: LucideIcon; tone: Tone; title: string; sub?: string; count?: number; children: React.ReactNode }) {
  return (
    <section id={id} className="min-w-0 scroll-mt-28 overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
      <div className="flex items-center gap-2.5 border-b border-zinc-800/70 px-5 py-3.5">
        <Icon className={`h-[18px] w-[18px] shrink-0 ${TONE[tone].text}`} />
        <div className="min-w-0 flex-1">
          <h2 className="text-[15px] font-semibold text-zinc-100">{title}</h2>
          {sub && <p className="truncate text-xs text-zinc-500">{sub}</p>}
        </div>
        {count !== undefined && <span className={`rounded-full px-2.5 py-0.5 text-xs font-semibold tabular-nums ring-1 ring-inset ${TONE[tone].pill}`}>{count}</span>}
      </div>
      {children}
    </section>
  )
}

function useLimit(total: number, step: number) {
  const [n, setN] = useState(step)
  const more = total > n ? (
    <button onClick={() => setN((v) => v + step * 2)} className="w-full border-t border-zinc-800/70 py-2.5 text-xs text-zinc-400 hover:bg-zinc-800/40 hover:text-zinc-200">
      Show more ({total - n} hidden)
    </button>
  ) : null
  return [n, more] as const
}

function CapecTable({ rows }: { rows: CveLibrary['capec'] }) {
  const [open, setOpen] = useState<string | null>(null)
  return (
    <ul className="divide-y divide-zinc-800/70">
      {rows.map((p) => {
        const on = open === p.id
        const sections: [string, string[]][] = [['How it works', p.execution_flow], ['Needs', p.prerequisites], ['How to spot it', p.indicators], ['How to stop it', p.mitigations]]
        return (
          <li key={p.id}>
            <button onClick={() => setOpen(on ? null : p.id)} aria-expanded={on} className={`flex w-full flex-wrap items-center gap-x-3 gap-y-1 px-5 py-3 text-left transition-colors ${on ? 'bg-orange-500/[0.05]' : 'hover:bg-zinc-800/40'}`}>
              <ChevronRight className={`h-4 w-4 shrink-0 text-zinc-500 transition-transform ${on ? 'rotate-90' : ''}`} />
              <span className="w-24 shrink-0 font-mono text-sm font-medium text-orange-300">{p.id}</span>
              <span className="min-w-0 flex-1 text-sm text-zinc-200">{p.name}</span>
              {p.severity && <Chip tone={severityTone(p.severity)}>{p.severity}</Chip>}
              <span className="hidden gap-1 md:flex">{p.via_cwe.map((w) => <span key={w} className="rounded bg-rose-500/10 px-1.5 py-px font-mono text-[11px] text-rose-300 ring-1 ring-rose-500/20">{w}</span>)}</span>
            </button>
            {on && (
              <div className="space-y-4 border-t border-zinc-800/50 bg-zinc-950/30 px-5 py-4 pl-12">
                {p.description && <p className="max-w-4xl text-sm leading-relaxed text-zinc-300">{p.description}</p>}
                <div className="grid gap-4 lg:grid-cols-2">
                  {sections.filter(([, l]) => l.length).map(([t, l]) => (
                    <div key={t}>
                      <div className="mb-1.5 text-[11px] font-semibold tracking-wider text-zinc-500 uppercase">{t}</div>
                      <ul className="space-y-1 text-sm text-zinc-400">{l.slice(0, 6).map((x, i) => <li key={i} className="flex gap-2"><span className="mt-2 h-1 w-1 shrink-0 rounded-full bg-orange-400/70" />{x}</li>)}</ul>
                    </div>
                  ))}
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {p.techniques.map((t) => <Link key={t} to={`/attack/techniques/${t}`}><Chip tone="red">{t}</Chip></Link>)}
                  <Link to={`/capec/${p.id}`} className="ml-auto inline-flex items-center gap-1 text-sm text-orange-300 hover:text-orange-200">Full pattern <ArrowRight className="h-3.5 w-3.5" /></Link>
                </div>
              </div>
            )}
          </li>
        )
      })}
    </ul>
  )
}

const MAP_TONE: Record<string, Tone> = { exploitation_technique: 'red', primary_impact: 'orange', secondary_impact: 'amber', uncategorized: 'zinc' }
const MAP_HEAD: Record<string, string> = { exploitation_technique: 'How it is exploited', primary_impact: 'Primary impact', secondary_impact: 'Secondary impact', uncategorized: 'Other' }

// HowExploited: CTID's analyst mapping — the steps from exploitation to impact.
function HowExploited({ lib }: { lib: CveLibrary }) {
  const capability = lib.mappings.find((m) => m.capability_group)?.capability_group
  const order = ['exploitation_technique', 'primary_impact', 'secondary_impact', 'uncategorized']
  const groups = order.map((k) => [k, lib.mappings.filter((m) => m.mapping_type === k)] as const).filter(([, l]) => l.length)
  const seen = new Set<string>()
  return (
    <Section icon={Target} tone="red" title="How it is exploited" sub={`Analyst mapping by the Center for Threat-Informed Defense${capability ? ` · capability: ${capability}` : ''}`}>
      <ol className="grid gap-3 p-5 lg:grid-cols-3">
        {groups.map(([k, list], i) => (
          <li key={k} className="relative rounded-xl border border-zinc-800 bg-zinc-950/40 p-4">
            <div className="flex items-center gap-2">
              <span className={`flex h-6 w-6 items-center justify-center rounded-full text-xs font-bold ring-1 ${TONE[MAP_TONE[k]].tile} ${TONE[MAP_TONE[k]].text}`}>{i + 1}</span>
              <span className={`text-xs font-semibold tracking-wider uppercase ${TONE[MAP_TONE[k]].text}`}>{MAP_HEAD[k]}</span>
            </div>
            <ul className="mt-3 space-y-2.5">
              {list.map((m) => {
                const note = m.comments && !seen.has(m.comments) ? (seen.add(m.comments), m.comments) : null
                return (
                  <li key={m.technique_id}>
                    <Link to={`/attack/techniques/${m.technique_id}`} className="group flex items-baseline gap-2">
                      <span className="font-mono text-xs text-red-300">{m.technique_id}</span>
                      <span className="text-sm text-zinc-200 group-hover:text-white">{m.technique_name}</span>
                    </Link>
                    {note && <p className="mt-1 line-clamp-4 text-xs leading-relaxed text-zinc-500" title={note}>{note}</p>}
                  </li>
                )
              })}
            </ul>
            {i < groups.length - 1 && <ChevronRight className="absolute top-1/2 -right-3 z-10 hidden h-5 w-5 -translate-y-1/2 text-zinc-600 lg:block" />}
          </li>
        ))}
      </ol>
    </Section>
  )
}

function TechniqueTable({ rows }: { rows: CveLibrary['techniques'] }) {
  const [n, more] = useLimit(rows.length, 12)
  return (
    <>
      <Table columns={[{ label: 'ID', className: 'w-28' }, { label: 'Technique' }, { label: 'Tactics', className: 'hidden md:table-cell' }, { label: 'Link' }]}>
        {rows.slice(0, n).map((t) => (
          <tr key={t.id} className={ROW}>
            <td className={TD}><Link to={`/attack/techniques/${t.id}`} className="font-mono text-sm font-medium whitespace-nowrap text-red-300 hover:text-red-200">{t.id}</Link></td>
            <td className={TD}><Link to={`/attack/techniques/${t.id}`} className="text-zinc-200 hover:text-white">{t.name}</Link></td>
            <td className={`${TD} hidden md:table-cell`}><div className="flex flex-wrap gap-1">{t.tactics.map((s) => <TacticPill key={s} shortname={s} />)}</div></td>
            <td className={TD}>
              <div className="flex flex-wrap gap-1">
                {t.direct && t.mapping_types.map((m) => <Chip key={m} tone="amber">{MAPPING_LABEL[m] ?? m}</Chip>)}
                {t.via_capec.length > 0 && <span title={t.via_capec.join(', ')}><Chip tone="orange">via {t.via_capec.length} CAPEC</Chip></span>}
              </div>
            </td>
          </tr>
        ))}
      </Table>
      {more}
    </>
  )
}

function D3fendList({ rows }: { rows: CveLibLink[] }) {
  if (rows.length === 0) return <p className="p-5 text-sm text-zinc-500">No D3FEND countermeasure covers these techniques.</p>
  const groups = [...new Set(rows.map((r) => r.group || 'Other'))]
  return (
    <div className="max-h-[28rem] space-y-4 overflow-y-auto p-5">
      {groups.map((g) => {
        const t = d3fendTactic(g)
        const Icon = t.icon
        return (
          <div key={g}>
            <div className={`mb-1.5 flex items-center gap-1.5 text-[11px] font-semibold tracking-wider uppercase ${TONE[t.tone].text}`}><Icon className="h-3.5 w-3.5" />{g}</div>
            <ul className="space-y-0.5">
              {rows.filter((r) => (r.group || 'Other') === g).map((r) => (
                <li key={r.id}>
                  <Link to={`/d3fend/${r.id}`} className="group flex items-center gap-2 rounded-lg px-2 py-1 hover:bg-zinc-800/60">
                    <span className="min-w-0 flex-1 truncate text-sm text-zinc-300 group-hover:text-white">{r.name}</span>
                    <span className="text-[11px] text-zinc-500 tabular-nums" title={`Counters ${r.count} of the techniques`}>×{r.count}</span>
                  </Link>
                </li>
              ))}
            </ul>
          </div>
        )
      })}
    </div>
  )
}

function LinkList({ rows, to, tone, empty }: { rows: CveLibLink[]; to: (l: CveLibLink) => string; tone: Tone; empty: string }) {
  if (rows.length === 0) return <p className="p-5 text-sm text-zinc-500">{empty}</p>
  return (
    <ul className="max-h-[28rem] space-y-0.5 overflow-y-auto p-3">
      {rows.map((r) => (
        <li key={r.id}>
          <Link to={to(r)} className="group flex items-center gap-2.5 rounded-lg px-2 py-1.5 hover:bg-zinc-800/60">
            <span className={`shrink-0 font-mono text-xs ${TONE[tone].text}`}>{r.id}</span>
            <span className="min-w-0 flex-1 truncate text-sm text-zinc-300 group-hover:text-white">{r.name}</span>
            <span className="text-[11px] text-zinc-500 tabular-nums" title={`Covers ${r.count} of the techniques`}>×{r.count}</span>
          </Link>
        </li>
      ))}
    </ul>
  )
}

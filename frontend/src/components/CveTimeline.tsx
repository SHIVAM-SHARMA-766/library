import { AlertTriangle, Bomb, CalendarClock, ChevronDown, Clock, FilePlus2, FileText, Flag, History, Minus, PencilLine, Plus, RefreshCw, Search, Tag as TagIcon, TrendingUp } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { useMemo, useState } from 'react'
import type { CveDetail, HistoryChange } from '../api/types'
import { TONE } from '../lib/attack'
import type { Tone } from '../lib/attack'
import { fmtDate } from '../lib/format'
import { Card } from './CveCard'

// Timeline and NVD change history for the CVE page, drawn as lifecycles
// instead of plain lists: key intervals up top, then events grouped by day
// with the gap between them.

const EVENT: Record<string, { label: string; icon: LucideIcon; tone: Tone }> = {
  reserved: { label: 'ID reserved', icon: FilePlus2, tone: 'zinc' },
  published: { label: 'Published', icon: FileText, tone: 'sky' },
  kev_added: { label: 'Added to CISA KEV', icon: AlertTriangle, tone: 'red' },
  kev_due: { label: 'KEV remediation due', icon: CalendarClock, tone: 'orange' },
  exploit_published: { label: 'Exploit published', icon: Bomb, tone: 'violet' },
  epss_spike: { label: 'EPSS spike', icon: TrendingUp, tone: 'amber' },
  updated: { label: 'Record updated', icon: RefreshCw, tone: 'zinc' },
}
const ev = (t: string) => EVENT[t] ?? { label: t.replace(/_/g, ' '), icon: Flag, tone: 'zinc' as Tone }

const DAY = 86_400_000
const day = (iso: string) => iso.slice(0, 10)
function gap(ms: number) {
  const d = Math.round(Math.abs(ms) / DAY)
  if (d === 0) return 'same day'
  if (d < 60) return `${d} day${d === 1 ? '' : 's'}`
  if (d < 730) return `${Math.round(d / 30)} months`
  return `${(d / 365).toFixed(1)} years`
}

// Intervals an analyst cares about, relative to publication.
function intervals(c: CveDetail): { label: string; value: string; tone: Tone; icon: LucideIcon }[] {
  const at = (t: string) => c.timeline.filter((e) => e.type === t).map((e) => new Date(e.date).getTime()).sort((a, b) => a - b)[0]
  const pub = at('published')
  const out: { label: string; value: string; tone: Tone; icon: LucideIcon }[] = []
  const rel = (t: number) => (t < pub ? `${gap(pub - t)} before publication` : t === pub || Math.abs(t - pub) < DAY ? 'on publication day' : `${gap(t - pub)} after publication`)
  const exp = at('exploit_published')
  if (pub && exp) out.push({ label: 'First public exploit', value: rel(exp), tone: 'violet', icon: Bomb })
  const kev = at('kev_added')
  if (pub && kev) out.push({ label: 'Confirmed exploited (KEV)', value: rel(kev), tone: 'red', icon: AlertTriangle })
  const due = at('kev_due')
  if (kev && due) out.push({ label: 'Time CISA gave to patch', value: gap(due - kev), tone: 'orange', icon: CalendarClock })
  const res = at('reserved')
  if (res && pub) out.push({ label: 'Reserved → published', value: gap(pub - res), tone: 'sky', icon: Clock })
  return out
}

export function TimelineCard({ c }: { c: CveDetail }) {
  // Group events by day; repeated events of one type on a day fold together.
  const days = useMemo(() => {
    const sorted = [...c.timeline].sort((a, b) => b.date.localeCompare(a.date))
    const out: { day: string; items: { type: string; details: string[] }[] }[] = []
    for (const e of sorted) {
      let g = out[out.length - 1]
      if (!g || g.day !== day(e.date)) out.push((g = { day: day(e.date), items: [] }))
      const same = g.items.find((i) => i.type === e.type)
      const detail = e.detail && !['kev_added', 'kev_due', 'updated'].includes(e.type) ? e.detail : ''
      if (same) { if (detail) same.details.push(detail) } else g.items.push({ type: e.type, details: detail ? [detail] : [] })
    }
    return out
  }, [c.timeline])
  const facts = intervals(c)
  const [expanded, setExpanded] = useState<string | null>(null)

  if (days.length === 0) return <Card title="Timeline"><p className="text-sm text-zinc-500">No dated events.</p></Card>
  return (
    <Card title="Timeline">
      {facts.length > 0 && (
        <div className="mb-5 grid gap-2 sm:grid-cols-2">
          {facts.map((f) => {
            const I = f.icon
            return (
              <div key={f.label} className="flex items-center gap-3 rounded-lg bg-zinc-950/40 px-3 py-2.5 ring-1 ring-zinc-800">
                <I className={`h-4 w-4 shrink-0 ${TONE[f.tone].text}`} />
                <div className="min-w-0">
                  <div className="text-sm font-semibold text-zinc-100">{f.value}</div>
                  <div className="truncate text-[11px] text-zinc-500">{f.label}</div>
                </div>
              </div>
            )
          })}
        </div>
      )}
      <ol>
        {days.map((g, gi) => {
          const prev = days[gi - 1]
          const delta = prev ? new Date(prev.day).getTime() - new Date(g.day).getTime() : 0
          return (
            <li key={g.day}>
              {prev && delta > DAY && (
                <div className="flex items-center gap-3 py-1 pl-[15px]">
                  <span className="h-6 border-l border-dashed border-zinc-700" />
                  <span className="text-[11px] text-zinc-600">{gap(delta)} earlier</span>
                </div>
              )}
              <div className="grid grid-cols-[2rem_1fr] gap-x-3">
                <div className="flex flex-col items-center">
                  <span className="mt-0.5 h-2 w-2 rounded-full bg-zinc-600" />
                  {gi < days.length - 1 && <span className="w-px flex-1 bg-zinc-800" />}
                </div>
                <div className="pb-3">
                  <div className="text-xs font-medium text-zinc-500 tabular-nums">{fmtDate(g.day)}</div>
                  <ul className="mt-1.5 space-y-1.5">
                    {g.items.map((it) => {
                      const m = ev(it.type)
                      const I = m.icon
                      const key = g.day + it.type
                      const many = it.details.length > 1
                      const open = expanded === key
                      return (
                        <li key={it.type} className="rounded-lg bg-zinc-950/40 ring-1 ring-zinc-800">
                          <button disabled={!many} onClick={() => setExpanded(open ? null : key)} className="flex w-full items-center gap-3 px-3 py-2 text-left">
                            <span className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-md ring-1 ${TONE[m.tone].tile}`}><I className={`h-3.5 w-3.5 ${TONE[m.tone].text}`} /></span>
                            <span className="min-w-0 flex-1">
                              <span className="block text-sm font-medium text-zinc-100">{many ? `${it.details.length} exploits published` : m.label}</span>
                              {!many && it.details[0] && <span className="block truncate text-xs text-zinc-500" title={it.details[0]}>{it.details[0]}</span>}
                            </span>
                            {many && <ChevronDown className={`h-4 w-4 shrink-0 text-zinc-500 transition-transform ${open ? 'rotate-180' : ''}`} />}
                          </button>
                          {many && open && (
                            <ul className="space-y-1 border-t border-zinc-800 px-3 py-2 pl-[3.25rem]">
                              {it.details.map((d, i) => <li key={i} className="truncate text-xs text-zinc-400" title={d}>{d}</li>)}
                            </ul>
                          )}
                        </li>
                      )
                    })}
                  </ul>
                </div>
              </div>
            </li>
          )
        })}
      </ol>
    </Card>
  )
}

// --- NVD change history -----------------------------------------------------

function historyKind(event: string): { icon: LucideIcon; tone: Tone } {
  const e = event.toLowerCase()
  if (e.includes('initial')) return { icon: Search, tone: 'sky' }
  if (e.includes('reanalysis')) return { icon: RefreshCw, tone: 'violet' }
  if (e.includes('kev') || e.includes('cisa')) return { icon: AlertTriangle, tone: 'red' }
  if (e.includes('cpe')) return { icon: TagIcon, tone: 'amber' }
  if (e.includes('new cve') || e.includes('received')) return { icon: FilePlus2, tone: 'emerald' }
  return { icon: PencilLine, tone: 'zinc' }
}

type Group = { first: HistoryChange; count: number; details: HistoryChange['details'] }

export function HistoryTimeline({ changes }: { changes: HistoryChange[] }) {
  // NVD logs bulk edits (e.g. a CPE rename) as one change per item; fold
  // consecutive changes with the same event, source and day.
  const groups = useMemo(() => {
    const out: Group[] = []
    for (const ch of changes) {
      const last = out[out.length - 1]
      if (last && last.first.event === ch.event && last.first.source === ch.source && day(last.first.created) === day(ch.created)) {
        last.count++
        last.details.push(...ch.details)
      } else out.push({ first: ch, count: 1, details: [...ch.details] })
    }
    return out
  }, [changes])
  const kinds = useMemo(() => {
    const m = new Map<string, number>()
    for (const g of groups) m.set(g.first.event, (m.get(g.first.event) ?? 0) + 1)
    return [...m].sort((a, b) => b[1] - a[1])
  }, [groups])
  const [kind, setKind] = useState('')
  const [all, setAll] = useState(false)
  const filtered = kind ? groups.filter((g) => g.first.event === kind) : groups
  const shown = all ? filtered : filtered.slice(0, 12)
  const years = [...new Set(shown.map((g) => g.first.created.slice(0, 4)))]
  const sources = new Set(changes.map((c) => c.source).filter(Boolean))
  const oldest = changes[changes.length - 1]?.created
  const newest = changes[0]?.created

  return (
    <Card title={`Change history (NVD) · ${changes.length}`}>
      <div className="mb-4 grid gap-2 sm:grid-cols-3">
        <Fact icon={History} tone="sky" value={String(changes.length)} label={`changes in ${groups.length} updates`} />
        <Fact icon={Clock} tone="amber" value={newest ? fmtDate(newest) : '—'} label={oldest ? `latest · first ${fmtDate(oldest)}` : 'latest'} />
        <Fact icon={PencilLine} tone="violet" value={String(sources.size)} label={`source${sources.size === 1 ? '' : 's'} made changes`} />
      </div>
      {kinds.length > 1 && (
        <div className="mb-4 flex flex-wrap gap-1.5">
          <KindChip on={!kind} onClick={() => setKind('')} label="All" n={groups.length} />
          {kinds.map(([k, n]) => <KindChip key={k} on={kind === k} onClick={() => setKind(kind === k ? '' : k)} label={k} n={n} />)}
        </div>
      )}
      <div className="space-y-5">
        {years.map((y) => (
          <div key={y}>
            <div className="mb-2 flex items-center gap-3"><span className="text-xs font-semibold tracking-wider text-zinc-500">{y}</span><span className="h-px flex-1 bg-zinc-800" /></div>
            <ol className="space-y-2">
              {shown.filter((g) => g.first.created.startsWith(y)).map((g, i) => <HistoryEntry key={y + i} g={g} />)}
            </ol>
          </div>
        ))}
      </div>
      {filtered.length > shown.length && <button className="mt-4 w-full rounded-lg border border-zinc-800 py-2 text-sm text-zinc-400 hover:bg-zinc-800/50 hover:text-zinc-200" onClick={() => setAll(true)}>Show all {filtered.length} updates</button>}
    </Card>
  )
}

function Fact({ icon: I, tone, value, label }: { icon: LucideIcon; tone: Tone; value: string; label: string }) {
  return (
    <div className="flex items-center gap-3 rounded-lg bg-zinc-950/40 px-3 py-2.5 ring-1 ring-zinc-800">
      <I className={`h-4 w-4 shrink-0 ${TONE[tone].text}`} />
      <div className="min-w-0"><div className="text-sm font-semibold text-zinc-100 tabular-nums">{value}</div><div className="truncate text-[11px] text-zinc-500">{label}</div></div>
    </div>
  )
}

function KindChip({ on, onClick, label, n }: { on: boolean; onClick: () => void; label: string; n: number }) {
  return (
    <button onClick={onClick} className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs transition-colors ${on ? 'bg-amber-500/15 text-amber-200 ring-1 ring-amber-400/40' : 'bg-zinc-900 text-zinc-400 ring-1 ring-zinc-800 hover:text-zinc-200'}`}>
      {label}<span className="text-zinc-500 tabular-nums">{n}</span>
    </button>
  )
}

function HistoryEntry({ g }: { g: Group }) {
  const k = historyKind(g.first.event)
  const I = k.icon
  const [open, setOpen] = useState(false)
  const adds = g.details.filter((d) => d.action === 'Added').length
  const removes = g.details.filter((d) => d.action === 'Removed').length
  const changes = g.details.length - adds - removes
  const limit = open ? g.details.length : 3
  return (
    <li className="overflow-hidden rounded-lg ring-1 ring-zinc-800">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 bg-zinc-950/40 px-3 py-2.5">
        <span className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-md ring-1 ${TONE[k.tone].tile}`}><I className={`h-3.5 w-3.5 ${TONE[k.tone].text}`} /></span>
        <span className="text-sm font-medium text-zinc-100">{g.first.event}{g.count > 1 && <span className="ml-1.5 text-xs text-zinc-500">× {g.count}</span>}</span>
        <span className="flex gap-1.5 text-[11px] tabular-nums">
          {adds > 0 && <span className="text-emerald-300">+{adds}</span>}
          {removes > 0 && <span className="text-red-300">−{removes}</span>}
          {changes > 0 && <span className="text-amber-300">~{changes}</span>}
        </span>
        <span className="ml-auto text-xs text-zinc-500 tabular-nums">{fmtDate(g.first.created)}{g.first.source && <span className="ml-2 text-zinc-600">{g.first.source}</span>}</span>
      </div>
      {g.details.length > 0 && (
        <div className="divide-y divide-zinc-800/60 border-t border-zinc-800">
          {g.details.slice(0, limit).map((d, j) => <DiffRow key={j} d={d} />)}
          {g.details.length > 3 && (
            <button onClick={() => setOpen(!open)} className="w-full py-1.5 text-xs text-zinc-500 hover:bg-zinc-800/40 hover:text-zinc-300">{open ? 'Show less' : `Show ${g.details.length - 3} more`}</button>
          )}
        </div>
      )}
    </li>
  )
}

function DiffRow({ d }: { d: HistoryChange['details'][number] }) {
  const tone = d.action === 'Added' ? 'emerald' : d.action === 'Removed' ? 'red' : 'amber'
  const I = d.action === 'Added' ? Plus : d.action === 'Removed' ? Minus : PencilLine
  const long = (d.old?.length ?? 0) + (d.new?.length ?? 0) > 400
  const [full, setFull] = useState(false)
  const clamp = long && !full ? 'max-h-28 overflow-hidden' : ''
  return (
    <div className="grid grid-cols-[1.25rem_8rem_minmax(0,1fr)] items-start gap-3 px-3 py-2 text-xs max-sm:grid-cols-[1.25rem_minmax(0,1fr)]">
      <I className={`mt-0.5 h-3.5 w-3.5 ${TONE[tone].text}`} />
      <span className="text-zinc-400 max-sm:hidden">{d.type}</span>
      <div className="min-w-0 space-y-1">
        <span className="text-zinc-400 sm:hidden">{d.type}</span>
        {d.old && <div className={`rounded bg-red-500/[0.07] px-2 py-1 font-mono break-all text-red-200/70 line-through decoration-red-400/40 ${clamp}`}>{d.old}</div>}
        {d.new && <div className={`rounded bg-emerald-500/[0.07] px-2 py-1 font-mono break-all whitespace-pre-wrap text-emerald-100/90 ${clamp}`}>{d.new}</div>}
        {long && <button onClick={() => setFull(!full)} className="text-[11px] text-amber-300 hover:text-amber-200">{full ? 'Collapse' : 'Show full value'}</button>}
      </div>
    </div>
  )
}

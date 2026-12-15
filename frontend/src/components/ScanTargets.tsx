import { useQuery } from '@tanstack/react-query'
import { ArrowDown, ArrowUp, RotateCw, Search } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import type { ScanTarget } from '../api/types'
import { fmtDateTime, relativeTime } from '../lib/format'
import { Card, ErrorBox, Spinner } from './ui'

// The signed-in view of the endpoint scanner: every scanned host with its
// latest result, and one host's earlier scans.

export const gradeText: Record<string, string> = { A: 'text-emerald-300', B: 'text-cyan-300', C: 'text-amber-200', D: 'text-orange-300', F: 'text-red-300' }

const scanPath = (id: number) => `/scan?scan=${id}`

type Order = 'recent' | 'worst'

export function ScanTargets({ onScan, busy }: { onScan: (target: string) => void; busy: boolean }) {
  const [visitors, setVisitors] = useState(false)
  const [order, setOrder] = useState<Order>('recent')
  const [filter, setFilter] = useState('')
  const q = useQuery({ queryKey: ['scan-targets', visitors], queryFn: () => api.scanTargets(visitors), refetchInterval: 60_000 })
  const all = q.data?.items ?? []
  const needle = filter.trim().toLowerCase()
  const items = all.filter((t) => t.host.toLowerCase().includes(needle))
  if (order === 'worst') items.sort((a, b) => a.score - b.score)
  const hidden = q.data?.visitor_only ?? 0

  return (
    <Card
      title={all.length ? `Scanned targets (${all.length})` : 'Scanned targets'}
      actions={all.length > 1 && (
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <label className="flex items-center gap-1.5 rounded-md border border-zinc-800 px-2 py-1 focus-within:border-cyan-400/40">
            <Search className="h-3.5 w-3.5 text-zinc-500" />
            <input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter" aria-label="Filter targets" className="w-28 bg-transparent text-zinc-200 placeholder:text-zinc-500 focus:outline-none" />
          </label>
          {(['recent', 'worst'] as const).map((o) => (
            <button key={o} onClick={() => setOrder(o)} aria-pressed={order === o} className={`rounded-md px-2 py-1 ring-1 ring-inset ${order === o ? 'bg-cyan-500/15 text-cyan-100 ring-cyan-400/30' : 'text-zinc-400 ring-zinc-800 hover:text-zinc-200'}`}>
              {o === 'recent' ? 'Latest first' : 'Worst first'}
            </button>
          ))}
        </div>
      )}
    >
      {q.isPending ? <Spinner /> : q.isError ? <ErrorBox error={q.error} /> : all.length === 0 ? (
        <p className="py-6 text-center text-sm text-zinc-500">No scans yet. Enter a domain above; its result is kept here.</p>
      ) : items.length === 0 ? (
        <p className="py-6 text-center text-sm text-zinc-500">No target matches “{filter}”.</p>
      ) : (
        <ul className="divide-y divide-zinc-800/70">
          {items.map((t) => <TargetRow key={t.host} t={t} onScan={onScan} busy={busy} />)}
        </ul>
      )}
      {(hidden > 0 || visitors) && (
        <button onClick={() => setVisitors((v) => !v)} className="mt-3 text-xs text-zinc-500 hover:text-zinc-300">
          {visitors ? 'Hide targets scanned by visitors' : `Show ${hidden} more scanned by visitors who were not signed in`}
        </button>
      )}
    </Card>
  )
}

function TargetRow({ t, onScan, busy }: { t: ScanTarget; onScan: (target: string) => void; busy: boolean }) {
  const issues = ([['critical', t.critical, 'text-red-300'], ['high', t.high, 'text-orange-300'], ['medium', t.medium, 'text-amber-200']] as const).filter(([, n]) => n > 0)
  return (
    <li className="flex items-center gap-2">
      <Link to={scanPath(t.id)} className="flex min-w-0 flex-1 items-center gap-3 rounded-md px-2 py-2.5 hover:bg-zinc-800/40">
        <span title={`Grade ${t.grade}, score ${t.score} of 100`} className={`w-7 shrink-0 text-center text-xl font-bold ${gradeText[t.grade] ?? 'text-zinc-300'}`}>{t.grade}</span>
        <span className="min-w-0 flex-1">
          <span className="block truncate font-mono text-sm text-zinc-100">{t.host}</span>
          <span className="flex flex-wrap gap-x-3 text-xs text-zinc-500">
            {issues.length ? issues.map(([label, n, color]) => <span key={label} className={color}>{n} {label}</span>) : <span>no critical, high or medium issues</span>}
          </span>
        </span>
        <Change t={t} />
        <span className="hidden w-28 shrink-0 text-right text-xs text-zinc-500 sm:block">
          <span className="block" title={fmtDateTime(t.created_at)}>{relativeTime(t.created_at)}</span>
          <span className="block text-zinc-600">{t.scans} scan{t.scans === 1 ? '' : 's'}</span>
        </span>
      </Link>
      <button onClick={() => onScan(t.target)} disabled={busy} title={`Scan ${t.host} again`} aria-label={`Scan ${t.host} again`} className="shrink-0 rounded-md p-2 text-zinc-500 hover:bg-zinc-800 hover:text-cyan-200 disabled:opacity-40">
        <RotateCw className="h-4 w-4" />
      </button>
    </li>
  )
}

// Change since the scan before the latest one; nothing to say about a first scan.
function Change({ t }: { t: ScanTarget }) {
  if (t.previous_score == null) return null
  const d = t.score - t.previous_score
  if (d === 0) return <span className="shrink-0 text-xs text-zinc-600">no change</span>
  const Icon = d > 0 ? ArrowUp : ArrowDown
  return (
    <span title={`Was ${t.previous_grade}, ${t.previous_score} of 100`} className={`inline-flex shrink-0 items-center gap-0.5 text-xs tabular-nums ${d > 0 ? 'text-emerald-300' : 'text-red-300'}`}>
      <Icon className="h-3.5 w-3.5" aria-hidden />{d > 0 ? 'up' : 'down'} {Math.abs(d)}
    </span>
  )
}

// HostScans lists a host's scans, newest first, with the open one marked.
export function HostScans({ host, currentId }: { host: string; currentId?: number }) {
  const q = useQuery({ queryKey: ['host-scans', host, currentId], queryFn: () => api.hostScans(host) })
  const items = q.data?.items ?? []
  if (items.length < 2) return null
  return (
    <Card title={`Scan history (${items.length}${items.length === 50 ? '+' : ''})`}>
      <ul className="max-h-80 space-y-0.5 overflow-y-auto text-sm">
        {items.map((s) => (
          <li key={s.id}>
            <Link to={scanPath(s.id)} aria-current={s.id === currentId || undefined} className={`flex items-center gap-3 rounded px-2 py-1 ${s.id === currentId ? 'bg-zinc-800/70' : 'hover:bg-zinc-800/40'}`}>
              <span className={`w-5 text-center font-bold ${gradeText[s.grade] ?? 'text-zinc-300'}`}>{s.grade}</span>
              <span className="w-8 text-xs text-zinc-400 tabular-nums">{s.score}</span>
              <span className="ml-auto text-xs text-zinc-500" title={fmtDateTime(s.created_at)}>{relativeTime(s.created_at)}</span>
            </Link>
          </li>
        ))}
      </ul>
    </Card>
  )
}

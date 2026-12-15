import { Check, Copy, Crosshair, FileCode2, Globe, LayoutDashboard, Link2, Radar, Server, X } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { useState } from 'react'
import type { ReactNode } from 'react'
import { fmtNumber } from '../lib/format'
import { TONE } from '../lib/attack'
import type { Tone } from '../lib/attack'
import { MitreShell } from './AttackKit'
import type { Crumb, NavItem } from './AttackKit'

// Shared pieces of the threat-intelligence pages: indicator type identity,
// the shell, panels, the daily chart and clickable breakdowns.

export type IocType = 'ip' | 'domain' | 'url' | 'hash'

export const TYPES: { key: IocType; label: string; plural: string; icon: LucideIcon; tone: Tone; blurb: string }[] = [
  { key: 'ip', label: 'IP', plural: 'IP addresses', icon: Server, tone: 'red', blurb: 'Botnet command-and-control servers and malware hosts.' },
  { key: 'domain', label: 'Domain', plural: 'Domains', icon: Globe, tone: 'amber', blurb: 'Domains used for C2, phishing lures and payload delivery.' },
  { key: 'url', label: 'URL', plural: 'URLs', icon: Link2, tone: 'violet', blurb: 'Links that serve malware downloads or fake pages.' },
  { key: 'hash', label: 'Hash', plural: 'File hashes', icon: FileCode2, tone: 'cyan', blurb: 'Fingerprints of malware samples (MD5, SHA-1, SHA-256).' },
]
export const typeMeta = (t: string) => TYPES.find((x) => x.key === t) ?? { key: t as IocType, label: t, plural: t, icon: Crosshair, tone: 'zinc' as Tone, blurb: '' }

const THREAT_LABEL: Record<string, string> = {
  botnet_cc: 'Botnet C2',
  payload: 'Malware payload',
  payload_delivery: 'Payload delivery',
  cc_skimming: 'Card skimming',
}
export const threatLabel = (t: string) => THREAT_LABEL[t] ?? t.replace(/_/g, ' ')

export const SOURCES: Record<string, { name: string; blurb: string; url: string }> = {
  threatfox: { name: 'ThreatFox', blurb: 'Community IOCs of every type, tagged with the malware family.', url: 'https://threatfox.abuse.ch/' },
  feodo: { name: 'Feodo Tracker', blurb: 'Botnet C2 servers (Dridex, Emotet, QakBot, …) with online status.', url: 'https://feodotracker.abuse.ch/' },
  urlhaus: { name: 'URLhaus', blurb: 'URLs distributing malware, with online/offline status.', url: 'https://urlhaus.abuse.ch/' },
  malwarebazaar: { name: 'MalwareBazaar', blurb: 'Malware samples with file name, type, size and signature.', url: 'https://bazaar.abuse.ch/' },
}
export const sourceName = (s: string) => SOURCES[s]?.name ?? s

export function threatNav(type: string): NavItem[] {
  return [
    { to: '/threats', label: 'Overview', icon: LayoutDashboard, active: !type },
    ...TYPES.map((t) => ({ to: `/threats/${t.key}`, label: t.plural, icon: t.icon, active: type === t.key })),
  ]
}

export function ThreatShell({ type = '', title, subtitle, crumbs, children }: { type?: string; title?: string; subtitle?: string; crumbs?: Crumb[]; children: ReactNode }) {
  return (
    <MitreShell
      brand="threat"
      art="radar"
      mark={<span className="flex h-14 w-14 items-center justify-center rounded-2xl bg-rose-500/10 ring-1 ring-rose-500/30 sm:h-16 sm:w-16"><Radar className="h-8 w-8 text-rose-400" /></span>}
      title={title ?? 'Threat intelligence'}
      subtitle={subtitle ?? 'Indicators of compromise from public abuse.ch feeds — malicious IPs, domains, URLs and file hashes, with the malware behind them, how confident the feed is, and how fresh.'}
      nav={threatNav(type)}
      root={{ label: 'Threat intelligence', to: '/threats' }}
      crumbs={crumbs}
    >
      {children}
    </MitreShell>
  )
}

export function Panel({ icon: Icon, title, action, flush, children, className = '' }: { icon: LucideIcon; title: string; action?: ReactNode; flush?: boolean; children: ReactNode; className?: string }) {
  return (
    <section className={`min-w-0 overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40 ${className}`}>
      <div className="flex items-center gap-2.5 border-b border-zinc-800/70 px-5 py-3.5">
        <Icon className="h-[18px] w-[18px] shrink-0 text-rose-400" />
        <h2 className="min-w-0 flex-1 truncate text-[15px] font-semibold text-zinc-100">{title}</h2>
        {action}
      </div>
      <div className={flush ? '' : 'p-5'}>{children}</div>
    </section>
  )
}

export function FilterChip({ label, value, onClear }: { label: string; value: string; onClear: () => void }) {
  return (
    <span className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 py-1.5 pr-1.5 pl-3 text-sm text-rose-200">
      <span className="text-rose-300/60">{label}:</span>{value}
      <button onClick={onClear} aria-label={`Clear ${label}`} className="rounded p-0.5 hover:bg-rose-500/20"><X className="h-3.5 w-3.5" /></button>
    </span>
  )
}

// DailyBars: indicators first seen per day; hover shows the date and count.
export function DailyBars({ days, tone = 'rose' }: { days: { name: string; count: number }[]; tone?: Tone }) {
  const max = Math.max(1, ...days.map((d) => d.count))
  const [hover, setHover] = useState<number | null>(null)
  const h = hover !== null ? days[hover] : null
  const fmt = (d: string) => new Date(d).toLocaleDateString(undefined, { day: 'numeric', month: 'short' })
  return (
    <div>
      <div className="mb-2 h-5 text-xs text-zinc-400">
        {h ? <><span className="text-zinc-200">{fmt(h.name)}</span> · <span className="font-semibold text-white tabular-nums">{fmtNumber(h.count)}</span> new</> : <span className="text-zinc-600">Hover a bar for the day’s count</span>}
      </div>
      <div className="flex h-36 items-end gap-[3px]" onMouseLeave={() => setHover(null)}>
        {days.map((d, i) => (
          <div key={d.name} className="flex h-full flex-1 items-end" onMouseEnter={() => setHover(i)}>
            <div className={`w-full rounded-t-[4px] transition-colors ${hover === i ? 'bg-zinc-200' : d.count ? TONE[tone].bar : 'bg-zinc-800'}`} style={{ height: d.count ? `${Math.max(4, (d.count / max) * 100)}%` : '2px', opacity: hover === i || !d.count ? 1 : 0.8 }} />
          </div>
        ))}
      </div>
      <div className="mt-2 flex justify-between text-[11px] text-zinc-600 tabular-nums">
        <span>{days[0] && fmt(days[0].name)}</span>
        <span>today</span>
      </div>
    </div>
  )
}

// Breakdown: ranked rows with a share bar; click to filter.
export function Breakdown({ items, total, active, onPick, label = (s: string) => s, tone = 'rose', empty = 'Nothing recorded yet.' }: {
  items: { name: string; count: number }[]; total: number; active?: string; onPick?: (name: string) => void; label?: (s: string) => ReactNode; tone?: Tone; empty?: string
}) {
  if (items.length === 0) return <p className="px-5 py-4 text-sm text-zinc-500">{empty}</p>
  const max = Math.max(...items.map((i) => i.count))
  return (
    <ul className="py-1.5">
      {items.map((it) => {
        const on = active === it.name
        const body = (
          <>
            <div className="flex items-baseline justify-between gap-3">
              <span className={`min-w-0 truncate text-sm ${on ? 'font-medium text-rose-200' : it.name.startsWith('Unknown') ? 'text-zinc-500' : 'text-zinc-200'}`}>{label(it.name)}</span>
              <span className="shrink-0 text-xs text-zinc-400 tabular-nums">{fmtNumber(it.count)}{total > 0 && <span className="ml-1.5 text-zinc-600">{((it.count / total) * 100).toFixed(0)}%</span>}</span>
            </div>
            <div className="mt-1 h-1 overflow-hidden rounded-full bg-zinc-800"><div className={`h-full rounded-full ${TONE[tone].bar}`} style={{ width: `${Math.max(2, (it.count / max) * 100)}%`, opacity: 0.8 }} /></div>
          </>
        )
        return (
          <li key={it.name}>
            {onPick ? <button onClick={() => onPick(it.name)} className={`block w-full px-5 py-2 text-left transition-colors ${on ? 'bg-rose-500/[0.08]' : 'hover:bg-zinc-800/40'}`}>{body}</button> : <div className="px-5 py-2">{body}</div>}
          </li>
        )
      })}
    </ul>
  )
}

export function CopyButton({ value }: { value: string }) {
  const [done, setDone] = useState(false)
  return (
    <button
      onClick={() => navigator.clipboard?.writeText(value).then(() => { setDone(true); setTimeout(() => setDone(false), 1200) }).catch(() => {})}
      title="Copy"
      aria-label="Copy indicator"
      className="shrink-0 text-zinc-600 hover:text-zinc-200"
    >
      {done ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
    </button>
  )
}

export function fmtBytes(n: number) {
  if (n < 1024) return `${n} B`
  if (n < 1024 ** 2) return `${(n / 1024).toFixed(1)} KB`
  return `${(n / 1024 ** 2).toFixed(1)} MB`
}

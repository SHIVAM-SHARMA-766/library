import { useMutation, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, Bomb, Bookmark, BookmarkCheck, Bot, Bug, Building2, Cloud, Coins, Crosshair, Factory, Fingerprint, Gavel, Landmark, Lock, Package, Radio, ShieldAlert, Smartphone, Sparkles, Users, Wifi } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import { useAuth } from '../lib/auth'
import type { ArticleEntities, CveBadge, EntityRef } from '../api/types'
import { TONE } from '../lib/attack'
import type { Tone } from '../lib/attack'
import { vendorPath } from '../lib/format'

// Shared pieces of the news and advisory pages: topic identity, the chips
// that link what an article mentions to Pahredar's own pages, bookmarking.

export const TOPICS: Record<string, { label: string; icon: LucideIcon; tone: Tone }> = {
  ransomware: { label: 'Ransomware', icon: Lock, tone: 'red' },
  breach: { label: 'Data breach', icon: Fingerprint, tone: 'orange' },
  vulnerability: { label: 'Vulnerabilities', icon: Bug, tone: 'amber' },
  malware: { label: 'Malware', icon: Bomb, tone: 'rose' },
  phishing: { label: 'Phishing', icon: Radio, tone: 'pink' },
  apt: { label: 'Threat actors', icon: Users, tone: 'violet' },
  policy: { label: 'Policy & regulation', icon: Landmark, tone: 'sky' },
  'law-enforcement': { label: 'Law enforcement', icon: Gavel, tone: 'blue' },
  ai: { label: 'AI', icon: Bot, tone: 'fuchsia' },
  cloud: { label: 'Cloud', icon: Cloud, tone: 'cyan' },
  'supply-chain': { label: 'Supply chain', icon: Package, tone: 'teal' },
  crypto: { label: 'Crypto & fraud', icon: Coins, tone: 'yellow' },
  ddos: { label: 'DDoS', icon: Wifi, tone: 'indigo' },
  ics: { label: 'ICS / OT', icon: Factory, tone: 'emerald' },
  mobile: { label: 'Mobile', icon: Smartphone, tone: 'green' },
  privacy: { label: 'Privacy', icon: ShieldAlert, tone: 'zinc' },
}
export const topicMeta = (k: string) => TOPICS[k] ?? { label: k, icon: Sparkles, tone: 'zinc' as Tone }

export const iocCount = (e?: ArticleEntities) => (e?.ips?.length ?? 0) + (e?.domains?.length ?? 0) + (e?.urls?.length ?? 0) + (e?.hashes?.length ?? 0)

// Where a malware mention leads: its ATT&CK software page, else the threat
// intel page of the indicator type most of its IOCs have.
export function malwarePath(m: EntityRef) {
  if (m.id) return `/attack/software/${m.id}`
  return `/threats/${m.type || 'ip'}?malware=${encodeURIComponent(m.name)}`
}

const chip = 'inline-flex items-center gap-1 whitespace-nowrap rounded-md px-1.5 py-0.5 text-[11px] font-medium ring-1 ring-inset transition-colors hover:brightness-125'

function CveChip({ id, badge }: { id: string; badge?: CveBadge }) {
  const tone = badge?.exploited ? 'bg-red-500/10 text-red-200 ring-red-500/30' : badge?.severity === 'CRITICAL' ? 'bg-red-500/[0.07] text-red-300 ring-red-500/20' : badge?.severity === 'HIGH' ? 'bg-orange-500/[0.08] text-orange-300 ring-orange-500/20' : 'bg-amber-500/[0.07] text-amber-200 ring-amber-500/20'
  return (
    <Link to={`/cves/${id}`} className={`${chip} font-mono ${tone}`} title={badge ? `${badge.severity}${badge.score ? ` ${badge.score}` : ''}${badge.exploited ? ' · exploited' : ''}` : undefined}>
      {badge?.exploited && <AlertTriangle className="h-3 w-3" />}{id}
    </Link>
  )
}

// EntityChips: everything an article maps to in Pahredar, as links.
export function EntityChips({ cveIds = [], badges = {}, entities, max = 8, compact }: {
  cveIds?: string[]; badges?: Record<string, CveBadge>; entities?: ArticleEntities; max?: number; compact?: boolean
}) {
  const e = entities ?? {}
  const items: ReactNode[] = []
  // Exploited CVEs first; roundups (many CVEs) collapse to a count.
  const cves = [...cveIds].sort((a, b) => Number(!!badges[b]?.exploited) - Number(!!badges[a]?.exploited))
  if (cves.length > 15) items.push(<span key="cves" className={`${chip} bg-amber-500/[0.07] text-amber-200 ring-amber-500/20`}><Bug className="h-3 w-3" />{cves.length} CVEs</span>)
  else cves.slice(0, compact ? 3 : 5).forEach((id) => items.push(<CveChip key={id} id={id} badge={badges[id]} />))
  if (cves.length <= 15 && cves.length > (compact ? 3 : 5)) items.push(<span key="cves+" className="self-center text-[11px] text-zinc-500">+{cves.length - (compact ? 3 : 5)} CVEs</span>)
  for (const a of e.actors ?? []) items.push(<Link key={`a${a.id}`} to={`/attack/groups/${a.id}`} className={`${chip} ${TONE.violet.pill}`}><Users className="h-3 w-3" />{a.name}</Link>)
  for (const m of e.malware ?? []) items.push(<Link key={`m${m.name}`} to={malwarePath(m)} className={`${chip} ${TONE.rose.pill}`}><Bomb className="h-3 w-3" />{m.name}</Link>)
  for (const v of (e.vendors ?? []).slice(0, 3)) items.push(<Link key={`v${v.id}`} to={vendorPath(v.id!)} className={`${chip} ${TONE.sky.pill}`}><Building2 className="h-3 w-3" />{v.name}</Link>)
  for (const t of (e.techniques ?? []).slice(0, 3)) items.push(<Link key={`t${t.id}`} to={`/attack/techniques/${t.id}`} className={`${chip} ${TONE.red.pill}`} title={t.name}><Crosshair className="h-3 w-3" />{t.id}</Link>)
  const n = iocCount(e)
  if (n) items.push(<span key="ioc" className={`${chip} ${TONE.emerald.pill}`}><Fingerprint className="h-3 w-3" />{n} IOC{n === 1 ? '' : 's'}</span>)
  if (items.length === 0) return null
  return (
    <div className="flex flex-wrap gap-1.5">
      {items.slice(0, max)}
      {items.length > max && <span className="self-center text-[11px] text-zinc-500">+{items.length - max} more</span>}
    </div>
  )
}

export function TopicTags({ topics = [], max = 3 }: { topics?: string[]; max?: number }) {
  return (
    <>
      {topics.slice(0, max).map((t) => {
        const m = topicMeta(t)
        return <span key={t} className={`inline-flex items-center gap-1 text-[11px] ${TONE[m.tone].text}`}><m.icon className="h-3 w-3" />{m.label}</span>
      })}
    </>
  )
}

// SourceMark: a monogram tile for a feed, tinted by its kind.
export function SourceMark({ name, kind, size = 'md' }: { name: string; kind: string; size?: 'sm' | 'md' | 'lg' }) {
  const tone: Tone = kind === 'news' ? 'blue' : kind === 'research' ? 'violet' : kind === 'government' ? 'teal' : 'amber'
  const letters = name.replace(/\(.*?\)/g, '').split(/[\s/-]+/).filter(Boolean).slice(0, 2).map((w) => w[0]).join('').toUpperCase()
  const box = { sm: 'h-7 w-7 text-[10px] rounded-md', md: 'h-10 w-10 text-xs rounded-lg', lg: 'h-14 w-14 text-base rounded-xl' }[size]
  return <span className={`flex shrink-0 items-center justify-center font-bold ring-1 ${box} ${TONE[tone].tile} ${TONE[tone].text}`}>{letters || '?'}</span>
}

export const KIND_TEXT: Record<string, string> = { news: 'News', research: 'Research', vendor: 'Vendor advisory', government: 'Government' }

export function BookmarkButton({ url, on, invalidate = ['news'] }: { url: string; on: boolean; invalidate?: string[] }) {
  const qc = useQueryClient()
  const { can } = useAuth()
  const m = useMutation({
    mutationFn: () => api.setBookmark(url, !on),
    onSuccess: () => invalidate.forEach((k) => qc.invalidateQueries({ queryKey: [k] })),
  })
  if (!can('operator')) return null
  return (
    <button onClick={() => m.mutate()} disabled={m.isPending} title={on ? 'Saved — kept past retention. Click to remove.' : 'Save this article'}
      className={`rounded-md p-1.5 transition-colors ${on ? 'text-amber-300 hover:bg-amber-500/10' : 'text-zinc-500 hover:bg-zinc-800 hover:text-zinc-200'}`}>
      {on ? <BookmarkCheck className="h-4 w-4" /> : <Bookmark className="h-4 w-4" />}
    </button>
  )
}

// RangeTabs: a segmented time-range control that always shows the range in
// effect (a select would read "All" for the default).
export function RangeTabs({ value, options, onChange, tone = 'blue' }: { value: number; options: [number, string][]; onChange: (v: number) => void; tone?: Tone }) {
  return (
    <div className="inline-flex rounded-lg border border-zinc-800 bg-zinc-900/70 p-0.5" role="radiogroup" aria-label="Time range">
      {options.map(([v, label]) => (
        <button key={v} role="radio" aria-checked={value === v} onClick={() => onChange(v)}
          className={`rounded-md px-2.5 py-1.5 text-xs transition-colors ${value === v ? `${TONE[tone].pill} ring-1 font-medium` : 'text-zinc-400 hover:text-zinc-200'}`}>
          {label}
        </button>
      ))}
    </div>
  )
}

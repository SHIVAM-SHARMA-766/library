import {
  ArrowRight, Boxes, ChevronLeft, ChevronRight, Crosshair, Database, ExternalLink, House, Info, Megaphone, Package,
  RotateCcw, Search, ShieldCheck, Users,
} from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import { Link, useLocation, useSearchParams } from 'react-router'
import { cleanText, DOMAINS, platformIcon, tacticLabel, tacticMeta, TONE, useAttackDomain } from '../lib/attack'
import type { Tone } from '../lib/attack'
import type { AttackDomain } from '../api/types'
import { ErrorBox } from './ui'
import { BRAND } from '../lib/brand'

// AttackKit: the shared building blocks of the MITRE knowledge-base explorers
// (ATT&CK, CWE, CAPEC) — the banner + section nav every page sits in, and the
// cards, tables and chips the list/detail pages are assembled from.


export type Crumb = { label: ReactNode; to?: string }
export type NavItem = { to: string; label: string; icon: LucideIcon; active: boolean }

// The MITRE knowledge bases share one banner; a switch in its corner jumps
// between them.
const FRAMEWORKS = [
  { key: 'attack', label: 'ATT&CK', to: '/attack' },
  { key: 'cwe', label: 'CWE', to: '/cwe' },
  { key: 'capec', label: 'CAPEC', to: '/capec' },
  { key: 'd3fend', label: 'D3FEND', to: '/d3fend' },
  { key: 'car', label: 'CAR', to: '/car' },
] as const

// Banner identity per publisher. Non-MITRE pages reuse the frame without the
// MITRE switch.
const BRANDS = {
  mitre: { name: 'MITRE', word: 'text-red-600', art: { main: '#ef4444', light: '#f87171', pale: '#fca5a5' } },
  owasp: { name: 'OWASP', word: 'text-sky-500', art: { main: '#0ea5e9', light: '#38bdf8', pale: '#7dd3fc' } },
  nist: { name: 'NIST', word: 'text-emerald-500', art: { main: '#10b981', light: '#34d399', pale: '#6ee7b7' } },
  opencre: { name: 'OpenCRE', word: 'text-emerald-500', art: { main: '#10b981', light: '#34d399', pale: '#6ee7b7' } },
  kb: { name: 'KB', word: 'text-violet-400', art: { main: '#8b5cf6', light: '#a78bfa', pale: '#c4b5fd' } },
  vuln: { name: 'CVE', word: 'text-amber-400', art: { main: '#f59e0b', light: '#fbbf24', pale: '#fde68a' } },
  threat: { name: 'Threat intel', word: 'text-rose-400', art: { main: '#f43f5e', light: '#fb7185', pale: '#fda4af' } },
  news: { name: 'News', word: 'text-blue-400', art: { main: '#3b82f6', light: '#60a5fa', pale: '#93c5fd' } },
  command: { name: BRAND, word: 'text-cyan-400', art: { main: '#06b6d4', light: '#22d3ee', pale: '#a5f3fc' } },
  advisory: { name: 'Advisories', word: 'text-teal-400', art: { main: '#14b8a6', light: '#2dd4bf', pale: '#99f6e4' } },
} as const

// MitreShell is the frame every knowledge-base page sits in (MITRE frameworks
// and OWASP): banner, section nav (with an optional switch on its right) and
// breadcrumbs.
export function MitreShell({ brand = 'mitre', brandName, mark, art = 'globe', framework, title, subtitle, url, nav, aside, root, crumbs, children }: {
  brand?: keyof typeof BRANDS; brandName?: string; mark?: ReactNode; art?: 'globe' | 'radar' | 'broadcast' | 'shield' | 'pulse' | 'bars'; framework?: (typeof FRAMEWORKS)[number]['key']; title: ReactNode; subtitle?: ReactNode; url?: string
  nav?: NavItem[]; aside?: ReactNode; root: Crumb; crumbs?: Crumb[]; children: ReactNode
}) {
  const b = BRANDS[brand]
  return (
    <div className="space-y-5">
      <header className="overflow-hidden rounded-2xl border border-zinc-800 bg-zinc-950">
        <div className="relative px-5 py-6 sm:px-7">
          {art === 'radar' ? <RadarArt {...b.art} /> : art === 'broadcast' ? <BroadcastArt {...b.art} /> : art === 'shield' ? <ShieldArt {...b.art} /> : art === 'pulse' ? <PulseArt {...b.art} /> : art === 'bars' ? <BarsArt {...b.art} /> : <HeroArt {...b.art} />}
          {framework && (
            <div className="absolute top-3 right-3 z-10 flex gap-1 rounded-lg bg-zinc-950/70 p-0.5 ring-1 ring-zinc-800 backdrop-blur" aria-label="MITRE knowledge base">
              {FRAMEWORKS.map((f) => (
                <Link key={f.key} to={f.to} aria-current={f.key === framework ? 'true' : undefined} className={`rounded-md px-2.5 py-1 text-[11px] font-semibold tracking-wide transition-colors ${f.key === framework ? 'bg-red-600/90 text-white' : 'text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100'}`}>
                  {f.label}
                </Link>
              ))}
            </div>
          )}
          <div className="relative flex flex-col gap-4 sm:flex-row sm:items-center sm:gap-6">
            <div className="flex shrink-0 items-center gap-6">
              {mark ?? <span className={`text-3xl font-black tracking-tight sm:text-4xl ${b.word}`}>{brandName ?? b.name}</span>}
              <span className="hidden h-14 w-px bg-zinc-700 sm:block" />
            </div>
            <div className={`min-w-0 ${framework ? 'sm:pr-64' : ''}`}>
              <h1 className="text-xl font-bold tracking-tight text-white sm:text-2xl">{title}</h1>
              {subtitle && <p className="mt-1 max-w-3xl text-sm text-zinc-400">{subtitle}</p>}
              {url && (
                <a href={url} target="_blank" rel="noreferrer" className="mt-1.5 inline-flex max-w-full items-center gap-1.5 text-sm text-sky-400 hover:text-sky-300">
                  <ExternalLink className="h-3.5 w-3.5 shrink-0" />
                  <span className="truncate">{url}</span>
                </a>
              )}
            </div>
          </div>
        </div>
        {(nav?.length || aside) ? <nav className="flex items-stretch border-t border-zinc-800/80 bg-zinc-950/80">
          <div className="flex min-w-0 flex-1 flex-wrap">
            {(nav ?? []).map((n) => {
              const Icon = n.icon
              return (
                <Link
                  key={n.to}
                  to={n.to}
                  aria-current={n.active ? 'page' : undefined}
                  className={`relative flex shrink-0 items-center gap-2 px-4 py-3 text-sm transition-colors ${n.active ? 'bg-gradient-to-t from-sky-500/15 to-transparent font-medium text-white' : 'text-zinc-400 hover:bg-zinc-900 hover:text-zinc-200'}`}
                >
                  <Icon className={`h-4 w-4 ${n.active ? 'text-sky-400' : ''}`} />
                  {n.label}
                  {n.active && <span className="absolute inset-x-2 bottom-0 h-0.5 rounded-full bg-sky-400" />}
                </Link>
              )
            })}
          </div>
          {aside}
        </nav> : null}
      </header>
      {crumbs && <Crumbs items={[root, ...crumbs]} />}
      {children}
    </div>
  )
}

const ATTACK_NAV: { seg: string; label: string; icon: LucideIcon }[] = [
  { seg: '', label: 'Overview', icon: House },
  { seg: '/tactics', label: 'Tactics', icon: Crosshair },
  { seg: '/techniques', label: 'Techniques', icon: Boxes },
  { seg: '/groups', label: 'Groups', icon: Users },
  { seg: '/software', label: 'Software', icon: Package },
  { seg: '/mitigations', label: 'Mitigations', icon: ShieldCheck },
  { seg: '/campaigns', label: 'Campaigns', icon: Megaphone },
  { seg: '/datasources', label: 'Data Sources', icon: Database },
]

export function AttackShell({ title, subtitle, url, crumbs, children }: {
  title: ReactNode; subtitle?: ReactNode; url?: string; crumbs?: Crumb[]; children: ReactNode
}) {
  const { pathname } = useLocation()
  const { domain, base, label, url: domainUrl } = useAttackDomain()
  const rel = pathname.slice(base.length)
  const isActive = (seg: string) => (seg === '' ? rel === '' || rel === '/' : rel === seg || rel.startsWith(seg + '/'))
  const section = ATTACK_NAV.find((n) => n.seg !== '' && isActive(n.seg))?.seg ?? ''
  const switcher = (
    <div className="flex shrink-0 items-center gap-1 border-l border-zinc-800/80 px-2 sm:px-3" aria-label="ATT&CK matrix">
      {(Object.keys(DOMAINS) as AttackDomain[]).map((d) => (
        <Link key={d} to={DOMAINS[d].base + section} aria-current={d === domain ? 'true' : undefined} className={`rounded-md px-2 py-1 text-xs font-medium transition-colors sm:px-2.5 ${d === domain ? 'bg-sky-500/15 text-sky-200 ring-1 ring-sky-400/40' : 'text-zinc-500 hover:bg-zinc-800 hover:text-zinc-200'}`}>
          {DOMAINS[d].label}
        </Link>
      ))}
    </div>
  )
  return (
    <MitreShell
      framework="attack"
      title={title}
      subtitle={subtitle}
      url={url ?? domainUrl}
      nav={ATTACK_NAV.map((n) => ({ to: base + n.seg, label: n.label, icon: n.icon, active: isActive(n.seg) }))}
      aside={switcher}
      root={{ label: `MITRE ATT&CK ${label}`, to: base }}
      crumbs={crumbs}
    >
      {children}
    </MitreShell>
  )
}

function Crumbs({ items }: { items: Crumb[] }) {
  return (
    <nav aria-label="Breadcrumb" className="-mt-1 text-sm">
      <ol className="flex flex-wrap items-center gap-1.5">
        {items.map((c, i) => (
          <li key={i} className="flex min-w-0 items-center gap-1.5">
            {i > 0 && <ChevronRight className="h-3.5 w-3.5 shrink-0 text-zinc-600" />}
            {c.to && i < items.length - 1
              ? <Link to={c.to} className="truncate text-sky-400 hover:text-sky-300">{c.label}</Link>
              : <span aria-current="page" className="truncate text-zinc-300">{c.label}</span>}
          </li>
        ))}
      </ol>
    </nav>
  )
}

// Decorative banner art: a glowing globe edge with a node network, drawn from
// fixed points so it renders identically every time.
const NODES: [number, number][] = [
  [330, 40], [372, 22], [410, 58], [446, 30], [486, 72], [520, 40], [552, 96], [590, 58], [468, 120], [400, 110],
  [430, 160], [520, 150], [575, 140], [360, 150], [495, 190], [610, 110], [540, 8], [455, 85],
]
const EDGES: [number, number][] = [[0, 1], [1, 2], [2, 3], [3, 5], [2, 17], [17, 4], [4, 6], [5, 7], [6, 12], [4, 8], [8, 9], [9, 2], [8, 10], [10, 13], [8, 11], [11, 12], [11, 14], [7, 15], [5, 16], [12, 15], [9, 13]]

function HeroArt({ main, light, pale }: { main: string; light: string; pale: string }) {
  return (
    <svg aria-hidden className="pointer-events-none absolute inset-y-0 right-0 h-full w-[640px] max-w-[70%] opacity-90" viewBox="0 0 640 200" preserveAspectRatio="xMaxYMid slice">
      <defs>
        <radialGradient id="atk-globe" cx="78%" cy="115%" r="70%">
          <stop offset="0%" stopColor="#1e3a8a" stopOpacity="0.55" />
          <stop offset="55%" stopColor="#0f172a" stopOpacity="0.35" />
          <stop offset="100%" stopColor="#09090b" stopOpacity="0" />
        </radialGradient>
        <linearGradient id="atk-rim" x1="0" x2="1" y1="0" y2="0">
          <stop offset="0%" stopColor={main} stopOpacity="0" />
          <stop offset="45%" stopColor={main} stopOpacity="0.85" />
          <stop offset="100%" stopColor={light} stopOpacity="0.2" />
        </linearGradient>
        <linearGradient id="atk-fade" x1="0" x2="1">
          <stop offset="0%" stopColor="#09090b" stopOpacity="1" />
          <stop offset="35%" stopColor="#09090b" stopOpacity="0" />
        </linearGradient>
      </defs>
      <circle cx="500" cy="330" r="300" fill="url(#atk-globe)" />
      <circle cx="500" cy="330" r="300" fill="none" stroke="url(#atk-rim)" strokeWidth="1.5" />
      <circle cx="500" cy="330" r="250" fill="none" stroke={main} strokeOpacity="0.12" strokeDasharray="2 6" />
      <ellipse cx="500" cy="330" rx="300" ry="120" fill="none" stroke="#38bdf8" strokeOpacity="0.08" />
      <ellipse cx="500" cy="330" rx="140" ry="300" fill="none" stroke="#38bdf8" strokeOpacity="0.08" />
      {EDGES.map(([a, b], i) => (
        <line key={i} x1={NODES[a][0]} y1={NODES[a][1]} x2={NODES[b][0]} y2={NODES[b][1]} stroke={light} strokeOpacity="0.28" strokeWidth="0.8" />
      ))}
      {NODES.map(([x, y], i) => (
        <g key={i}>
          <circle cx={x} cy={y} r={i % 3 === 0 ? 5 : 3.5} fill={main} fillOpacity="0.15" />
          <circle cx={x} cy={y} r={i % 3 === 0 ? 1.8 : 1.2} fill={pale} />
        </g>
      ))}
      <rect width="640" height="200" fill="url(#atk-fade)" />
    </svg>
  )
}

// Radar sweep for the vulnerability-intelligence pages: concentric rings, a
// sweeping beam and a few contacts, drawn from fixed values.
const BLIPS: [number, number, number][] = [[470, 60, 4], [540, 120, 3], [430, 140, 2.5], [585, 70, 3.5], [500, 30, 2], [610, 150, 2.5]]

function RadarArt({ main, light, pale }: { main: string; light: string; pale: string }) {
  return (
    <svg aria-hidden className="pointer-events-none absolute inset-y-0 right-0 h-full w-[640px] max-w-[70%] opacity-90" viewBox="0 0 640 200" preserveAspectRatio="xMaxYMid slice">
      <defs>
        <radialGradient id="vr-glow" cx="80%" cy="50%" r="55%">
          <stop offset="0%" stopColor={main} stopOpacity="0.18" />
          <stop offset="100%" stopColor="#09090b" stopOpacity="0" />
        </radialGradient>
        <linearGradient id="vr-beam" x1="0" x2="1" y1="0" y2="0">
          <stop offset="0%" stopColor={main} stopOpacity="0" />
          <stop offset="100%" stopColor={light} stopOpacity="0.45" />
        </linearGradient>
        <linearGradient id="vr-fade" x1="0" x2="1">
          <stop offset="0%" stopColor="#09090b" stopOpacity="1" />
          <stop offset="40%" stopColor="#09090b" stopOpacity="0" />
        </linearGradient>
      </defs>
      <rect width="640" height="200" fill="url(#vr-glow)" />
      {[40, 80, 120, 160, 200].map((r) => <circle key={r} cx="520" cy="100" r={r} fill="none" stroke={main} strokeOpacity={0.22 - r / 1400} />)}
      <line x1="300" y1="100" x2="640" y2="100" stroke={main} strokeOpacity="0.12" />
      <line x1="520" y1="0" x2="520" y2="200" stroke={main} strokeOpacity="0.12" />
      <path d="M520 100 L700 30 A190 190 0 0 1 700 100 Z" fill="url(#vr-beam)" />
      {BLIPS.map(([x, y, r], i) => (
        <g key={i}>
          <circle cx={x} cy={y} r={r * 2.4} fill={main} fillOpacity="0.15" />
          <circle cx={x} cy={y} r={r} fill={pale} />
        </g>
      ))}
      <rect width="640" height="200" fill="url(#vr-fade)" />
    </svg>
  )
}

// Broadcast for the news pages: a transmitter sending signal waves, with
// headline cards drifting out of it.
const HEADLINES: [number, number, number][] = [[360, 34, 120], [410, 78, 92], [330, 128, 140], [395, 166, 80]]

function BroadcastArt({ main, light, pale }: { main: string; light: string; pale: string }) {
  return (
    <svg aria-hidden className="pointer-events-none absolute inset-y-0 right-0 h-full w-[640px] max-w-[70%] opacity-90" viewBox="0 0 640 200" preserveAspectRatio="xMaxYMid slice">
      <defs>
        <radialGradient id="bc-glow" cx="86%" cy="62%" r="50%">
          <stop offset="0%" stopColor={main} stopOpacity="0.22" />
          <stop offset="100%" stopColor="#09090b" stopOpacity="0" />
        </radialGradient>
        <linearGradient id="bc-fade" x1="0" x2="1">
          <stop offset="0%" stopColor="#09090b" stopOpacity="1" />
          <stop offset="42%" stopColor="#09090b" stopOpacity="0" />
        </linearGradient>
      </defs>
      <rect width="640" height="200" fill="url(#bc-glow)" />
      {/* signal waves */}
      {[26, 52, 80, 110, 142, 176].map((r, i) => (
        <path key={r} d={`M${560 - r} ${125} A${r} ${r} 0 0 1 ${560 + r} ${125}`} fill="none" stroke={i % 2 ? light : main} strokeOpacity={0.5 - i * 0.07} strokeWidth={i === 0 ? 1.6 : 1} strokeDasharray={i > 2 ? '3 5' : undefined} />
      ))}
      {/* mast */}
      <path d="M560 125 L548 200 M560 125 L572 200 M552 170 L568 170 M550 185 L570 185" stroke={main} strokeOpacity="0.55" strokeWidth="1.2" fill="none" />
      <circle cx="560" cy="125" r="9" fill={main} fillOpacity="0.2" />
      <circle cx="560" cy="125" r="3.5" fill={pale} />
      {/* headline cards */}
      {HEADLINES.map(([x, y, w], i) => (
        <g key={i} opacity={0.9 - i * 0.12}>
          <rect x={x} y={y - 9} width={w} height="18" rx="4" fill={main} fillOpacity="0.08" stroke={main} strokeOpacity="0.3" />
          <circle cx={x + 9} cy={y} r="3" fill={i === 0 ? '#f87171' : light} fillOpacity="0.85" />
          <rect x={x + 18} y={y - 3} width={w * 0.62} height="2.5" rx="1.25" fill={pale} fillOpacity="0.55" />
          <rect x={x + 18} y={y + 2} width={w * 0.38} height="2" rx="1" fill={pale} fillOpacity="0.25" />
          <line x1={x + w} y1={y} x2={548} y2={125} stroke={main} strokeOpacity="0.12" strokeDasharray="2 4" />
        </g>
      ))}
      <rect width="640" height="200" fill="url(#bc-fade)" />
    </svg>
  )
}

// Shield for the advisory pages: a honeycomb of bulletins, a few flagged,
// around a shield with a pulse line.
function hexPath(cx: number, cy: number, r: number) {
  return Array.from({ length: 6 }, (_, i) => {
    const a = (Math.PI / 3) * i + Math.PI / 6
    return `${i ? 'L' : 'M'}${(cx + r * Math.cos(a)).toFixed(1)} ${(cy + r * Math.sin(a)).toFixed(1)}`
  }).join(' ') + 'Z'
}
const HEXES: [number, number][] = []
for (let row = 0; row < 6; row++) for (let col = 0; col < 9; col++) HEXES.push([340 + col * 34 + (row % 2) * 17, 8 + row * 30])
const FLAGGED = new Set([5, 12, 22, 31, 40, 47])

function ShieldArt({ main, light, pale }: { main: string; light: string; pale: string }) {
  return (
    <svg aria-hidden className="pointer-events-none absolute inset-y-0 right-0 h-full w-[640px] max-w-[70%] opacity-90" viewBox="0 0 640 200" preserveAspectRatio="xMaxYMid slice">
      <defs>
        <radialGradient id="sh-glow" cx="80%" cy="50%" r="50%">
          <stop offset="0%" stopColor={main} stopOpacity="0.2" />
          <stop offset="100%" stopColor="#09090b" stopOpacity="0" />
        </radialGradient>
        <linearGradient id="sh-fade" x1="0" x2="1">
          <stop offset="0%" stopColor="#09090b" stopOpacity="1" />
          <stop offset="45%" stopColor="#09090b" stopOpacity="0" />
        </linearGradient>
      </defs>
      <rect width="640" height="200" fill="url(#sh-glow)" />
      {HEXES.map(([x, y], i) => (
        <path key={i} d={hexPath(x, y, 16)} fill={FLAGGED.has(i) ? (i % 2 ? '#f59e0b' : '#ef4444') : main} fillOpacity={FLAGGED.has(i) ? 0.22 : 0.04} stroke={FLAGGED.has(i) ? (i % 2 ? '#fbbf24' : '#f87171') : main} strokeOpacity={FLAGGED.has(i) ? 0.55 : 0.18} />
      ))}
      <path d="M510 40 L560 56 L560 102 C560 132 538 152 510 164 C482 152 460 132 460 102 L460 56 Z" fill="#09090b" fillOpacity="0.75" stroke={light} strokeOpacity="0.7" strokeWidth="1.5" />
      <path d="M470 104 L490 104 L498 88 L508 122 L518 96 L524 104 L550 104" fill="none" stroke={pale} strokeWidth="1.8" strokeLinejoin="round" strokeLinecap="round" />
      <rect width="640" height="200" fill="url(#sh-fade)" />
    </svg>
  )
}

// Pulse for the dashboard: a dotted grid of module nodes joined to a hub,
// with a heartbeat line running through it.
const MODULES: [number, number, string][] = [[380, 46, '#f59e0b'], [450, 150, '#f43f5e'], [600, 40, '#3b82f6'], [610, 160, '#14b8a6'], [330, 120, '#8b5cf6']]

function PulseArt({ main, light, pale }: { main: string; light: string; pale: string }) {
  return (
    <svg aria-hidden className="pointer-events-none absolute inset-y-0 right-0 h-full w-[640px] max-w-[70%] opacity-90" viewBox="0 0 640 200" preserveAspectRatio="xMaxYMid slice">
      <defs>
        <radialGradient id="pl-glow" cx="80%" cy="50%" r="55%">
          <stop offset="0%" stopColor={main} stopOpacity="0.2" />
          <stop offset="100%" stopColor="#09090b" stopOpacity="0" />
        </radialGradient>
        <linearGradient id="pl-line" x1="0" x2="1">
          <stop offset="0%" stopColor={main} stopOpacity="0" />
          <stop offset="60%" stopColor={light} stopOpacity="0.9" />
          <stop offset="100%" stopColor={pale} stopOpacity="0.5" />
        </linearGradient>
        <linearGradient id="pl-fade" x1="0" x2="1">
          <stop offset="0%" stopColor="#09090b" stopOpacity="1" />
          <stop offset="42%" stopColor="#09090b" stopOpacity="0" />
        </linearGradient>
      </defs>
      <rect width="640" height="200" fill="url(#pl-glow)" />
      {Array.from({ length: 13 }, (_, c) => Array.from({ length: 6 }, (_, r) => <circle key={`${c}-${r}`} cx={300 + c * 28} cy={18 + r * 33} r="1" fill={main} fillOpacity="0.28" />))}
      {MODULES.map(([x, y, color], i) => (
        <g key={i}>
          <line x1={x} y1={y} x2={520} y2={100} stroke={color} strokeOpacity="0.28" strokeDasharray="2 4" />
          <circle cx={x} cy={y} r="9" fill={color} fillOpacity="0.14" stroke={color} strokeOpacity="0.5" />
          <circle cx={x} cy={y} r="2.5" fill={color} />
        </g>
      ))}
      <circle cx="520" cy="100" r="22" fill={main} fillOpacity="0.1" stroke={light} strokeOpacity="0.5" />
      <circle cx="520" cy="100" r="5" fill={pale} />
      <path d="M300 100 L420 100 L436 100 L446 70 L458 132 L470 84 L480 108 L488 100 L640 100" fill="none" stroke="url(#pl-line)" strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" />
      <rect width="640" height="200" fill="url(#pl-fade)" />
    </svg>
  )
}

// Bars for the operator dashboard: rising columns with a trend line and a
// target marker — "your numbers".
const BARS = [38, 52, 44, 66, 58, 80, 72, 96, 88, 118, 104, 132]

function BarsArt({ main, light, pale }: { main: string; light: string; pale: string }) {
  const pts = BARS.map((h, i) => `${352 + i * 24 + 8},${190 - h - 8}`).join(' ')
  return (
    <svg aria-hidden className="pointer-events-none absolute inset-y-0 right-0 h-full w-[640px] max-w-[70%] opacity-90" viewBox="0 0 640 200" preserveAspectRatio="xMaxYMid slice">
      <defs>
        <linearGradient id="br-col" x1="0" x2="0" y1="0" y2="1">
          <stop offset="0%" stopColor={light} stopOpacity="0.55" />
          <stop offset="100%" stopColor={main} stopOpacity="0.05" />
        </linearGradient>
        <linearGradient id="br-fade" x1="0" x2="1">
          <stop offset="0%" stopColor="#09090b" stopOpacity="1" />
          <stop offset="42%" stopColor="#09090b" stopOpacity="0" />
        </linearGradient>
      </defs>
      {[50, 90, 130, 170].map((y) => <line key={y} x1="330" y1={y} x2="640" y2={y} stroke={main} strokeOpacity="0.1" strokeDasharray="2 5" />)}
      {BARS.map((h, i) => <rect key={i} x={352 + i * 24} y={190 - h} width="16" height={h} rx="3" fill="url(#br-col)" stroke={main} strokeOpacity="0.25" />)}
      <polyline points={pts} fill="none" stroke={pale} strokeWidth="1.6" strokeLinejoin="round" />
      {BARS.map((h, i) => (i % 3 === 2 ? <circle key={i} cx={352 + i * 24 + 8} cy={190 - h - 8} r="2.5" fill={pale} /> : null))}
      <circle cx={352 + 11 * 24 + 8} cy={190 - 132 - 8} r="8" fill={main} fillOpacity="0.2" stroke={light} strokeOpacity="0.7" />
      <rect width="640" height="200" fill="url(#br-fade)" />
    </svg>
  )
}

// --- cards ---------------------------------------------------------------------

export function IconTile({ icon: Icon, tone, size = 'md' }: { icon: LucideIcon; tone: Tone; size?: 'sm' | 'md' | 'lg' | 'xl' }) {
  const box = { sm: 'h-8 w-8 rounded-lg', md: 'h-11 w-11 rounded-xl', lg: 'h-14 w-14 rounded-2xl', xl: 'h-20 w-20 rounded-2xl' }[size]
  const ico = { sm: 'h-4 w-4', md: 'h-5 w-5', lg: 'h-7 w-7', xl: 'h-10 w-10' }[size]
  return (
    <span className={`flex shrink-0 items-center justify-center ring-1 ${box} ${TONE[tone].tile}`}>
      <Icon className={`${ico} ${TONE[tone].text}`} />
    </span>
  )
}

export function StatCard({ icon, tone, value, label, to }: { icon: LucideIcon; tone: Tone; value: ReactNode; label: string; to?: string }) {
  const body = (
    <div className={`flex h-full items-center gap-4 rounded-xl border border-zinc-800 bg-zinc-900/50 px-4 py-4 transition-colors ${to ? 'hover:border-zinc-700 hover:bg-zinc-900' : ''}`}>
      <IconTile icon={icon} tone={tone} />
      <div className="min-w-0">
        <div className="text-2xl font-bold tracking-tight text-white">{value}</div>
        <div className="text-sm leading-snug text-zinc-400">{label}</div>
      </div>
    </div>
  )
  return to ? <Link to={to} className="block">{body}</Link> : body
}

// AboutCard is the short note that goes with a row of StatCards. It takes a
// slim line of its own under the cards, so its text never squeezes or
// stretches them. Next to a single StatCard there is room for it: `beside`.
export function AboutCard({ title, children, href, icon: Icon = Info, beside }: { title: string; children: ReactNode; href?: string; icon?: LucideIcon; beside?: boolean }) {
  return (
    <div className={`flex min-w-0 flex-col gap-x-4 gap-y-2 rounded-xl border border-l-4 border-zinc-800 border-l-sky-500 bg-sky-500/[0.04] px-4 py-3 sm:flex-row sm:items-center ${beside ? '' : 'col-span-full'}`}>
      <div className="flex min-w-0 flex-1 gap-3">
        <Icon className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" />
        <p className="min-w-0 text-sm text-zinc-400"><span className="font-semibold text-zinc-100">{title}.</span> {children}</p>
      </div>
      {href && <div className="shrink-0 pl-7 sm:pl-0"><ActionLink href={href}>Learn more</ActionLink></div>}
    </div>
  )
}

export function Panel({ title, icon: Icon, action, children, flush, className = '' }: {
  title: ReactNode; icon?: LucideIcon; action?: ReactNode; children: ReactNode; flush?: boolean; className?: string
}) {
  return (
    <section className={`min-w-0 rounded-xl border border-zinc-800 bg-zinc-900/40 ${className}`}>
      <div className="flex items-center gap-2.5 border-b border-zinc-800/70 px-5 py-3.5">
        {Icon ? <Icon className="h-[18px] w-[18px] shrink-0 text-sky-400" /> : <span className="h-4 w-1 shrink-0 rounded-full bg-sky-500" />}
        <h2 className="min-w-0 flex-1 truncate text-[15px] font-semibold text-zinc-100">{title}</h2>
        {action}
      </div>
      <div className={flush ? '' : 'p-5'}>{children}</div>
    </section>
  )
}

export function ActionLink({ to, href, onClick, children }: { to?: string; href?: string; onClick?: () => void; children: ReactNode }) {
  const cls = 'inline-flex shrink-0 items-center gap-1 rounded-md border border-sky-500/40 px-2.5 py-1 text-xs font-medium text-sky-300 transition-colors hover:bg-sky-500/10'
  const inner = <>{children}{href ? <ExternalLink className="h-3 w-3" /> : <ArrowRight className="h-3 w-3" />}</>
  if (href) return <a href={href} target="_blank" rel="noreferrer" className={cls}>{inner}</a>
  if (to) return <Link to={to} className={cls}>{inner}</Link>
  return <button type="button" onClick={onClick} className={cls}>{inner}</button>
}

export function Prose({ text, className = '' }: { text?: string; className?: string }) {
  const paras = cleanText(text).split(/\n{2,}/).filter(Boolean)
  if (paras.length === 0) return <p className="text-sm text-zinc-500">No description published.</p>
  return (
    <div className={`space-y-3 text-sm leading-relaxed text-zinc-300 ${className}`}>
      {paras.map((p, i) => <p key={i} className="whitespace-pre-line">{p}</p>)}
    </div>
  )
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="py-10 text-center text-sm text-zinc-500">{children}</p>
}

export function ErrorPanel({ error }: { error: unknown }) {
  return <ErrorBox error={error} />
}

export function Loading() {
  return (
    <div className="space-y-3">
      <div className="h-24 animate-pulse rounded-xl bg-zinc-900/60" />
      <div className="h-64 animate-pulse rounded-xl bg-zinc-900/40" />
    </div>
  )
}

// --- chips --------------------------------------------------------------------

export function TacticPill({ shortname, to }: { shortname: string; to?: string }) {
  const m = tacticMeta(shortname)
  const cls = `inline-flex items-center whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${TONE[m.tone].pill}`
  return to ? <Link to={to} className={`${cls} hover:brightness-125`}>{tacticLabel(shortname)}</Link> : <span className={cls}>{tacticLabel(shortname)}</span>
}

export function PlatformIcons({ platforms, max = 4 }: { platforms?: string[]; max?: number }) {
  if (!platforms?.length) return <span className="text-zinc-600">—</span>
  const shown = platforms.slice(0, max)
  return (
    <span className="inline-flex items-center gap-1.5" title={platforms.join(', ')}>
      {shown.map((p) => {
        const Icon = platformIcon(p)
        return <Icon key={p} aria-label={p} className="h-4 w-4 text-sky-300/90" />
      })}
      {platforms.length > max && <span className="text-xs text-zinc-500">+{platforms.length - max}</span>}
    </span>
  )
}

export function PlatformChips({ platforms }: { platforms?: string[] }) {
  if (!platforms?.length) return null
  return (
    <div className="flex flex-wrap gap-1.5">
      {platforms.map((p) => {
        const Icon = platformIcon(p)
        return (
          <span key={p} className="inline-flex items-center gap-1.5 rounded-lg bg-zinc-800/70 px-2.5 py-1 text-xs text-zinc-200 ring-1 ring-zinc-700/60">
            <Icon className="h-3.5 w-3.5 text-sky-300" />{p}
          </span>
        )
      })}
    </div>
  )
}

export function CountBadge({ n, suffix }: { n: number; suffix?: string }) {
  return (
    <span className="inline-flex items-center whitespace-nowrap rounded-full bg-sky-500/10 px-2.5 py-0.5 text-xs font-semibold text-sky-300 tabular-nums ring-1 ring-sky-500/25">
      {n.toLocaleString()}{suffix && <span className="ml-1 font-normal">{suffix}</span>}
    </span>
  )
}

export function IdLink({ to, children }: { to: string; children: ReactNode }) {
  return <Link to={to} className="font-mono text-sm font-medium whitespace-nowrap text-sky-400 hover:text-sky-300">{children}</Link>
}

export function ViewDetails({ to }: { to: string }) {
  return (
    <Link to={to} className="inline-flex items-center gap-1 whitespace-nowrap rounded-md border border-sky-500/40 px-2.5 py-1 text-xs font-medium text-sky-300 transition-colors hover:bg-sky-500/10">
      View details <ArrowRight className="h-3 w-3" />
    </Link>
  )
}

export function Chip({ children, tone = 'zinc', to }: { children: ReactNode; tone?: Tone; to?: string }) {
  const cls = `inline-flex items-center gap-1 whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${TONE[tone].pill}`
  return to ? <Link to={to} className={`${cls} hover:brightness-125`}>{children}</Link> : <span className={cls}>{children}</span>
}

// --- toolbar ------------------------------------------------------------------

export function Toolbar({ query, onQuery, placeholder, onClear, canClear, children }: {
  query: string; onQuery: (v: string) => void; placeholder: string; onClear: () => void; canClear: boolean; children?: ReactNode
}) {
  return (
    <div className="space-y-3">
      <div className="flex gap-3">
        <div className="relative min-w-0 flex-1">
          <Search className="pointer-events-none absolute top-1/2 left-3.5 h-4 w-4 -translate-y-1/2 text-zinc-500" />
          <input
            value={query}
            onChange={(e) => onQuery(e.target.value)}
            placeholder={placeholder}
            className="w-full rounded-xl border border-zinc-800 bg-zinc-900/70 py-2.5 pr-3 pl-10 text-sm text-zinc-200 placeholder-zinc-600 focus:border-sky-400/50 focus:ring-1 focus:ring-sky-400/20 focus:outline-none"
          />
        </div>
        <button
          type="button"
          onClick={onClear}
          disabled={!canClear}
          className="inline-flex shrink-0 items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900/70 px-4 text-sm font-medium text-sky-300 transition-colors hover:border-sky-500/40 disabled:cursor-default disabled:text-zinc-600 disabled:hover:border-zinc-800"
        >
          <RotateCcw className="h-4 w-4" /><span className="hidden sm:inline">Clear filters</span>
        </button>
      </div>
      {children && <div className="flex flex-wrap gap-2">{children}</div>}
    </div>
  )
}

export function FilterSelect({ label, value, onChange, options }: {
  label: string; value: string; onChange: (v: string) => void; options: { value: string; label: string }[]
}) {
  return (
    <label className={`relative inline-flex max-w-full items-center rounded-lg border bg-zinc-900/70 text-sm transition-colors ${value ? 'border-sky-500/50 text-sky-200' : 'border-zinc-800 text-zinc-300'}`}>
      <span className="pointer-events-none shrink-0 pl-3 text-zinc-500">{label}:</span>
      <select value={value} onChange={(e) => onChange(e.target.value)} className="min-w-0 cursor-pointer appearance-none truncate bg-transparent py-2 pr-8 pl-1.5 focus:outline-none">
        <option value="" className="bg-zinc-900">All</option>
        {options.map((o) => <option key={o.value} value={o.value} className="bg-zinc-900">{o.label}</option>)}
      </select>
      <ChevronRight className="pointer-events-none absolute right-2.5 h-3.5 w-3.5 rotate-90 text-zinc-500" />
    </label>
  )
}

// --- tables -------------------------------------------------------------------

export function usePaged<T>(items: T[], initialSize = 25) {
  const [page, setPage] = useState(1)
  const [size, setSize] = useState(initialSize)
  const pages = Math.max(1, Math.ceil(items.length / size))
  const current = Math.min(page, pages)
  const slice = useMemo(() => items.slice((current - 1) * size, current * size), [items, current, size])
  return { page: current, pages, size, slice, total: items.length, setPage, setSize: (n: number) => { setSize(n); setPage(1) } }
}

export function Table({ columns, children }: { columns: { label: string; className?: string }[]; children: ReactNode }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead>
          <tr className="border-b border-zinc-800 bg-zinc-900/60">
            {columns.map((c, i) => <th key={i} className={`px-4 py-3 text-[13px] font-semibold whitespace-nowrap text-zinc-300 ${c.className ?? ''}`}>{c.label}</th>)}
          </tr>
        </thead>
        <tbody className="divide-y divide-zinc-800/70">{children}</tbody>
      </table>
    </div>
  )
}

export const ROW = 'transition-colors hover:bg-sky-500/[0.035]'
export const TD = 'px-4 py-3 align-middle'

export function Pager({ page, pages, size, total, noun, setPage, setSize }: {
  page: number; pages: number; size: number; total: number; noun: string; setPage: (n: number) => void; setSize: (n: number) => void
}) {
  if (total === 0) return null
  const from = (page - 1) * size + 1
  const to = Math.min(total, page * size)
  const nums = pageWindow(page, pages)
  const btn = 'flex h-8 min-w-8 items-center justify-center rounded-lg border px-2 text-sm tabular-nums transition-colors'
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-zinc-800/70 px-4 py-3">
      <span className="text-sm text-zinc-400">Showing {from.toLocaleString()}–{to.toLocaleString()} of {total.toLocaleString()} {noun}</span>
      <div className="flex items-center gap-1.5">
        <button type="button" aria-label="Previous page" disabled={page <= 1} onClick={() => setPage(page - 1)} className={`${btn} border-zinc-800 text-zinc-400 hover:bg-zinc-800 disabled:opacity-40 disabled:hover:bg-transparent`}><ChevronLeft className="h-4 w-4" /></button>
        {nums.map((n, i) => n === 0
          ? <span key={`gap${i}`} className="px-1 text-zinc-600">…</span>
          : <button key={n} type="button" onClick={() => setPage(n)} aria-current={n === page ? 'page' : undefined} className={`${btn} ${n === page ? 'border-sky-500 bg-sky-500 font-semibold text-white' : 'border-zinc-800 text-zinc-300 hover:bg-zinc-800'}`}>{n}</button>)}
        <button type="button" aria-label="Next page" disabled={page >= pages} onClick={() => setPage(page + 1)} className={`${btn} border-zinc-800 text-zinc-400 hover:bg-zinc-800 disabled:opacity-40 disabled:hover:bg-transparent`}><ChevronRight className="h-4 w-4" /></button>
        <select value={size} onChange={(e) => setSize(Number(e.target.value))} aria-label="Rows per page" className="ml-1 h-8 cursor-pointer rounded-lg border border-zinc-800 bg-zinc-900 px-2 text-sm text-zinc-300 focus:outline-none">
          {[10, 25, 50, 100].map((n) => <option key={n} value={n}>{n} / page</option>)}
        </select>
      </div>
    </div>
  )
}

function pageWindow(page: number, pages: number): number[] {
  if (pages <= 7) return Array.from({ length: pages }, (_, i) => i + 1)
  const out = new Set([1, pages, page - 1, page, page + 1])
  if (page <= 3) [2, 3, 4].forEach((n) => out.add(n))
  if (page >= pages - 2) [pages - 3, pages - 2, pages - 1].forEach((n) => out.add(n))
  const sorted = [...out].filter((n) => n >= 1 && n <= pages).sort((a, b) => a - b)
  const res: number[] = []
  sorted.forEach((n, i) => { if (i > 0 && n - sorted[i - 1] > 1) res.push(0); res.push(n) })
  return res
}

// --- detail pages -------------------------------------------------------------

export function DetailHero({ icon, tone, title, badges, description, children, side }: {
  icon: LucideIcon; tone: Tone; title: ReactNode; badges?: ReactNode; description?: string; children?: ReactNode; side?: ReactNode
}) {
  const desc = cleanText(description).split(/\n{2,}/)[0]
  return (
    <div className={`grid gap-4 ${side ? 'xl:grid-cols-[minmax(0,1fr)_24rem]' : ''}`}>
      <div className="flex min-w-0 flex-col gap-5 rounded-xl border border-zinc-800 bg-gradient-to-br from-zinc-900/80 to-zinc-950 p-5 sm:flex-row">
        <IconTile icon={icon} tone={tone} size="xl" />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-2xl font-bold tracking-tight text-white">{title}</h1>
            {badges}
          </div>
          {desc && <p className="mt-2 line-clamp-3 max-w-3xl text-sm leading-relaxed text-zinc-400">{desc}</p>}
          {children && <div className="mt-3">{children}</div>}
        </div>
      </div>
      {side}
    </div>
  )
}

export function SideCard({ icon: Icon = Info, title, children, action }: { icon?: LucideIcon; title: string; children: ReactNode; action?: ReactNode }) {
  return (
    <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-5">
      <div className="flex items-center gap-2.5">
        <Icon className="h-5 w-5 text-sky-400" />
        <span className="flex-1 text-sm font-semibold text-zinc-100">{title}</span>
        {action}
      </div>
      <div className="mt-3">{children}</div>
    </div>
  )
}

export function FactList({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[auto_1fr] gap-x-5 gap-y-2 text-sm">
      {rows.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-zinc-500">{k}</dt>
          <dd className="min-w-0 text-zinc-200">{v}</dd>
        </div>
      ))}
    </dl>
  )
}

export type SectionTab = { key: string; label: string; icon: LucideIcon; count?: number }

export function useTab(tabs: SectionTab[]) {
  const [params, setParams] = useSearchParams()
  const raw = params.get('tab')
  const active = tabs.some((t) => t.key === raw) ? raw! : tabs[0].key
  const set = (key: string) => setParams((p) => {
    const n = new URLSearchParams(p)
    if (key === tabs[0].key) n.delete('tab'); else n.set('tab', key)
    return n
  }, { replace: true })
  return [active, set] as const
}

export function SectionTabs({ tabs, active, onChange }: { tabs: SectionTab[]; active: string; onChange: (k: string) => void }) {
  return (
    <div role="tablist" className="flex gap-2 overflow-x-auto border-b border-zinc-800 pb-3">
      {tabs.map((t) => {
        const on = t.key === active
        const Icon = t.icon
        return (
          <button
            key={t.key}
            type="button"
            role="tab"
            aria-selected={on}
            onClick={() => onChange(t.key)}
            className={`flex shrink-0 items-center gap-2 rounded-lg px-4 py-2 text-sm transition-colors ${on ? 'bg-sky-500/15 font-medium text-white ring-1 ring-sky-400/50' : 'bg-zinc-900/60 text-zinc-400 ring-1 ring-zinc-800 hover:text-zinc-200'}`}
          >
            <Icon className={`h-4 w-4 ${on ? 'text-sky-400' : ''}`} />
            {t.label}
            {t.count !== undefined && <span className={`rounded-full px-1.5 text-[11px] tabular-nums ${on ? 'bg-sky-500/25 text-sky-100' : 'bg-zinc-800 text-zinc-500'}`}>{t.count}</span>}
          </button>
        )
      })}
    </div>
  )
}

// LinkRows: a compact list of related entities for sidebars.
export function LinkRows({ items, icon, tone, limit = 6, empty = 'None recorded.' }: {
  items: { to: string; id: string; name: string }[]; icon: LucideIcon; tone: Tone; limit?: number; empty?: string
}) {
  if (items.length === 0) return <p className="text-sm text-zinc-500">{empty}</p>
  const Icon = icon
  return (
    <ul className="space-y-1">
      {items.slice(0, limit).map((it) => (
        <li key={it.id}>
          <Link to={it.to} className="group flex items-center gap-3 rounded-lg px-2 py-1.5 transition-colors hover:bg-zinc-800/60">
            <Icon className={`h-4 w-4 shrink-0 ${TONE[tone].text}`} />
            <span className="font-mono text-xs text-sky-400">{it.id}</span>
            <span className="min-w-0 flex-1 truncate text-sm text-zinc-200 group-hover:text-white">{it.name}</span>
          </Link>
        </li>
      ))}
      {items.length > limit && <li className="px-2 pt-1 text-xs text-zinc-500">+{items.length - limit} more</li>}
    </ul>
  )
}

export function ExtLink({ href, children }: { href: string; children: ReactNode }) {
  return (
    <a href={href} target="_blank" rel="noreferrer" className="flex items-center justify-between gap-3 rounded-lg px-2 py-1.5 text-sm text-zinc-200 transition-colors hover:bg-zinc-800/60 hover:text-sky-300">
      <span className="truncate">{children}</span>
      <ExternalLink className="h-4 w-4 shrink-0 text-sky-400" />
    </a>
  )
}

// BarList: labelled horizontal bars for a breakdown. Bars carry the colour,
// labels and values stay in text ink; rows link through when given `to`.
export function BarList({ rows, labelWidth = '9rem' }: { rows: { label: string; value: number; tone?: Tone; to?: string; icon?: LucideIcon }[]; labelWidth?: string }) {
  const max = Math.max(1, ...rows.map((r) => r.value))
  return (
    <ul className="space-y-1">
      {rows.map((r) => {
        const Icon = r.icon
        const inner = (
          <>
            <span className="flex min-w-0 items-center gap-2 text-zinc-300">
              {Icon && <Icon className={`h-3.5 w-3.5 shrink-0 ${TONE[r.tone ?? 'sky'].text}`} />}
              <span className="truncate">{r.label}</span>
            </span>
            <span className="h-2.5 overflow-hidden rounded-full bg-zinc-800/80">
              <span className={`block h-full rounded-full ${TONE[r.tone ?? 'sky'].bar}`} style={{ width: `${(r.value / max) * 100}%` }} />
            </span>
            <span className="text-right text-zinc-300 tabular-nums">{r.value.toLocaleString()}</span>
          </>
        )
        const cls = 'grid items-center gap-3 rounded-md px-1.5 py-1 text-sm'
        const style = { gridTemplateColumns: `${labelWidth} 1fr 3.5rem` }
        return (
          <li key={r.label}>
            {r.to
              ? <Link to={r.to} className={`${cls} transition-colors hover:bg-zinc-800/50`} style={style} title={`${r.label}: ${r.value}`}>{inner}</Link>
              : <div className={cls} style={style} title={`${r.label}: ${r.value}`}>{inner}</div>}
          </li>
        )
      })}
    </ul>
  )
}

import { useQuery } from '@tanstack/react-query'
import {
  Apple, AppWindow, Boxes, Cloud, CloudUpload, Container, Crosshair, Crown, Database, DoorOpen, EyeOff, Factory,
  Fingerprint, KeyRound, Laptop, Megaphone, Move, Network, Package, Play, Radar, RadioTower, RefreshCw, Search,
  Server, Shield, ShieldAlert, ShieldCheck, ShieldHalf, ShieldOff, Smartphone, SquareTerminal, Users, Wrench, Zap,
} from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { useMemo } from 'react'
import { useLocation } from 'react-router'
import { api } from '../api/client'
import type { AttackDomain } from '../api/types'

// Each ATT&CK matrix lives under its own route prefix; pages read the domain
// from the URL so one set of pages serves Enterprise, ICS and Mobile.
export const DOMAINS: Record<AttackDomain, { base: string; label: string; blurb: string; url: string }> = {
  enterprise: { base: '/attack', label: 'Enterprise', url: 'https://attack.mitre.org/matrices/enterprise/', blurb: 'Windows, macOS, Linux, cloud, network and container environments.' },
  ics: { base: '/attack/ics', label: 'ICS', url: 'https://attack.mitre.org/matrices/ics/', blurb: 'Industrial control systems — SCADA, PLCs, safety systems and field devices.' },
  mobile: { base: '/attack/mobile', label: 'Mobile', url: 'https://attack.mitre.org/matrices/mobile/', blurb: 'Android and iOS devices — device access, data collection and network effects.' },
}

export function domainOf(pathname: string): AttackDomain {
  if (pathname === '/attack/ics' || pathname.startsWith('/attack/ics/')) return 'ics'
  if (pathname === '/attack/mobile' || pathname.startsWith('/attack/mobile/')) return 'mobile'
  return 'enterprise'
}

export function useAttackDomain() {
  const { pathname } = useLocation()
  const domain = domainOf(pathname)
  return { domain, ...DOMAINS[domain] }
}

// useAttackNames resolves ATT&CK entity ids to display names from the cached
// matrix + software/group lists of the current domain.
export function useAttackNames() {
  const { domain } = useAttackDomain()
  const matrix = useQuery({ queryKey: ['attack-matrix', domain], queryFn: () => api.attackMatrix(domain) })
  const software = useQuery({ queryKey: ['attack-software-list', domain], queryFn: () => api.attackSoftwareList(domain) })
  const groups = useQuery({ queryKey: ['attack-groups-list', domain], queryFn: () => api.attackGroups(domain) })

  const technique = useMemo(() => new Map((matrix.data?.techniques ?? []).map((t) => [t.id, t.name])), [matrix.data])
  const sw = useMemo(() => new Map((software.data?.items ?? []).map((s) => [s.id, s.name])), [software.data])
  const group = useMemo(() => new Map((groups.data?.items ?? []).map((g) => [g.id, g.name])), [groups.data])

  return { technique, sw, group }
}

// Static class strings per tone — Tailwind only ships classes it can see whole.
export type Tone = 'red' | 'orange' | 'amber' | 'yellow' | 'green' | 'emerald' | 'teal' | 'cyan' | 'sky' | 'blue' | 'indigo' | 'violet' | 'purple' | 'fuchsia' | 'pink' | 'rose' | 'zinc'

export const TONE: Record<Tone, { text: string; tile: string; pill: string; bar: string }> = {
  red: { text: 'text-red-400', tile: 'bg-red-500/10 ring-red-500/25', pill: 'bg-red-500/10 text-red-300 ring-red-400/30', bar: 'bg-red-500' },
  orange: { text: 'text-orange-400', tile: 'bg-orange-500/10 ring-orange-500/25', pill: 'bg-orange-500/10 text-orange-300 ring-orange-400/30', bar: 'bg-orange-500' },
  amber: { text: 'text-amber-400', tile: 'bg-amber-500/10 ring-amber-500/25', pill: 'bg-amber-500/10 text-amber-300 ring-amber-400/30', bar: 'bg-amber-500' },
  yellow: { text: 'text-yellow-400', tile: 'bg-yellow-500/10 ring-yellow-500/25', pill: 'bg-yellow-500/10 text-yellow-300 ring-yellow-400/30', bar: 'bg-yellow-500' },
  green: { text: 'text-green-400', tile: 'bg-green-500/10 ring-green-500/25', pill: 'bg-green-500/10 text-green-300 ring-green-400/30', bar: 'bg-green-500' },
  emerald: { text: 'text-emerald-400', tile: 'bg-emerald-500/10 ring-emerald-500/25', pill: 'bg-emerald-500/10 text-emerald-300 ring-emerald-400/30', bar: 'bg-emerald-500' },
  teal: { text: 'text-teal-400', tile: 'bg-teal-500/10 ring-teal-500/25', pill: 'bg-teal-500/10 text-teal-300 ring-teal-400/30', bar: 'bg-teal-500' },
  cyan: { text: 'text-cyan-400', tile: 'bg-cyan-500/10 ring-cyan-500/25', pill: 'bg-cyan-500/10 text-cyan-300 ring-cyan-400/30', bar: 'bg-cyan-500' },
  sky: { text: 'text-sky-400', tile: 'bg-sky-500/10 ring-sky-500/25', pill: 'bg-sky-500/10 text-sky-300 ring-sky-400/30', bar: 'bg-sky-500' },
  blue: { text: 'text-blue-400', tile: 'bg-blue-500/10 ring-blue-500/25', pill: 'bg-blue-500/10 text-blue-300 ring-blue-400/30', bar: 'bg-blue-500' },
  indigo: { text: 'text-indigo-400', tile: 'bg-indigo-500/10 ring-indigo-500/25', pill: 'bg-indigo-500/10 text-indigo-300 ring-indigo-400/30', bar: 'bg-indigo-500' },
  violet: { text: 'text-violet-400', tile: 'bg-violet-500/10 ring-violet-500/25', pill: 'bg-violet-500/10 text-violet-300 ring-violet-400/30', bar: 'bg-violet-500' },
  purple: { text: 'text-purple-400', tile: 'bg-purple-500/10 ring-purple-500/25', pill: 'bg-purple-500/10 text-purple-300 ring-purple-400/30', bar: 'bg-purple-500' },
  fuchsia: { text: 'text-fuchsia-400', tile: 'bg-fuchsia-500/10 ring-fuchsia-500/25', pill: 'bg-fuchsia-500/10 text-fuchsia-300 ring-fuchsia-400/30', bar: 'bg-fuchsia-500' },
  pink: { text: 'text-pink-400', tile: 'bg-pink-500/10 ring-pink-500/25', pill: 'bg-pink-500/10 text-pink-300 ring-pink-400/30', bar: 'bg-pink-500' },
  rose: { text: 'text-rose-400', tile: 'bg-rose-500/10 ring-rose-500/25', pill: 'bg-rose-500/10 text-rose-300 ring-rose-400/30', bar: 'bg-rose-500' },
  zinc: { text: 'text-zinc-400', tile: 'bg-zinc-500/10 ring-zinc-500/25', pill: 'bg-zinc-800 text-zinc-300 ring-zinc-700', bar: 'bg-zinc-500' },
}

// Per-tactic identity. Shortnames cover Enterprise (v18, incl. stealth /
// defense-impairment), Mobile and ICS.
const TACTIC_META: Record<string, { icon: LucideIcon; tone: Tone; blurb: string }> = {
  reconnaissance: { icon: Crosshair, tone: 'red', blurb: 'Gather information to plan operations.' },
  'resource-development': { icon: Wrench, tone: 'sky', blurb: 'Acquire tools and infrastructure.' },
  'initial-access': { icon: DoorOpen, tone: 'green', blurb: 'Gain entry into the target environment.' },
  execution: { icon: Play, tone: 'violet', blurb: 'Run malicious code.' },
  persistence: { icon: RefreshCw, tone: 'orange', blurb: 'Maintain access over time.' },
  'privilege-escalation': { icon: Crown, tone: 'amber', blurb: 'Obtain higher-level permissions.' },
  stealth: { icon: EyeOff, tone: 'teal', blurb: 'Avoid being noticed.' },
  'defense-impairment': { icon: ShieldOff, tone: 'blue', blurb: 'Disable or weaken defenses.' },
  'defense-evasion': { icon: ShieldHalf, tone: 'blue', blurb: 'Avoid detection.' },
  evasion: { icon: ShieldHalf, tone: 'blue', blurb: 'Avoid detection.' },
  'credential-access': { icon: KeyRound, tone: 'purple', blurb: 'Steal credentials.' },
  discovery: { icon: Search, tone: 'cyan', blurb: 'Explore the environment.' },
  'lateral-movement': { icon: Move, tone: 'yellow', blurb: 'Move through the network.' },
  collection: { icon: Database, tone: 'emerald', blurb: 'Gather data of interest.' },
  'command-and-control': { icon: RadioTower, tone: 'indigo', blurb: 'Communicate with compromised systems.' },
  exfiltration: { icon: CloudUpload, tone: 'pink', blurb: 'Steal and transfer data.' },
  impact: { icon: Zap, tone: 'rose', blurb: 'Disrupt, destroy or manipulate.' },
  'inhibit-response-function': { icon: ShieldAlert, tone: 'fuchsia', blurb: 'Block safety and response functions.' },
  'impair-process-control': { icon: Factory, tone: 'orange', blurb: 'Manipulate physical process control.' },
  'network-effects': { icon: Network, tone: 'sky', blurb: 'Intercept or manipulate traffic.' },
  'remote-service-effects': { icon: Cloud, tone: 'teal', blurb: 'Control devices through remote services.' },
}

export function tacticMeta(shortname: string) {
  return TACTIC_META[shortname] ?? { icon: Shield, tone: 'zinc' as Tone, blurb: '' }
}

export function tacticLabel(shortname: string) {
  return shortname.split('-').map((w) => (w === 'and' ? w : w[0].toUpperCase() + w.slice(1))).join(' ')
}

// Per-entity identity, reused by tabs, stat cards and detail heroes.
export const ENTITY: Record<'tactic' | 'technique' | 'group' | 'software' | 'mitigation' | 'campaign' | 'datasource', { icon: LucideIcon; tone: Tone }> = {
  tactic: { icon: Crosshair, tone: 'red' },
  technique: { icon: Boxes, tone: 'sky' },
  group: { icon: Users, tone: 'violet' },
  software: { icon: Package, tone: 'emerald' },
  mitigation: { icon: ShieldCheck, tone: 'amber' },
  campaign: { icon: Megaphone, tone: 'fuchsia' },
  datasource: { icon: Database, tone: 'cyan' },
}

const PLATFORM_ICON: Record<string, LucideIcon> = {
  windows: AppWindow, linux: SquareTerminal, macos: Apple, network: Network, 'network devices': Network,
  containers: Container, iaas: Cloud, saas: Cloud, 'office suite': Laptop, 'office 365': Laptop,
  'identity provider': Fingerprint, 'azure ad': Fingerprint, 'google workspace': Cloud, esxi: Server,
  pre: Radar, android: Smartphone, ios: Smartphone,
}

export function platformIcon(p: string): LucideIcon {
  return PLATFORM_ICON[p.toLowerCase()] ?? Server
}

// MITRE text carries markdown links and "(Citation: …)" markers; render plain.
// Summaries are clipped server-side, so a trailing half-marker is dropped too.
export function cleanText(s?: string): string {
  if (!s) return ''
  return s
    .replace(/\(Citation:[^)]*\)?/g, '')
    .replace(/\[([^\]]+)\]\([^)]*\)?/g, '$1')
    .replace(/<\/?code>/g, '')
    .replace(/\[[^\]]*$/, '')
    .replace(/[ \t]+\n/g, '\n')
    .trim()
}

export function fmtDate(s?: string) {
  if (!s) return ''
  const d = new Date(s)
  return Number.isNaN(d.getTime()) ? s : d.toISOString().slice(0, 10)
}

export function fmtMonth(s?: string) {
  if (!s) return ''
  const d = new Date(s)
  return Number.isNaN(d.getTime()) ? s : d.toLocaleDateString('en-US', { month: 'long', year: 'numeric', timeZone: 'UTC' })
}

// One query for the full techniques table; detail pages reuse it to resolve
// technique ids to name + tactics without a request per id.
export function useTechniqueIndex() {
  const { domain } = useAttackDomain()
  const q = useQuery({ queryKey: ['attack-techniques', domain], queryFn: () => api.attackTechniques(domain), staleTime: 5 * 60_000 })
  const byId = useMemo(() => new Map((q.data?.items ?? []).map((t) => [t.id, t])), [q.data])
  return { ...q, byId }
}

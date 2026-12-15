import { useQuery } from '@tanstack/react-query'
import { BrickWall, Ghost, Map as MapIcon, Radar, RotateCcw, Shield, UserX } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { useMemo } from 'react'
import { api } from '../api/client'
import type { Tone } from './attack'

// Shared metadata and indexes for the CWE and CAPEC explorers.

// CWE abstraction levels, most general first.
export const CWE_ABSTRACTIONS: { key: string; tone: Tone; blurb: string }[] = [
  { key: 'Pillar', tone: 'red', blurb: 'Highest-level theme every weakness rolls up to.' },
  { key: 'Class', tone: 'orange', blurb: 'Abstract weakness, independent of language or technology.' },
  { key: 'Base', tone: 'amber', blurb: 'Specific enough to suggest detection and prevention.' },
  { key: 'Variant', tone: 'sky', blurb: 'Tied to a particular language, technology or resource.' },
  { key: 'Compound', tone: 'violet', blurb: 'A chain or composite of other weaknesses.' },
]

export const CAPEC_ABSTRACTIONS: { key: string; tone: Tone; blurb: string }[] = [
  { key: 'Meta', tone: 'red', blurb: 'Abstract characterisation of a methodology.' },
  { key: 'Standard', tone: 'amber', blurb: 'A specific methodology or technique.' },
  { key: 'Detailed', tone: 'sky', blurb: 'Low-level detail on a specific technique and technology.' },
]

// CAPEC typical severity, high to low.
export const SEVERITIES: { key: string; tone: Tone }[] = [
  { key: 'Very High', tone: 'rose' },
  { key: 'High', tone: 'orange' },
  { key: 'Medium', tone: 'amber' },
  { key: 'Low', tone: 'sky' },
  { key: 'Very Low', tone: 'zinc' },
]

export function abstractionTone(list: { key: string; tone: Tone }[], v?: string | null): Tone {
  return list.find((a) => a.key === v)?.tone ?? 'zinc'
}

export function severityTone(v?: string | null): Tone {
  return SEVERITIES.find((s) => s.key === v)?.tone ?? 'zinc'
}

export const STATUS_TONE: Record<string, Tone> = { Stable: 'emerald', Draft: 'amber', Incomplete: 'zinc', Deprecated: 'red', Obsolete: 'red' }

export function cweNum(id: string) {
  return id.replace('CWE-', '')
}

// Full CWE / CAPEC lists (≈1k / ≈600 rows), cached for the session; detail
// pages use them to name related ids.
export function useCweIndex() {
  const q = useQuery({ queryKey: ['cwes-all'], queryFn: () => api.cwes(undefined, 2000), staleTime: 10 * 60_000 })
  const byId = useMemo(() => new Map((q.data?.items ?? []).map((c) => [c.id, c])), [q.data])
  return { ...q, byId }
}

export function useCapecIndex() {
  const q = useQuery({ queryKey: ['capec-all'], queryFn: () => api.capec(undefined, 2000), staleTime: 10 * 60_000 })
  const byId = useMemo(() => new Map((q.data?.items ?? []).map((c) => [c.id, c])), [q.data])
  return { ...q, byId }
}

// D3FEND's seven defensive tactics, in framework order.
export const D3FEND_TACTICS: { key: string; icon: LucideIcon; tone: Tone; blurb: string }[] = [
  { key: 'Model', icon: MapIcon, tone: 'sky', blurb: 'Inventory and map systems and their risks.' },
  { key: 'Harden', icon: Shield, tone: 'emerald', blurb: 'Raise the cost of attack before it happens.' },
  { key: 'Detect', icon: Radar, tone: 'amber', blurb: 'Identify adversary activity in the environment.' },
  { key: 'Isolate', icon: BrickWall, tone: 'violet', blurb: 'Create barriers between resources.' },
  { key: 'Deceive', icon: Ghost, tone: 'rose', blurb: 'Lure, entice and expose adversaries.' },
  { key: 'Evict', icon: UserX, tone: 'orange', blurb: 'Remove an adversary from the environment.' },
  { key: 'Restore', icon: RotateCcw, tone: 'cyan', blurb: 'Return systems to a known-good state.' },
]

export function d3fendTactic(key?: string) {
  return D3FEND_TACTICS.find((t) => t.key === key) ?? { key: key ?? '', icon: Shield, tone: 'zinc' as Tone, blurb: '' }
}

export function d3fendUrl(name: string) {
  return `https://d3fend.mitre.org/technique/d3f:${encodeURIComponent(name.replace(/\s+/g, ''))}/`
}

export function useD3fendIndex() {
  const q = useQuery({ queryKey: ['d3fend'], queryFn: () => api.d3fend(), staleTime: 10 * 60_000 })
  const byId = useMemo(() => new Map((q.data?.items ?? []).map((t) => [t.id, t])), [q.data])
  return { ...q, byId }
}

// CAR coverage of a technique by an analytic. CAR uses both "Moderate" and
// "Medium"; they are shown as published.
export const CAR_COVERAGE: { key: string; tone: Tone }[] = [
  { key: 'High', tone: 'emerald' },
  { key: 'Moderate', tone: 'sky' },
  { key: 'Medium', tone: 'sky' },
  { key: 'Low', tone: 'amber' },
]

export function coverageTone(v?: string): Tone {
  return CAR_COVERAGE.find((c) => c.key.toLowerCase() === (v ?? '').toLowerCase())?.tone ?? 'zinc'
}

// CAR names tactics by display name ("Defense Evasion"); ATT&CK keys them by
// shortname ("defense-evasion").
export function tacticShort(name: string) {
  return name.toLowerCase().replace(/\s+/g, '-')
}

export function useCar() {
  const q = useQuery({ queryKey: ['car'], queryFn: () => api.car(), staleTime: 10 * 60_000 })
  const byId = useMemo(() => new Map((q.data?.items ?? []).map((a) => [a.id, a])), [q.data])
  return { ...q, byId }
}

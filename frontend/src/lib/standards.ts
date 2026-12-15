import { useQuery } from '@tanstack/react-query'
import { Award, BadgeCheck, Building2, CreditCard, Factory, FileCode, Landmark, Lock, Radar, RotateCcw, Search, Shield, ShieldPlus, Siren } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { useMemo } from 'react'
import { api } from '../api/client'
import type { Tone } from './attack'

// Shared metadata and data hooks for the Standards explorer (NIST 800-53,
// CSF 2.0, OpenCRE).

export const FAMILIES: Record<string, string> = {
  AC: 'Access Control', AT: 'Awareness and Training', AU: 'Audit and Accountability', CA: 'Assessment, Authorization and Monitoring',
  CM: 'Configuration Management', CP: 'Contingency Planning', IA: 'Identification and Authentication', IR: 'Incident Response',
  MA: 'Maintenance', MP: 'Media Protection', PE: 'Physical and Environmental Protection', PL: 'Planning', PM: 'Program Management',
  PS: 'Personnel Security', PT: 'PII Processing and Transparency', RA: 'Risk Assessment', SA: 'System and Services Acquisition',
  SC: 'System and Communications Protection', SI: 'System and Information Integrity', SR: 'Supply Chain Risk Management',
}

const FAMILY_TONES: Tone[] = ['emerald', 'sky', 'violet', 'amber', 'rose', 'cyan', 'orange', 'indigo', 'teal', 'pink', 'yellow', 'fuchsia']
export function familyTone(f: string): Tone {
  const keys = Object.keys(FAMILIES)
  const i = keys.indexOf(f)
  return i < 0 ? 'zinc' : FAMILY_TONES[i % FAMILY_TONES.length]
}

// CSF 2.0's six functions, in lifecycle order.
export const CSF_FUNCTIONS: Record<string, { icon: LucideIcon; tone: Tone; label: string }> = {
  GV: { icon: Landmark, tone: 'violet', label: 'Govern' },
  ID: { icon: Search, tone: 'sky', label: 'Identify' },
  PR: { icon: Shield, tone: 'amber', label: 'Protect' },
  DE: { icon: Radar, tone: 'cyan', label: 'Detect' },
  RS: { icon: Siren, tone: 'rose', label: 'Respond' },
  RC: { icon: RotateCcw, tone: 'emerald', label: 'Recover' },
}

export const NIST_80053_URL = 'https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final'
export const CTID_MAPPINGS_URL = 'https://center-for-threat-informed-defense.github.io/mappings-explorer/'

const forever = { staleTime: 30 * 60_000 }

export function useControls() {
  const q = useQuery({ queryKey: ['compliance'], queryFn: () => api.compliance(), ...forever })
  const byId = useMemo(() => new Map((q.data?.items ?? []).map((c) => [c.control_id, c])), [q.data])
  return { ...q, byId }
}
export const useCsf = () => useQuery({ queryKey: ['csf'], queryFn: () => api.csf(), ...forever })
export const useOpenCre = () => useQuery({ queryKey: ['opencre'], queryFn: () => api.opencre(), ...forever })

// Where an OpenCRE standard reference can open inside this app.
export function creInternalLink(name: string, section: string): string | null {
  const n = name.toLowerCase()
  const sec = section.trim()
  if (n === 'cwe' && /^\d+$/.test(sec)) return `/cwe/CWE-${sec}`
  if (n.startsWith('asvs')) return '/owasp/asvs'
  if (n.includes('web security testing guide')) return '/owasp/wstg'
  return null
}

// Per-framework identity for cards and heroes.
export const FRAMEWORK_STYLE: Record<string, { icon: LucideIcon; tone: Tone }> = {
  'nist-800-53': { icon: ShieldPlus, tone: 'emerald' },
  'nist-800-171': { icon: Lock, tone: 'teal' },
  'nist-ssdf': { icon: FileCode, tone: 'sky' },
  'cisa-cpg': { icon: Factory, tone: 'indigo' },
  'iso-27001': { icon: Award, tone: 'violet' },
  'pci-dss': { icon: CreditCard, tone: 'amber' },
  soc2: { icon: BadgeCheck, tone: 'fuchsia' },
  'cis-controls': { icon: Building2, tone: 'rose' },
}

export function frameworkStyle(id: string) {
  return FRAMEWORK_STYLE[id] ?? { icon: Shield, tone: 'zinc' as Tone }
}

export function useFrameworks() {
  const q = useQuery({ queryKey: ['frameworks'], queryFn: () => api.frameworks(), ...forever })
  const byId = useMemo(() => new Map((q.data?.items ?? []).map((f) => [f.id, f])), [q.data])
  return { ...q, byId }
}

export function useFrameworkControls(fw: string) {
  const q = useQuery({ queryKey: ['framework-controls', fw], queryFn: () => api.frameworkControls(fw), ...forever, enabled: !!fw })
  const byId = useMemo(() => new Map((q.data?.items ?? []).map((c) => [c.id, c])), [q.data])
  return { ...q, byId }
}

// Where a cross-reference opens inside the app, if anywhere.
export function refLink(framework: string | undefined, id: string): string | null {
  if (!framework) return null
  if (framework === 'attack') return /^T0\d{3}/.test(id) ? `/attack/ics/techniques/${id}` : `/attack/techniques/${id}`
  return `/compliance/frameworks/${framework}/${encodeURIComponent(id)}`
}

export const KIND_LABEL: Record<string, string> = {
  family: 'Family', control: 'Control', enhancement: 'Enhancement', requirement: 'Requirement', practice: 'Practice',
  task: 'Task', goal: 'Goal', criterion: 'Criterion', clause: 'Clause', safeguard: 'Safeguard',
}

import { useQuery } from '@tanstack/react-query'
import { ClipboardCheck, FlaskConical, ListOrdered, Smartphone } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { api } from '../api/client'
import type { Tone } from './attack'

// Shared metadata and data hooks for the OWASP explorer.

export const OWASP_STANDARDS: { key: string; to: string; name: string; full: string; icon: LucideIcon; tone: Tone; blurb: string; url: string }[] = [
  { key: 'top10', to: '/owasp/top10', name: 'Top 10', full: 'OWASP Top 10 lists', icon: ListOrdered, tone: 'rose', blurb: 'Awareness lists of the most critical risks, across six domains.', url: 'https://owasp.org/www-project-top-ten/' },
  { key: 'asvs', to: '/owasp/asvs', name: 'ASVS', full: 'Application Security Verification Standard', icon: ClipboardCheck, tone: 'sky', blurb: 'Security requirements for building and verifying web apps, by level.', url: 'https://owasp.org/www-project-application-security-verification-standard/' },
  { key: 'masvs', to: '/owasp/masvs', name: 'MASVS', full: 'Mobile Application Security Verification Standard', icon: Smartphone, tone: 'violet', blurb: 'Security controls for mobile apps, in eight areas.', url: 'https://mas.owasp.org/MASVS/' },
  { key: 'wstg', to: '/owasp/wstg', name: 'WSTG', full: 'Web Security Testing Guide', icon: FlaskConical, tone: 'amber', blurb: 'A penetration-testing checklist with objectives per test.', url: 'https://owasp.org/www-project-web-security-testing-guide/' },
]

export const ASVS_LEVELS: { level: number; label: string; tone: Tone; blurb: string }[] = [
  { level: 1, label: 'L1 · Opportunistic', tone: 'sky', blurb: 'Baseline for every application.' },
  { level: 2, label: 'L2 · Standard', tone: 'amber', blurb: 'Apps handling sensitive data.' },
  { level: 3, label: 'L3 · Advanced', tone: 'red', blurb: 'Critical, high-value applications.' },
]

export function asvsLevelTone(l: number): Tone {
  return ASVS_LEVELS.find((x) => x.level === l)?.tone ?? 'zinc'
}

const MASVS_TONES: Tone[] = ['violet', 'amber', 'cyan', 'emerald', 'rose', 'sky', 'orange', 'indigo']
export function masvsTone(groups: string[], id: string): Tone {
  const i = groups.indexOf(id)
  return i < 0 ? 'zinc' : MASVS_TONES[i % MASVS_TONES.length]
}

const forever = { staleTime: 30 * 60_000 }
export const useAsvs = () => useQuery({ queryKey: ['asvs'], queryFn: () => api.asvs(), ...forever })
export const useMasvs = () => useQuery({ queryKey: ['masvs'], queryFn: () => api.masvs(), ...forever })
export const useWstg = () => useQuery({ queryKey: ['wstg'], queryFn: () => api.wstg(), ...forever })

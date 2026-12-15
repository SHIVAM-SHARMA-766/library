import { AlertOctagon, AlertTriangle, Bomb, BookOpen, Bug, Clock, Crosshair, Database, Eye, FileText, FileWarning, Flag, GitCommitHorizontal, Link2, ListChecks, Megaphone, Network, Newspaper, Package, Quote, Radar, RotateCcw, ScanSearch, ShieldCheck, SlidersHorizontal, Swords, TrendingUp, Gauge, Wrench } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import { TONE } from '../lib/attack'
import type { Tone } from '../lib/attack'

// Card for the CVE detail tabs: the knowledge-base panel look (header bar with
// an icon, count pill, body below) behind the same props as ui.Card, so the
// tab components keep their call sites. The icon is picked from the title.

const ICONS: [string, LucideIcon, Tone][] = [
  ['Description', FileText, 'amber'],
  ['Detection', ScanSearch, 'emerald'],
  ['At a glance', Eye, 'amber'],
  ['Timeline', Clock, 'sky'],
  ['Signal', Gauge, 'amber'],
  ['Weaknesses', Bug, 'rose'],
  ['CISA KEV', AlertTriangle, 'red'],
  ['ENISA', Flag, 'red'],
  ['VulnCheck', AlertOctagon, 'red'],
  ['EPSS', TrendingUp, 'orange'],
  ['CISA SSVC', ListChecks, 'violet'],
  ['Record', Database, 'zinc'],
  ['Remediation', Wrench, 'emerald'],
  ['Debian', Package, 'rose'],
  ['Fix commits', GitCommitHorizontal, 'emerald'],
  ['Vendor advisories', Megaphone, 'sky'],
  ['Latest vendor', Megaphone, 'sky'],
  ['Exploits', Bomb, 'rose'],
  ['Threat intelligence', Radar, 'rose'],
  ['In-depth reports', BookOpen, 'violet'],
  ['News', Newspaper, 'sky'],
  ['Related', Network, 'teal'],
  ['Mentioned in', Quote, 'violet'],
  ['CVSS', SlidersHorizontal, 'amber'],
  ['Affected', Package, 'amber'],
  ['Advisory', FileWarning, 'orange'],
  ['References', Link2, 'sky'],
  ['MITRE ATT&CK', Crosshair, 'red'],
  ['Attack patterns', Swords, 'orange'],
  ['NIST 800-53', ShieldCheck, 'indigo'],
  ['Change history', RotateCcw, 'zinc'],
]

// "Affected products (144)" / "Fix commits · 3" → label + count.
function splitCount(title: string): [string, string | null] {
  const m = title.match(/^(.*?)\s*(?:\((\d[\d,]*)\)|·\s*(\d[\d,]*))$/)
  return m ? [m[1], m[2] ?? m[3]] : [title, null]
}

export function Card({ title, children, actions, className = '' }: { title?: ReactNode; children: ReactNode; actions?: ReactNode; className?: string }) {
  const text = typeof title === 'string' ? title : null
  const [label, count] = text ? splitCount(text) : [null, null]
  const hit = text ? ICONS.find(([k]) => text.startsWith(k)) : undefined
  const Icon = hit?.[1]
  const tone = hit?.[2] ?? 'amber'
  return (
    <section className={`min-w-0 overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40 ${className}`}>
      {(title || actions) && (
        <div className="flex flex-wrap items-center gap-2.5 border-b border-zinc-800/70 px-5 py-3.5">
          {Icon ? <Icon className={`h-[18px] w-[18px] shrink-0 ${TONE[tone].text}`} /> : <span className={`h-4 w-1 shrink-0 rounded-full ${TONE[tone].bar}`} />}
          <h2 className="min-w-0 flex-1 text-[15px] font-semibold text-zinc-100">{label ?? title}</h2>
          {count && <span className={`rounded-full px-2.5 py-0.5 text-xs font-semibold tabular-nums ring-1 ring-inset ${TONE[tone].pill}`}>{count}</span>}
          {actions}
        </div>
      )}
      <div className="p-5">{children}</div>
    </section>
  )
}

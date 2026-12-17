import { Activity, BookOpen, Bug, Building2, ClipboardCheck, FileText, FlaskConical, Grid3x3, House, Layers, Library, ListOrdered, ListTree, Network, Package, Scale, ShieldCheck, ShieldPlus, Smartphone, Swords } from 'lucide-react'
import { useFrameworks } from '../lib/standards'
import type { ReactNode } from 'react'
import { useLocation } from 'react-router'
import { MitreShell } from './AttackKit'
import type { Crumb } from './AttackKit'

// Section frames for the CWE, CAPEC, D3FEND and CAR explorers, on the shared
// MITRE banner.

type ShellProps = { title: ReactNode; subtitle?: ReactNode; url?: string; crumbs?: Crumb[]; children: ReactNode }

export function CweShell({ title, subtitle, url, crumbs, children }: ShellProps) {
  const { pathname } = useLocation()
  const onList = pathname.startsWith('/cwe/') // the list and every detail page
  return (
    <MitreShell
      framework="cwe"
      title={title}
      subtitle={subtitle}
      url={url ?? 'https://cwe.mitre.org/'}
      nav={[
        { to: '/cwe', label: 'Overview', icon: House, active: pathname === '/cwe' },
        { to: '/cwe/weaknesses', label: 'Weaknesses', icon: ListTree, active: onList },
      ]}
      root={{ label: 'MITRE CWE', to: '/cwe' }}
      crumbs={crumbs}
    >
      {children}
    </MitreShell>
  )
}

export function CapecShell({ title, subtitle, url, crumbs, children }: ShellProps) {
  const { pathname } = useLocation()
  return (
    <MitreShell
      framework="capec"
      title={title}
      subtitle={subtitle}
      url={url ?? 'https://capec.mitre.org/'}
      nav={[
        { to: '/capec', label: 'Overview', icon: House, active: pathname === '/capec' },
        { to: '/capec/patterns', label: 'Attack Patterns', icon: Swords, active: pathname.startsWith('/capec/') },
      ]}
      root={{ label: 'MITRE CAPEC', to: '/capec' }}
      crumbs={crumbs}
    >
      {children}
    </MitreShell>
  )
}

export function D3fendShell({ title, subtitle, url, crumbs, children }: ShellProps) {
  const { pathname } = useLocation()
  return (
    <MitreShell
      framework="d3fend"
      title={title}
      subtitle={subtitle}
      url={url ?? 'https://d3fend.mitre.org/'}
      nav={[
        { to: '/d3fend', label: 'Overview', icon: House, active: pathname === '/d3fend' },
        { to: '/d3fend/techniques', label: 'Countermeasures', icon: ShieldCheck, active: pathname.startsWith('/d3fend/') },
      ]}
      root={{ label: 'MITRE D3FEND', to: '/d3fend' }}
      crumbs={crumbs}
    >
      {children}
    </MitreShell>
  )
}

export function CarShell({ title, subtitle, url, crumbs, children }: ShellProps) {
  const { pathname } = useLocation()
  return (
    <MitreShell
      framework="car"
      title={title}
      subtitle={subtitle}
      url={url ?? 'https://car.mitre.org/'}
      nav={[
        { to: '/car', label: 'Overview', icon: House, active: pathname === '/car' },
        { to: '/car/analytics', label: 'Analytics', icon: Activity, active: pathname.startsWith('/car/') },
      ]}
      root={{ label: 'MITRE CAR', to: '/car' }}
      crumbs={crumbs}
    >
      {children}
    </MitreShell>
  )
}

export function OwaspShell({ title, subtitle, url, crumbs, children }: ShellProps) {
  const { pathname } = useLocation()
  const on = (p: string) => pathname === p || pathname.startsWith(p + '/')
  const inTop10 = on('/owasp/top10') || /^\/owasp\/[^/]+\/[^/]+$/.test(pathname)
  return (
    <MitreShell
      brand="owasp"
      title={title}
      subtitle={subtitle}
      url={url ?? 'https://owasp.org/'}
      nav={[
        { to: '/owasp', label: 'Overview', icon: House, active: pathname === '/owasp' },
        { to: '/owasp/top10', label: 'Top 10', icon: ListOrdered, active: inTop10 },
        { to: '/owasp/asvs', label: 'ASVS', icon: ClipboardCheck, active: on('/owasp/asvs') },
        { to: '/owasp/masvs', label: 'MASVS', icon: Smartphone, active: on('/owasp/masvs') },
        { to: '/owasp/wstg', label: 'WSTG', icon: FlaskConical, active: on('/owasp/wstg') },
      ]}
      root={{ label: 'OWASP', to: '/owasp' }}
      crumbs={crumbs}
    >
      {children}
    </MitreShell>
  )
}

export function StandardsShell({ title, subtitle, url, crumbs, children, brand = 'nist', brandName }: ShellProps & { brand?: 'nist' | 'opencre'; brandName?: string }) {
  const { pathname, search } = useLocation()
  const fws = useFrameworks()
  // Which section a page belongs to: catalogue ?category=, a framework's own
  // category, CSF (a framework) or OpenCRE (cross-references).
  let section = pathname === '/compliance' ? 'overview' : ''
  if (pathname === '/compliance/frameworks') section = new URLSearchParams(search).get('category') ?? 'framework'
  else if (pathname.startsWith('/compliance/frameworks/')) section = fws.byId.get(pathname.split('/')[3])?.category ?? ''
  else if (pathname.startsWith('/compliance/csf')) section = 'framework'
  else if (pathname.startsWith('/compliance/opencre')) section = 'crossref'
  // Publisher wordmark when a page names one (official frameworks); otherwise the Standards mark.
  const mark = brandName ? undefined : (
    <span className="flex h-14 w-14 items-center justify-center rounded-2xl bg-emerald-500/10 ring-1 ring-emerald-500/30 sm:h-16 sm:w-16">
      <Scale className="h-8 w-8 text-emerald-400" />
    </span>
  )
  return (
    <MitreShell
      brand={brand}
      brandName={brandName}
      mark={mark}
      title={title}
      subtitle={subtitle}
      url={url}
      nav={[
        { to: '/compliance', label: 'Overview', icon: House, active: section === 'overview' },
        { to: '/compliance/frameworks?category=framework', label: 'Frameworks', icon: Layers, active: section === 'framework' },
        { to: '/compliance/frameworks?category=catalogue', label: 'Control Catalogues', icon: ShieldPlus, active: section === 'catalogue' },
        { to: '/compliance/frameworks?category=standard', label: 'Standards', icon: FileText, active: section === 'standard' },
        { to: '/compliance/opencre', label: 'Cross-References', icon: Network, active: section === 'crossref' },
      ]}
      root={{ label: 'Standards', to: '/compliance' }}
      crumbs={crumbs}
    >
      {children}
    </MitreShell>
  )
}

// KbHubShell frames the knowledge-base hub; its tabs jump to the three
// knowledge-base sections.
export function KbHubShell({ title, subtitle, crumbs, children }: ShellProps) {
  const { pathname } = useLocation()
  return (
    <MitreShell
      brand="kb"
      mark={
        <span className="flex h-14 w-14 items-center justify-center rounded-2xl bg-violet-500/10 ring-1 ring-violet-500/30 sm:h-16 sm:w-16">
          <Library className="h-8 w-8 text-violet-400" />
        </span>
      }
      title={title}
      subtitle={subtitle}
      nav={[
        { to: '/kb', label: 'Knowledge base', icon: Library, active: pathname === '/kb' },
        { to: '/attack', label: 'MITRE', icon: Grid3x3, active: false },
        { to: '/owasp', label: 'OWASP', icon: BookOpen, active: false },
        { to: '/compliance', label: 'Standards', icon: Scale, active: false },
      ]}
      root={{ label: 'Knowledge base', to: '/kb' }}
      crumbs={crumbs}
    >
      {children}
    </MitreShell>
  )
}

// CveShell frames the vulnerability-intelligence pages: the CVE explorer,
// CVE details, and the vendors and products CVEs affect.
export function CveShell({ title, subtitle, url, crumbs, children }: ShellProps) {
  const { pathname } = useLocation()
  const section = pathname.startsWith('/cves/vendors') ? (pathname.includes('/products/') ? 'products' : 'vendors')
    : pathname.startsWith('/cves/products') ? 'products' : pathname.startsWith('/cves/sources') ? 'sources' : 'cves'
  return (
    <MitreShell
      brand="vuln"
      art="radar"
      mark={
        <span className="flex h-14 w-14 items-center justify-center rounded-2xl bg-amber-500/10 ring-1 ring-amber-500/30 sm:h-16 sm:w-16">
          <Bug className="h-8 w-8 text-amber-400" />
        </span>
      }
      title={title}
      subtitle={subtitle}
      url={url}
      nav={[
        { to: '/cves', label: 'CVE Explorer', icon: Bug, active: section === 'cves' },
        { to: '/cves/vendors', label: 'Vendors', icon: Building2, active: section === 'vendors' },
        { to: '/cves/products', label: 'Products', icon: Package, active: section === 'products' },
      ]}
      root={{ label: 'CVE Explorer', to: '/cves' }}
      crumbs={crumbs}
    >
      {children}
    </MitreShell>
  )
}

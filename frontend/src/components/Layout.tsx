import { useQuery } from '@tanstack/react-query'
import { BookOpen, Bug, ChevronsLeft, ChevronsRight, Gauge, Globe, Grid3x3, LayoutDashboard, Library, LogIn, LogOut, Menu, Newspaper, Package, Radar, RefreshCw, ScrollText, Settings, ShieldAlert, ShieldPlus, Users, X, type LucideIcon } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { Link, Outlet, useLocation, type Location } from 'react-router'
import { api } from '../api/client'
import { relativeTime } from '../lib/format'
import { useAuth, type Role } from '../lib/auth'
import { useEdition } from '../lib/edition'

const COLLAPSE_KEY = 'pahredar.sidebar.collapsed'

interface NavLink {
  to: string
  label: string
  icon: LucideIcon
  active: (loc: Location) => boolean
  minRole?: Role // hidden below this role
}

// A group is one entry in the sidebar. Its pages are listed under it only
// while one of them is open; the entry itself opens the first page.
interface NavGroup {
  label: string
  icon: LucideIcon
  pages: NavLink[]
}

const under = (...roots: string[]) => (l: Location) => roots.some((r) => l.pathname === r || l.pathname.startsWith(r + '/'))

// Keep this short: a new page joins a group, or is a tab inside its section
// (Vendors and Known exploited live inside the CVE explorer). minRole hides
// an entry below that role; public ones omit it.
const SECTIONS: { title?: string; items: (NavLink | NavGroup)[] }[] = [
  {
    items: [
      {
        label: 'Home', icon: Gauge, pages: [
          { to: '/', label: 'Command center', icon: Gauge, active: (l) => l.pathname === '/' },
          { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard, active: under('/dashboard'), minRole: 'viewer' },
        ],
      },
    ],
  },
  {
    title: 'Intelligence',
    items: [
      {
        label: 'News', icon: Newspaper, pages: [
          { to: '/news', label: 'Security news', icon: Newspaper, active: under('/news') },
          { to: '/advisories', label: 'Advisories', icon: ScrollText, active: under('/advisories') },
        ],
      },
      { to: '/cves', label: 'CVE explorer', icon: Bug, active: under('/cves') },
      { to: '/threats', label: 'Threat intelligence', icon: ShieldAlert, active: under('/threats') },
    ],
  },
  {
    title: 'Operations',
    items: [
      {
        label: 'Scanners', icon: Radar, pages: [
          { to: '/scan', label: 'Endpoint scanner', icon: Radar, active: under('/scan'), minRole: 'viewer' },
          { to: '/ipscan', label: 'IP scanner', icon: Globe, active: under('/ipscan'), minRole: 'viewer' },
          { to: '/sbom', label: 'SBOM scanner', icon: Package, active: under('/sbom'), minRole: 'viewer' },
        ],
      },
    ],
  },
  {
    title: 'Knowledge',
    items: [
      {
        label: 'Library', icon: Library, pages: [
          { to: '/kb', label: 'Overview', icon: Library, active: under('/kb') },
          // ATT&CK, CWE, CAPEC, D3FEND and CAR share one explorer; its banner switches between them.
          { to: '/attack', label: 'MITRE', icon: Grid3x3, active: under('/attack', '/cwe', '/capec', '/d3fend', '/car') },
          { to: '/owasp', label: 'OWASP', icon: BookOpen, active: under('/owasp') },
        ],
      },
      { to: '/compliance', label: 'Standards', icon: ShieldPlus, active: under('/compliance') },
    ],
  },
  {
    items: [
      {
        label: 'Settings', icon: Settings, pages: [
          { to: '/sync', label: 'Data sync', icon: RefreshCw, active: under('/sync'), minRole: 'viewer' },
          { to: '/users', label: 'Users', icon: Users, active: under('/users'), minRole: 'admin' },
        ],
      },
    ],
  },
]

// An entry ready to render: a group the reader may see, opening its first
// allowed page, or a single page.
interface NavEntry { link: NavLink; pages: NavLink[] }

function entriesFor(items: (NavLink | NavGroup)[], can: (min: Role) => boolean): NavEntry[] {
  const allowed = (l: NavLink) => !l.minRole || can(l.minRole)
  return items.flatMap((item): NavEntry[] => {
    if (!('pages' in item)) return allowed(item) ? [{ link: item, pages: [] }] : []
    const pages = item.pages.filter(allowed)
    if (pages.length === 0) return []
    const link = { to: pages[0].to, label: item.label, icon: item.icon, active: (l: Location) => pages.some((p) => p.active(l)) }
    return [{ link, pages: pages.length > 1 ? pages : [] }]
  })
}

function readCollapsed(): boolean {
  try {
    return localStorage.getItem(COLLAPSE_KEY) === '1'
  } catch {
    return false
  }
}

export function Layout() {
  const location = useLocation()
  const [collapsed, setCollapsed] = useState(readCollapsed)
  const [drawerOpen, setDrawerOpen] = useState(false)

  useEffect(() => {
    try {
      localStorage.setItem(COLLAPSE_KEY, collapsed ? '1' : '0')
    } catch {
      // Storage unavailable (private mode): the choice just isn't remembered.
    }
  }, [collapsed])

  // Close the mobile drawer whenever the route changes.
  useEffect(() => setDrawerOpen(false), [location.pathname, location.search])

  return (
    <div className="min-h-screen bg-zinc-950 text-zinc-100">
      {/* Mobile top bar */}
      <header className="sticky top-0 z-30 flex items-center gap-3 border-b border-zinc-800 bg-zinc-900/95 px-4 py-3 backdrop-blur lg:hidden">
        <button onClick={() => setDrawerOpen(true)} className="rounded-md p-1.5 text-zinc-300 hover:bg-zinc-800" aria-label="Open navigation">
          <Menu className="h-5 w-5" />
        </button>
        <Brand compact={false} />
      </header>

      {/* Mobile drawer backdrop */}
      {drawerOpen && <div className="fixed inset-0 z-40 bg-black/60 lg:hidden" onClick={() => setDrawerOpen(false)} />}

      <aside
        className={`fixed inset-y-0 left-0 z-50 flex flex-col border-r border-zinc-800 bg-zinc-900 transition-[width,transform] duration-200
          ${collapsed ? 'lg:w-[72px]' : 'lg:w-64'} w-72
          ${drawerOpen ? 'translate-x-0' : '-translate-x-full'} lg:translate-x-0`}
      >
        <Sidebar collapsed={collapsed && !drawerOpen} location={location} onToggle={() => setCollapsed((c) => !c)} onClose={() => setDrawerOpen(false)} drawer={drawerOpen} />
      </aside>

      <div className={`transition-[padding] duration-200 ${collapsed ? 'lg:pl-[72px]' : 'lg:pl-64'}`}>
        <main className="mx-auto max-w-7xl px-4 py-6 lg:px-8">
          <FirstSyncNotice />
          <Outlet />
          {/* The sources' licences ask for attribution; this link is where it lives. */}
          <footer className="mt-12 text-right text-[11px] text-zinc-500">
            <Link to="/licences" className="hover:text-zinc-300">Sources</Link>
          </footer>
        </main>
      </div>
    </div>
  )
}

function Brand({ compact }: { compact: boolean }) {
  const { isFree } = useEdition()
  return (
    <Link to="/" className="flex items-center gap-2.5" title="Pahredar">
      <span className="grid h-9 w-9 shrink-0 place-items-center rounded-lg bg-cyan-500/10 ring-1 ring-cyan-400/25">
        <svg viewBox="0 0 32 32" className="h-5 w-5" aria-hidden>
          <path d="M16 2 4 7v8c0 7.5 5.1 13.6 12 15 6.9-1.4 12-7.5 12-15V7z" fill="#22d3ee" />
          <path d="m11 16 3.5 3.5L21 13" fill="none" stroke="#0e0f11" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      </span>
      {!compact && (
        <span className="leading-tight">
          <span className="block text-base font-bold tracking-tight text-white">Pahredar</span>
          <span className="block text-[11px] text-zinc-400">{isFree ? 'Free edition' : 'Security platform'}</span>
        </span>
      )}
    </Link>
  )
}

function Sidebar({ collapsed, location, onToggle, onClose, drawer }: {
  collapsed: boolean
  location: Location
  onToggle: () => void
  onClose: () => void
  drawer: boolean
}) {
  const { can, isAuthenticated } = useAuth()
  // On a short screen an open group can push its own pages below the fold.
  const navRef = useRef<HTMLElement>(null)
  useEffect(() => {
    navRef.current?.querySelector('[aria-current="page"]')?.scrollIntoView({ block: 'nearest' })
  }, [location.pathname, drawer, isAuthenticated])
  const sections = SECTIONS.map((s) => ({ title: s.title, entries: entriesFor(s.items, can) })).filter((s) => s.entries.length > 0)
  return (
    <>
      <div className={`flex items-center border-b border-zinc-800 px-4 py-4 ${collapsed ? 'justify-center' : 'justify-between'}`}>
        <Brand compact={collapsed} />
        {drawer && (
          <button onClick={onClose} className="rounded-md p-1.5 text-zinc-400 hover:bg-zinc-800 lg:hidden" aria-label="Close navigation">
            <X className="h-5 w-5" />
          </button>
        )}
      </div>

      <nav ref={navRef} className="flex-1 space-y-4 overflow-y-auto px-3 py-3">
        {sections.map((section, i) => (
          <div key={section.title ?? i}>
            {collapsed
              ? i > 0 && <div className="mx-auto mb-2 h-px w-6 bg-zinc-800" />
              : section.title && <div className="mb-1.5 px-3 text-[11px] font-semibold tracking-wider text-zinc-500 uppercase">{section.title}</div>}
            <ul className="space-y-0.5">
              {section.entries.map(({ link, pages }) => {
                const open = link.active(location)
                return (
                  <li key={link.label}>
                    <NavRow item={link} active={open} collapsed={collapsed} group={pages.length > 0} />
                    {open && pages.length > 0 && (
                      <ul aria-label={link.label} className={collapsed ? 'mt-0.5 space-y-0.5' : 'mt-0.5 mb-1 ml-[22px] space-y-0.5 border-l border-zinc-800 pl-2.5'}>
                        {pages.map((p) => <li key={p.to}><SubRow page={p} active={p.active(location)} collapsed={collapsed} /></li>)}
                      </ul>
                    )}
                  </li>
                )
              })}
            </ul>
          </div>
        ))}
      </nav>

      <div className="space-y-2 border-t border-zinc-800 p-3">
        <UserChip collapsed={collapsed} />
        {isAuthenticated && <SyncCard collapsed={collapsed} />}
        <button
          onClick={onToggle}
          className={`hidden w-full items-center gap-3 rounded-lg px-3 py-2 text-sm text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200 lg:flex ${collapsed ? 'justify-center' : ''}`}
          title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
        >
          {collapsed ? <ChevronsRight className="h-4 w-4" /> : <ChevronsLeft className="h-4 w-4" />}
          {!collapsed && 'Collapse'}
        </button>
      </div>
    </>
  )
}

// SubRow is one page of the open group.
function SubRow({ page, active, collapsed }: { page: NavLink; active: boolean; collapsed: boolean }) {
  const Icon = page.icon
  return (
    <Link
      to={page.to}
      title={collapsed ? page.label : undefined}
      aria-current={active ? 'page' : undefined}
      className={`flex items-center rounded-md py-1.5 text-[13px] transition-colors ${collapsed ? 'justify-center' : 'px-2.5'}
        ${active ? 'font-medium text-cyan-200' : 'text-zinc-400 hover:bg-zinc-800 hover:text-white'}`}
    >
      {collapsed ? <Icon className={`h-3.5 w-3.5 ${active ? 'text-cyan-300' : ''}`} /> : <span className="truncate">{page.label}</span>}
    </Link>
  )
}

function NavRow({ item, active, collapsed, group }: { item: NavLink; active: boolean; collapsed: boolean; group: boolean }) {
  const Icon = item.icon
  const count = 0
  return (
    <Link
      to={item.to}
      title={collapsed ? item.label : undefined}
      aria-current={active && !group ? 'page' : undefined}
      aria-expanded={group ? active : undefined}
      className={`relative flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors
        ${collapsed ? 'justify-center' : ''}
        ${active ? 'bg-white/[0.04] text-white ring-1 ring-white/10' : 'text-zinc-300 hover:bg-zinc-800 hover:text-white'}`}
    >
      {active && <span className="absolute inset-y-1.5 left-0 w-[3px] rounded-r bg-cyan-400" />}
      <Icon className={`h-[18px] w-[18px] shrink-0 ${active ? 'text-cyan-300' : 'text-zinc-400'}`} />
      {!collapsed && <span className="truncate">{item.label}</span>}
      {count > 0 && (
        collapsed
          ? <span className="absolute top-1 right-1 h-2 w-2 rounded-full bg-rose-500" />
          : <span className="ml-auto inline-flex min-w-5 items-center justify-center rounded-full bg-rose-500/20 px-1.5 text-[11px] font-semibold text-rose-300 ring-1 ring-inset ring-rose-400/30">{count}</span>
      )}
    </Link>
  )
}

// Current account and sign in / out. Anonymous visitors see a Sign in button;
// public pages work without an account.
function UserChip({ collapsed }: { collapsed: boolean }) {
  const { isAuthenticated, email, role, openLogin, logout } = useAuth()

  if (!isAuthenticated) {
    return (
      <button
        onClick={openLogin}
        title="Sign in"
        className={`flex w-full items-center gap-3 rounded-lg border border-zinc-800 px-3 py-2 text-sm text-zinc-300 hover:bg-zinc-800 hover:text-white ${collapsed ? 'justify-center' : ''}`}
      >
        <LogIn className="h-4 w-4 shrink-0 text-cyan-300" />
        {!collapsed && 'Sign in'}
      </button>
    )
  }
  if (collapsed) {
    return (
      <button onClick={() => logout()} title={`${email} (${role}) · sign out`} className="flex w-full justify-center py-2 text-zinc-400 hover:text-red-300">
        <LogOut className="h-4 w-4" />
      </button>
    )
  }
  return (
    <div className="rounded-lg border border-zinc-800 bg-zinc-950/60 px-3 py-2.5">
      <div className="flex items-center justify-between gap-2">
        <div className="min-w-0">
          <div className="truncate text-xs font-medium text-zinc-200">{email}</div>
          <div className="text-[11px] text-zinc-500 capitalize">{role}</div>
        </div>
        <button onClick={() => logout()} title="Sign out" className="shrink-0 rounded-md p-1.5 text-zinc-400 hover:bg-zinc-800 hover:text-red-300">
          <LogOut className="h-4 w-4" />
        </button>
      </div>
    </div>
  )
}

// Freshness at a glance: when the CVE list last synced, and whether any
// source's latest run failed.
function SyncCard({ collapsed }: { collapsed: boolean }) {
  const { data } = useQuery({ queryKey: ['sync'], queryFn: api.syncStatus, refetchInterval: 60_000 })
  const cvelist = data?.sources.find((s) => s.source === 'hub-sync')
  // Signed-in users see the same per-source health the Data sync page uses
  // (shared query), so the count here always matches it; the public view
  // falls back to the recent runs.
  const { isAuthenticated } = useAuth()
  const srcs = useQuery({ queryKey: ['sync-sources'], queryFn: api.syncSources, refetchInterval: 30_000, enabled: isAuthenticated })
  const latest = new Map<string, string>()
  for (const r of data?.recent_runs ?? []) if (!latest.has(r.source)) latest.set(r.source, r.status)
  const failing = srcs.data
    ? srcs.data.sources.filter((x) => !x.paused && x.runs[0]?.status === 'failed').length
    : [...latest.values()].filter((v) => v === 'failed').length
  const dot = !data ? 'bg-zinc-500' : failing ? 'bg-amber-400' : 'bg-emerald-400'
  const label = failing ? `${failing} source${failing === 1 ? '' : 's'} failing` : 'All sources healthy'

  if (collapsed) {
    return (
      <Link to="/sync" title={failing ? label : `CVEs synced ${relativeTime(cvelist?.last_success_at)}`} className="flex justify-center py-2">
        <span className={`h-2 w-2 rounded-full ${dot}`} />
      </Link>
    )
  }
  return (
    <Link to="/sync" className="block rounded-lg border border-zinc-800 bg-zinc-950/60 px-3 py-2.5 hover:border-zinc-700">
      <div className="flex items-center gap-2 text-xs font-medium text-zinc-300">
        <span className={`h-2 w-2 rounded-full ${dot}`} />
        {label}
      </div>
      <div className="mt-0.5 text-[11px] text-zinc-500">CVEs synced {relativeTime(cvelist?.last_success_at)}</div>
    </Link>
  )
}

// FirstSyncNotice tells a new free-edition install why its pages are empty:
// the first download from the hub has not finished yet.
function FirstSyncNotice() {
  const { isFree } = useEdition()
  const q = useQuery({ queryKey: ['licences'], queryFn: api.licences, enabled: isFree, refetchInterval: (query) => (query.state.data?.hub?.seq ? false : 30_000) })
  if (!isFree || !q.data?.hub || q.data.hub.seq > 0) return null
  return (
    <div className="mb-5 flex items-start gap-3 rounded-xl border border-l-4 border-zinc-800 border-l-sky-500 bg-sky-500/[0.04] px-5 py-3.5 text-sm">
      <RefreshCw className="mt-0.5 h-4 w-4 shrink-0 animate-spin text-sky-400 motion-reduce:animate-none" />
      <p className="text-zinc-300">
        <span className="font-semibold text-zinc-100">Downloading data from the Pahredar hub.</span>{' '}
        The first sync fetches about 600 MB, so pages stay empty for a few minutes. <Link to="/sync" className="text-sky-400 hover:text-sky-300">See its progress</Link>.
      </p>
    </div>
  )
}

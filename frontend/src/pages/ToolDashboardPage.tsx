import { useQuery } from '@tanstack/react-query'
import { ArrowRight, Database, LayoutDashboard, LogIn, Radar } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import { Link, useSearchParams } from 'react-router'
import { api } from '../api/client'
import { Empty, Loading, MitreShell } from '../components/AttackKit'
import { MetricWidget } from '../components/MetricWidget'
import { HealthSummary } from '../components/SourcesPanel'
import { TONE } from '../lib/attack'
import type { Tone } from '../lib/attack'
import { useAuth } from '../lib/auth'
import { relativeTime } from '../lib/format'

// ToolDashboardPage (/dashboard) is the operator's own dashboard, for signed-
// in users: recent scans, the health of Pahredar's data sources, and the
// trend explorer. The public overview is the command center at /.

const WHAT = 'your recent scans'
const SEE = 'scans and trends'

export function ToolDashboardPage() {
  const { isAuthenticated, openLogin, email } = useAuth()
  const [params, setParams] = useSearchParams()
  return (
    <MitreShell
      brand="command"
      art="bars"
      mark={<span className="flex h-14 w-14 items-center justify-center rounded-2xl bg-cyan-500/10 ring-1 ring-cyan-500/30 sm:h-16 sm:w-16"><LayoutDashboard className="h-8 w-8 text-cyan-400" /></span>}
      title="Dashboard"
      subtitle={isAuthenticated ? `Your workspace${email ? `, ${email}` : ''} — ${WHAT} and how fresh Pahredar's data is.` : `Your workspace — sign in to see your ${SEE}.`}
      root={{ label: 'Dashboard', to: '/dashboard' }}
    >
      {!isAuthenticated ? (
        <section className="flex flex-col items-center gap-3 rounded-xl border border-zinc-800 bg-zinc-900/40 px-6 py-14 text-center">
          <LogIn className="h-8 w-8 text-cyan-400" />
          <h2 className="text-lg font-semibold text-white">Sign in to open your dashboard</h2>
          <p className="max-w-md text-sm text-zinc-400">The dashboard shows your {SEE} and the trend explorer. Public data is on the command center.</p>
          <div className="mt-2 flex gap-3">
            <button onClick={openLogin} className="rounded-lg bg-cyan-500/15 px-4 py-2 text-sm font-medium text-cyan-100 ring-1 ring-cyan-400/40 hover:bg-cyan-500/25">Sign in</button>
            <Link to="/" className="rounded-lg px-4 py-2 text-sm text-zinc-300 ring-1 ring-zinc-700 hover:text-white">Command center</Link>
          </div>
        </section>
      ) : (
        <>
            <div className="grid gap-5 xl:grid-cols-2">
            <RecentScans />
            <Panel icon={Database} tone="sky" title="Data health" flush action={<More to="/sync">Data sync</More>}>
              <HealthSummary />
            </Panel>
          </div>
          <MetricWidget params={params} setParams={(p) => setParams(p, { replace: true })} />
        </>
      )}
    </MitreShell>
  )
}

function Panel({ icon: Icon, tone, title, action, children, flush }: { icon: LucideIcon; tone: Tone; title: string; action?: ReactNode; children: ReactNode; flush?: boolean }) {
  return (
    <section className="flex min-w-0 flex-col overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
      <div className="flex items-center gap-2.5 border-b border-zinc-800/70 px-5 py-3.5">
        <Icon className={`h-[18px] w-[18px] shrink-0 ${TONE[tone].text}`} />
        <h2 className="min-w-0 flex-1 truncate text-[15px] font-semibold text-zinc-100">{title}</h2>
        {action}
      </div>
      <div className={`flex-1 ${flush ? '' : 'p-5'}`}>{children}</div>
    </section>
  )
}

function More({ to, children = 'View all' }: { to: string; children?: ReactNode }) {
  return <Link to={to} className="inline-flex shrink-0 items-center gap-1 text-xs text-zinc-400 hover:text-white">{children}<ArrowRight className="h-3 w-3" /></Link>
}


function RecentScans() {
  const q = useQuery({ queryKey: ['recent-scans'], queryFn: api.recentScans, refetchInterval: 60_000 })
  // Latest scan per host: repeated rescans of one host are one row.
  const seen = new Set<string>()
  const items = (q.data?.items ?? []).filter((x) => { const k = x.host || x.target; if (seen.has(k)) return false; seen.add(k); return true }).slice(0, 7)
  const gradeTone = (g: string) => (g.startsWith('A') ? 'text-emerald-300' : g.startsWith('B') ? 'text-lime-300' : g.startsWith('C') ? 'text-amber-300' : 'text-red-300')
  return (
    <Panel icon={Radar} tone="violet" title="Recent scans" flush action={<More to="/scan">Scanner</More>}>
      {q.isPending ? <div className="p-5"><Loading /></div> : items.length === 0 ? <Empty>No scans yet.</Empty> : (
        <ul className="divide-y divide-zinc-800/70">
          {items.map((s) => (
            <li key={s.id}>
              <Link to={`/scan?target=${encodeURIComponent(s.target)}`} className="flex items-center gap-3 px-5 py-2.5 hover:bg-zinc-800/30">
                <span className={`w-7 text-center text-lg font-bold ${gradeTone(s.grade)}`}>{s.grade}</span>
                <span className="min-w-0 flex-1 truncate font-mono text-[13px] text-zinc-200">{s.host || s.target}</span>
                <span className="text-xs text-zinc-500 tabular-nums">{s.score}</span>
                <span className="text-[11px] text-zinc-600">{relativeTime(s.created_at)}</span>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  )
}

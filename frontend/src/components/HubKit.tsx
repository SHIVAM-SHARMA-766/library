import { ArrowRight } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import { Link } from 'react-router'
import { TONE } from '../lib/attack'
import type { Tone } from '../lib/attack'
import { ActionLink, Chip, IconTile } from './AttackKit'

// HubKit: building blocks of the hub dashboards (Knowledge base, Standards):
// accent-topped cards, resource columns with a headline metric per row,
// metric figures and quick-action buttons.

export type HubRow = { to: string; name: string; badge: string; badgeTone: Tone; summary?: boolean; desc: string; icon: LucideIcon; tone: Tone; value: number | undefined; unit: string }

export function Card({ title, icon: Icon, tone, action, children }: { title: string; icon: LucideIcon; tone: Tone; action?: ReactNode; children: ReactNode }) {
  return (
    <section className="relative min-w-0 overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
      <span className={`absolute inset-x-0 top-0 h-0.5 ${TONE[tone].bar}`} />
      <div className="flex items-center gap-2.5 border-b border-zinc-800/70 px-5 py-3.5">
        <Icon className={`h-5 w-5 shrink-0 ${TONE[tone].text}`} />
        <h2 className="min-w-0 flex-1 truncate text-[15px] font-semibold text-zinc-100">{title}</h2>
        {action}
      </div>
      <div className="p-4">{children}</div>
    </section>
  )
}

export function Column({ title, icon, tone, to, action, rows, n }: { title: string; icon: LucideIcon; tone: Tone; to: string; action: string; rows: HubRow[]; n: (v: number | undefined) => string }) {
  return (
    <Card title={title} icon={icon} tone={tone} action={<ActionLink to={to}>{action}</ActionLink>}>
      <ul className="divide-y divide-zinc-800/70">
        {rows.map((r) => (
          <li key={r.to}>
            <Link to={r.to} className="group flex items-center gap-3.5 rounded-lg px-1 py-3 transition-colors hover:bg-zinc-800/40">
              <IconTile icon={r.icon} tone={r.tone} />
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="font-semibold text-zinc-100 group-hover:text-white">{r.name}</span>
                  <Chip tone={r.badgeTone}>{r.badge}</Chip>
                  {r.summary && <span className="text-[11px] text-amber-400/90" title="Plain-language summary, not the official text">summary</span>}
                </div>
                <p className="mt-0.5 line-clamp-2 text-xs text-zinc-400">{r.desc}</p>
              </div>
              <Metric value={n(r.value)} unit={r.unit} />
            </Link>
          </li>
        ))}
      </ul>
    </Card>
  )
}

export function Metric({ value, unit, to }: { value: string; unit: string; to?: string }) {
  const body = (
    <div className="shrink-0 px-2 text-center">
      <div className="text-2xl font-bold tracking-tight text-sky-400 tabular-nums">{value}</div>
      <div className="text-[11px] leading-tight text-zinc-400">{unit}</div>
    </div>
  )
  return to ? <Link to={to} className="block rounded-lg transition-colors hover:bg-zinc-800/40">{body}</Link> : body
}

export function QuickAction({ to, icon: Icon, tone, children }: { to: string; icon: LucideIcon; tone: Tone; children: ReactNode }) {
  return (
    <Link to={to} className={`flex flex-1 basis-48 items-center justify-center gap-2.5 rounded-xl px-4 py-3 text-sm font-semibold ring-1 transition-colors hover:brightness-125 ${TONE[tone].tile}`}>
      <Icon className={`h-5 w-5 ${TONE[tone].text}`} />
      <span className="text-zinc-100">{children}</span>
      <ArrowRight className="ml-auto h-4 w-4 text-zinc-500" />
    </Link>
  )
}

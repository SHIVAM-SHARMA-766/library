import { Biohazard, Wrench } from 'lucide-react'
import { Link } from 'react-router'
import { cleanText, tacticLabel, tacticMeta, TONE, useTechniqueIndex, useAttackDomain } from '../lib/attack'
import { Chip, Empty, IdLink, Loading, Pager, Panel, PlatformIcons, ROW, TacticPill, TD, Table, usePaged } from './AttackKit'

// Shared pieces for ATT&CK entity detail pages (group, software, mitigation,
// campaign): their technique lists, tactic spread and dated activity.

export function TechniqueTable({ ids, limit, describe }: { ids: string[]; limit?: number; describe?: boolean }) {
  const { base } = useAttackDomain()
  const index = useTechniqueIndex()
  const rows = ids.map((id) => index.byId.get(id) ?? { id, name: id, tactics: [] as string[], platforms: [] as string[], summary: '' })
  const p = usePaged(rows, 25)
  if (index.isPending) return <div className="p-5"><Loading /></div>
  if (rows.length === 0) return <Empty>No techniques recorded.</Empty>
  const shown = limit ? rows.slice(0, limit) : p.slice
  return (
    <>
      <Table columns={[{ label: 'Technique ID' }, { label: 'Technique name' }, { label: 'Tactic' }, ...(describe ? [{ label: 'Description', className: 'hidden xl:table-cell' }] : []), { label: 'Platforms', className: 'hidden md:table-cell' }]}>
        {shown.map((t) => (
          <tr key={t.id} className={ROW}>
            <td className={TD}><IdLink to={`${base}/techniques/${t.id}`}>{t.id}</IdLink></td>
            <td className={TD}><Link to={`${base}/techniques/${t.id}`} className="text-zinc-200 hover:text-sky-200">{t.name}</Link></td>
            <td className={TD}>
              <span className="flex flex-wrap gap-1">
                {t.tactics.slice(0, 2).map((s) => <TacticPill key={s} shortname={s} />)}
                {t.tactics.length > 2 && <span className="text-xs text-zinc-500">+{t.tactics.length - 2}</span>}
              </span>
            </td>
            {describe && <td className={`${TD} hidden max-w-md xl:table-cell`}><span className="line-clamp-1 text-zinc-400">{cleanText(t.summary)}</span></td>}
            <td className={`${TD} hidden md:table-cell`}><PlatformIcons platforms={t.platforms} /></td>
          </tr>
        ))}
      </Table>
      {!limit && <Pager {...p} noun="techniques" />}
    </>
  )
}

// TacticSpread: how an entity's techniques distribute over tactics — one bar
// per tactic, coloured by tactic identity, count labels in text ink.
export function TacticSpread({ ids }: { ids: string[] }) {
  const index = useTechniqueIndex()
  const counts = new Map<string, number>()
  for (const id of ids) for (const s of index.byId.get(id)?.tactics ?? []) counts.set(s, (counts.get(s) ?? 0) + 1)
  const rows = [...counts.entries()].sort((a, b) => b[1] - a[1])
  if (rows.length === 0) return <p className="text-sm text-zinc-500">{index.isPending ? 'Loading…' : 'No techniques recorded.'}</p>
  const max = rows[0][1]
  return (
    <ul className="space-y-2">
      {rows.map(([s, n]) => {
        const m = tacticMeta(s)
        const Icon = m.icon
        return (
          <li key={s} className="grid grid-cols-[minmax(0,10rem)_1fr_2rem] items-center gap-3 text-sm" title={`${tacticLabel(s)}: ${n}`}>
            <span className="flex min-w-0 items-center gap-2 text-zinc-300"><Icon className={`h-3.5 w-3.5 shrink-0 ${TONE[m.tone].text}`} /><span className="truncate">{tacticLabel(s)}</span></span>
            <span className="h-2 overflow-hidden rounded-full bg-zinc-800/80"><span className={`block h-full rounded-full ${TONE[m.tone].bar}`} style={{ width: `${(n / max) * 100}%` }} /></span>
            <span className="text-right text-zinc-300 tabular-nums">{n}</span>
          </li>
        )
      })}
    </ul>
  )
}

export function Timeline({ items, empty }: { items: { date: string; label: string; sub?: string; to?: string }[]; empty: string }) {
  if (items.length === 0) return <p className="text-sm text-zinc-500">{empty}</p>
  return (
    <ol className="relative space-y-4 pl-6 before:absolute before:top-2 before:bottom-2 before:left-[7px] before:w-px before:bg-sky-500/30">
      {items.map((it, i) => (
        <li key={i} className="relative">
          <span className="absolute top-1 -left-6 h-[15px] w-[15px] rounded-full border-2 border-zinc-950 bg-sky-400 ring-2 ring-sky-500/30" />
          <div className="font-mono text-sm font-semibold text-sky-300">{it.date}</div>
          <div className="text-sm text-zinc-200">{it.to ? <Link to={it.to} className="hover:text-sky-200">{it.label}</Link> : it.label}</div>
          {it.sub && <div className="text-xs text-zinc-500">{it.sub}</div>}
        </li>
      ))}
    </ol>
  )
}

export function RefTable({ title, items, empty }: { title: string; items: { to: string; id: string; name: string }[]; empty: string }) {
  return (
    <Panel title={`${title} (${items.length})`} flush>
      {items.length === 0 ? <Empty>{empty}</Empty> : (
        <Table columns={[{ label: 'ID' }, { label: 'Name' }]}>
          {items.map((it) => (
            <tr key={it.id} className={ROW}>
              <td className={`${TD} w-32`}><IdLink to={it.to}>{it.id}</IdLink></td>
              <td className={TD}><Link to={it.to} className="text-zinc-200 hover:text-sky-200">{it.name}</Link></td>
            </tr>
          ))}
        </Table>
      )}
    </Panel>
  )
}

export function SoftwareType({ type }: { type?: string }) {
  if (type === 'malware') return <Chip tone="red"><Biohazard className="h-3.5 w-3.5" />Malware</Chip>
  if (type === 'tool') return <Chip tone="sky"><Wrench className="h-3.5 w-3.5" />Tool</Chip>
  return <span className="text-zinc-600">—</span>
}

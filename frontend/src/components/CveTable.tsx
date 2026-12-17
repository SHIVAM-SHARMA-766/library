import { ArrowDown, ArrowUp } from 'lucide-react'
import { Link } from 'react-router'
import type { CveSummary } from '../api/types'
import { fmtDate, fmtEpss } from '../lib/format'
import { bestScore, severityFill, severityText } from '../lib/severity'
import { ExploitTag, RansomwareTag, Tag } from './ui'

export type SortKey = 'published' | 'kev_added' | 'epss' | 'cvss'

export interface SortState {
  sort: string
  desc: boolean
  onSort: (key: SortKey) => void
}

const muted = <span className="text-zinc-600">n/a</span>

const ssvcTone: Record<string, 'red' | 'amber' | 'zinc'> = { active: 'red', poc: 'amber', none: 'zinc' }

const SORTS: [SortKey, string][] = [['published', 'Published'], ['kev_added', 'KEV listed'], ['epss', 'EPSS'], ['cvss', 'CVSS']]

export function CveTable({ items, sort }: { items: CveSummary[]; sort: SortState }) {
  if (items.length === 0) {
    return <p className="py-12 text-center text-sm text-zinc-500">No CVEs match this query.</p>
  }
  return (
    <>
      <CveCards items={items} sort={sort} />
      <CveRows items={items} sort={sort} />
    </>
  )
}

function CveCards({ items, sort }: { items: CveSummary[]; sort: SortState }) {
  const current = SORTS.find(([k]) => k === sort.sort)?.[0] ?? 'published'
  const Arrow = sort.desc ? ArrowDown : ArrowUp
  return (
    <div className="md:hidden">
      <div className="mb-2 flex items-center gap-2 text-sm text-zinc-400">
        <label htmlFor="cve-sort" className="text-xs font-medium text-zinc-500">Sort by</label>
        <select
          id="cve-sort"
          value={current}
          onChange={(e) => sort.onSort(e.target.value as SortKey)}
          className="rounded-lg border border-zinc-800 bg-zinc-900 px-2 py-1 text-sm text-zinc-200"
        >
          {SORTS.map(([k, label]) => <option key={k} value={k}>{label}</option>)}
        </select>
        <button onClick={() => sort.onSort(current)} className="rounded-lg border border-zinc-800 p-1.5 text-zinc-400 hover:text-zinc-200" aria-label={sort.desc ? 'Descending; switch to ascending' : 'Ascending; switch to descending'}>
          <Arrow className="h-4 w-4" />
        </button>
      </div>
      <ul className="divide-y divide-zinc-800/50">
        {items.map((c) => {
          const score = bestScore(c)
          const title = c.state === 'REJECTED' ? `Rejected · ${c.description ?? ''}` : c.title ?? c.description
          return (
            <li key={c.id}>
              <Link to={`/cves/${c.id}`} className="block rounded-lg py-3 transition-colors active:bg-white/[0.03]">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="font-mono text-[13px] font-semibold text-amber-300">{c.id}</span>
                  {score != null && <span className={`text-sm font-semibold tabular-nums ${severityText[c.severity]}`}>{score.toFixed(1)}</span>}
                  {c.kev && <Tag tone="red">KEV</Tag>}
                  {c.ransomware && <RansomwareTag />}
                  {c.has_exploit && <ExploitTag />}
                </div>
                <p className={`mt-1 line-clamp-2 text-sm ${c.title ? 'text-zinc-200' : 'text-zinc-400'}`}>{title ?? <span className="text-zinc-600 italic">no title filed</span>}</p>
                <div className="mt-1.5 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-zinc-500">
                  {c.vendor && <span className="max-w-[12rem] truncate text-zinc-400">{c.vendor}</span>}
                  <span>{fmtDate(c.date_published)}</span>
                  {c.epss_score != null && <span>EPSS {fmtEpss(c.epss_score)}</span>}
                  {c.ssvc_exploitation && <Tag tone={ssvcTone[c.ssvc_exploitation] ?? 'zinc'}>SSVC {c.ssvc_exploitation}</Tag>}
                  <CweLinks ids={c.cwe_ids} plain />
                </div>
              </Link>
            </li>
          )
        })}
      </ul>
    </div>
  )
}

function CweLinks({ ids, max = 2, plain }: { ids: string[]; max?: number; plain?: boolean }) {
  if (!ids?.length) return null
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      {ids.slice(0, max).map((w) => plain ? (
        <span key={w} className="rounded bg-rose-500/10 px-1.5 py-px font-mono text-[11px] text-rose-300 ring-1 ring-rose-500/20">{w}</span>
      ) : (
        <Link key={w} to={`/cwe/${w}`} onClick={(e) => e.stopPropagation()} title="Weakness (CWE) — open in the knowledge base" className="rounded bg-rose-500/10 px-1.5 py-px font-mono text-[11px] text-rose-300 ring-1 ring-rose-500/20 hover:bg-rose-500/20">{w}</Link>
      ))}
      {ids.length > max && <span className="text-[11px] text-zinc-500">+{ids.length - max}</span>}
    </span>
  )
}

function CveRows({ items, sort }: { items: CveSummary[]; sort: SortState }) {
  return (
    <div className="hidden overflow-x-auto md:block">
      <table className="w-full min-w-[960px] table-fixed text-sm">
        <colgroup>
          <col className="w-44" />
          <col />
          <col className="w-52" />
          <col className="w-24" />
          <col className="w-28" />
        </colgroup>
        <thead>
          <tr className="border-b border-zinc-800 bg-zinc-900/60 text-left text-[13px] font-semibold text-zinc-300">
            <SortHeader label="CVE · CVSS" k="cvss" sort={sort} />
            <th className="px-3 py-3">Vulnerability</th>
            <SortHeader label="Signals · KEV" k="kev_added" sort={sort} />
            <SortHeader label="EPSS" k="epss" sort={sort} align="right" />
            <SortHeader label="Published" k="published" sort={sort} align="right" />
          </tr>
        </thead>
        <tbody className="divide-y divide-zinc-800/70">
          {items.map((c) => {
            const score = bestScore(c)
            const title = c.title ?? c.description
            return (
              <tr key={c.id} className="group transition-colors hover:bg-amber-500/[0.035]">
                <td className="relative py-3 pr-3 pl-4 align-top">
                  <span className="absolute inset-y-2 left-0 w-1 rounded-r" style={{ background: severityFill[c.severity] ?? 'var(--sev-other)' }} />
                  <Link to={`/cves/${c.id}`} className="block font-mono text-[13px] font-semibold text-amber-300 transition-colors hover:text-amber-200">{c.id}</Link>
                  <span className={`mt-0.5 inline-flex items-baseline gap-1 text-xs ${score != null ? severityText[c.severity] : 'text-zinc-600'}`}>
                    <span className="font-semibold tabular-nums">{score != null ? score.toFixed(1) : 'n/a'}</span>
                    <span className="text-zinc-500 capitalize">{c.severity === 'UNKNOWN' ? 'unscored' : c.severity.toLowerCase()}</span>
                  </span>
                </td>
                <td className="min-w-0 px-3 py-3 align-top">
                  <Link to={`/cves/${c.id}`} className="block truncate" title={title ?? undefined}>
                    {c.state === 'REJECTED' ? <span className="text-zinc-500">Rejected · {c.description}</span>
                      : title ? <span className={`${c.title ? 'text-zinc-100' : 'text-zinc-300'} group-hover:text-white`}>{title}</span>
                        : <span className="text-zinc-600 italic">no title filed</span>}
                  </Link>
                  <div className="mt-1 flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-zinc-500">
                    {c.vendor && <span className="max-w-[14rem] truncate text-zinc-400" title={c.vendor}>{c.vendor}</span>}
                    <CweLinks ids={c.cwe_ids} />
                  </div>
                </td>
                <td className="px-3 py-3 align-top">
                  <div className="flex flex-wrap gap-1">
                    {c.kev && <span title={c.kev_date_added ? `In CISA KEV since ${fmtDate(c.kev_date_added)}` : 'In CISA KEV'}><Tag tone="red">KEV{c.kev_date_added && <span className="ml-1 font-normal opacity-80">{fmtDate(c.kev_date_added)}</span>}</Tag></span>}
                    {c.ransomware && <RansomwareTag />}
                    {c.has_exploit && <ExploitTag />}
                    {c.ssvc_exploitation && c.ssvc_exploitation !== 'none' && <Tag tone={ssvcTone[c.ssvc_exploitation] ?? 'zinc'}>SSVC {c.ssvc_exploitation}</Tag>}
                    {!c.kev && !c.ransomware && !c.has_exploit && (!c.ssvc_exploitation || c.ssvc_exploitation === 'none') && <span className="text-xs text-zinc-600">—</span>}
                  </div>
                </td>
                <td className="px-3 py-3 text-right align-top text-zinc-300 tabular-nums" title={c.epss_percentile != null ? `${(c.epss_percentile * 100).toFixed(1)}th percentile` : undefined}>
                  {c.epss_score != null ? fmtEpss(c.epss_score) : muted}
                </td>
                <td className="px-3 py-3 text-right align-top text-zinc-400 tabular-nums">{fmtDate(c.date_published)}</td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

function SortHeader({ label, k, sort, align }: { label: string; k: SortKey; sort: SortState; align?: 'right' }) {
  const active = sort.sort === k
  const Arrow = sort.desc ? ArrowDown : ArrowUp
  return (
    <th className={`px-3 py-3 first:pl-4 ${align === 'right' ? 'text-right' : ''}`} aria-sort={active ? (sort.desc ? 'descending' : 'ascending') : undefined}>
      <button
        onClick={() => sort.onSort(k)}
        className={`inline-flex items-center gap-1 transition-colors hover:text-white ${active ? 'text-amber-300' : ''}`}
        title={`Sort by ${label.toLowerCase()}`}
      >
        {label}
        {active && <Arrow className="h-3 w-3" />}
      </button>
    </th>
  )
}

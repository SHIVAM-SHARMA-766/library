import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { Activity, Crosshair, ExternalLink, Filter, ScanSearch, ShieldAlert, Skull, Sparkles, Tags } from 'lucide-react'
import type { ReactNode } from 'react'
import { useDeferredValue, useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { api } from '../api/client'
import type { IOC } from '../api/types'
import { AboutCard, Empty, ErrorPanel, FilterSelect, Loading, Pager, ROW, StatCard, TD, Table, Toolbar } from '../components/AttackKit'
import { Breakdown, CopyButton, DailyBars, FilterChip, Panel, ThreatShell, fmtBytes, sourceName, threatLabel, typeMeta } from '../components/ThreatKit'
import type { IocType } from '../components/ThreatKit'
import { TONE } from '../lib/attack'
import { fmtNumber, relativeTime } from '../lib/format'

// ThreatTypePage (/threats/ip | domain | url | hash): one indicator type —
// its own breakdowns (ports and networks for IPs, TLDs for domains, hosts and
// status for URLs, file types for hashes) and a table with the columns that
// matter for it. Filters live in the URL.

const HINT: Record<IocType, string> = {
  ip: 'Block at the firewall or proxy, and search flow logs for past connections.',
  domain: 'Sinkhole or block in DNS, and search resolver logs for lookups.',
  url: 'Block at the web proxy; an online URL is still serving its payload.',
  hash: 'Search EDR and file-integrity data for the hash; a match means the sample landed.',
}

const str = (i: IOC, k: string) => {
  const v = i.detail?.[k]
  return typeof v === 'string' || typeof v === 'number' ? String(v) : ''
}
const tags = (i: IOC) => (Array.isArray(i.detail?.tags) ? (i.detail!.tags as string[]) : [])

export function ThreatTypePage({ type }: { type: IocType }) {
  const t = typeMeta(type)
  const [params, setParams] = useSearchParams()
  const source = params.get('source') ?? ''
  const malware = params.get('malware') ?? ''
  const threat = params.get('threat') ?? ''
  const facet = params.get('facet') ?? ''
  const value = params.get('value') ?? ''
  const q = params.get('q') ?? ''
  const query = useDeferredValue(q.trim())
  const [page, setPage] = useState(1)
  const [size, setSize] = useState(50)
  const filtered = !!(source || malware || threat || facet || q)

  const set = (changes: Record<string, string>) => {
    const next = new URLSearchParams(params)
    for (const [k, v] of Object.entries(changes)) v ? next.set(k, v) : next.delete(k)
    setParams(next, { replace: true })
    setPage(1)
  }

  const facets = useQuery({ queryKey: ['threat-facets', type], queryFn: () => api.threatFacets(type), staleTime: 60_000 })
  const list = useQuery({
    queryKey: ['threats', type, source, malware, threat, facet, value, query, page, size],
    queryFn: () => api.threats({ type, source, malware, threat_type: threat, facet, value, q: query, limit: size, offset: (page - 1) * size }),
    placeholderData: keepPreviousData,
  })
  const f = facets.data
  const groupLabel = f?.groups.find((g) => g.key === facet)?.label ?? facet

  return (
    <ThreatShell type={type} title={t.plural} subtitle={t.blurb} crumbs={[{ label: t.plural }]}>
      {facets.isError ? <ErrorPanel error={facets.error} /> : (
        <>
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-[1fr_1fr_1fr_1fr_1.6fr]">
            <StatCard icon={t.icon} tone={t.tone} value={f ? fmtNumber(f.total) : '—'} label={t.plural} />
            <StatCard icon={Sparkles} tone="orange" value={f ? fmtNumber(f.new_7d) : '—'} label={f ? `New this week · ${fmtNumber(f.new_24h)} today` : 'New this week'} />
            <StatCard icon={Crosshair} tone="emerald" value={f ? fmtNumber(f.high_confidence) : '—'} label="High confidence (≥ 75%)" />
            <StatCard icon={Skull} tone="violet" value={f?.malware.find((m) => !m.name.startsWith('Unknown'))?.name ?? '—'} label="Most reported family" />
            <AboutCard title="What to do with these" icon={ScanSearch}>{HINT[type]}</AboutCard>
          </div>

          <div className="grid gap-5 xl:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)]">
            <Panel icon={Activity} title="New per day · last 30 days">{f ? <DailyBars days={f.daily} tone={t.tone} /> : <Loading />}</Panel>
            <Panel icon={Skull} title="Malware families" flush action={<span className="text-xs text-zinc-500">click to filter</span>}>
              {f ? <Breakdown items={f.malware.slice(0, 8)} total={f.total} active={malware} onPick={(m) => set({ malware: m === malware ? '' : m })} tone={t.tone} /> : <div className="p-5"><Loading /></div>}
            </Panel>
          </div>

          {f && (
            <div className={`grid gap-5 md:grid-cols-2 ${f.groups.length + 1 >= 4 ? 'xl:grid-cols-4' : 'xl:grid-cols-3'}`}>
              {f.groups.map((g) => (
                <Panel key={g.key} icon={g.key === 'tag' ? Tags : Filter} title={g.label} flush>
                  <Breakdown items={g.items.slice(0, 8)} total={f.total} active={facet === g.key ? value : ''} tone={t.tone}
                    label={(s) => (g.key === 'tld' ? `.${s}` : g.key === 'asn' ? s : s)}
                    onPick={(v) => (facet === g.key && value === v ? set({ facet: '', value: '' }) : set({ facet: g.key, value: v }))}
                    empty="Not reported by the feeds yet." />
                </Panel>
              ))}
              <Panel icon={ShieldAlert} title="Threat types" flush>
                <Breakdown items={f.threat_types} total={f.total} active={threat} label={threatLabel} tone={t.tone} onPick={(v) => set({ threat: v === threat ? '' : v })} />
              </Panel>
            </div>
          )}
        </>
      )}

      <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
        <div className="flex flex-wrap items-center gap-2.5 border-b border-zinc-800/70 px-5 py-3.5">
          <t.icon className={`h-[18px] w-[18px] ${TONE[t.tone].text}`} />
          <h2 className="text-[15px] font-semibold text-zinc-100">{t.plural}</h2>
          {list.data && <span className="text-sm text-zinc-400"><span className="font-semibold text-zinc-200 tabular-nums">{fmtNumber(list.data.total)}</span>{filtered && ' matching'}</span>}
        </div>
        <div className="border-b border-zinc-800/70 p-4">
          <Toolbar query={q} onQuery={(v) => set({ q: v })} placeholder={`Search ${t.plural.toLowerCase()} or malware…`} onClear={() => setParams({}, { replace: true })} canClear={filtered}>
            <FilterSelect label="Feed" value={source} onChange={(v) => set({ source: v })} options={(f?.sources ?? []).map((s) => ({ value: s.name, label: sourceName(s.name) }))} />
            {malware && <FilterChip label="Malware" value={malware} onClear={() => set({ malware: '' })} />}
            {threat && <FilterChip label="Threat" value={threatLabel(threat)} onClear={() => set({ threat: '' })} />}
            {facet && value && <FilterChip label={groupLabel} value={facet === 'tld' ? `.${value}` : value} onClear={() => set({ facet: '', value: '' })} />}
          </Toolbar>
        </div>
        {list.isPending ? <div className="p-5"><Loading /></div> : list.isError ? <div className="p-5"><ErrorPanel error={list.error} /></div> : list.data.items.length === 0 ? (
          <Empty>No {t.plural.toLowerCase()}{filtered ? ' match these filters' : ' yet'}.</Empty>
        ) : (
          <div className={list.isPlaceholderData ? 'opacity-60' : ''}>
            <TypeTable type={type} items={list.data.items} onMalware={(m) => set({ malware: m })} />
            <Pager page={page} pages={Math.max(1, Math.ceil(list.data.total / size))} size={size} total={list.data.total} noun={t.plural.toLowerCase()} setPage={(n) => { setPage(n); window.scrollTo({ top: 0 }) }} setSize={(n) => { setSize(n); setPage(1) }} />
          </div>
        )}
      </section>
    </ThreatShell>
  )
}

function Value({ i, children }: { i: IOC; children?: ReactNode }) {
  return (
    <div className="min-w-0">
      <div className="flex items-center gap-1.5">
        <Link to={`/threats/${i.id}`} className="truncate font-mono text-[13px] text-zinc-100 hover:text-rose-200" title={i.value}>{i.value}</Link>
        <CopyButton value={i.value} />
        {i.reference && <a href={i.reference} target="_blank" rel="noreferrer" title="Open the feed’s report" className="shrink-0 text-zinc-600 hover:text-rose-300"><ExternalLink className="h-3.5 w-3.5" /></a>}
      </div>
      {children && <div className="truncate text-[11px] text-zinc-500">{children}</div>}
    </div>
  )
}

function MalwareCell({ i, onMalware }: { i: IOC; onMalware: (m: string) => void }) {
  return i.malware
    ? <button onClick={() => onMalware(i.malware!)} className={`rounded-full px-2.5 py-0.5 text-xs font-medium whitespace-nowrap ring-1 ring-inset ${i.malware.startsWith('Unknown') ? TONE.zinc.pill : TONE.rose.pill} hover:brightness-125`}>{i.malware}</button>
    : <span className="text-zinc-600">—</span>
}

function Confidence({ c }: { c: number }) {
  if (!c) return <span className="text-zinc-600">—</span>
  return (
    <div className="flex items-center gap-2">
      <div className="h-1.5 w-12 overflow-hidden rounded-full bg-zinc-800"><div className={`h-full rounded-full ${c >= 75 ? 'bg-emerald-500' : c >= 50 ? 'bg-amber-500' : 'bg-zinc-500'}`} style={{ width: `${c}%` }} /></div>
      <span className="text-xs text-zinc-300 tabular-nums">{c}%</span>
    </div>
  )
}

function Seen({ i }: { i: IOC }) {
  const seen = i.last_seen ?? i.first_seen
  return <span className="text-xs whitespace-nowrap text-zinc-500 tabular-nums" title={seen ?? undefined}>{seen ? relativeTime(seen) : '—'}</span>
}

function TypeTable({ type, items, onMalware }: { type: IocType; items: IOC[]; onMalware: (m: string) => void }) {
  const C = (label: string, className = '') => ({ label, className })
  if (type === 'ip') {
    return (
      <Table columns={[C('IP address'), C('Network', 'hidden lg:table-cell'), C('Malware', 'hidden md:table-cell'), C('Confidence', 'hidden sm:table-cell w-32'), C('Feed', 'hidden xl:table-cell'), C('Seen', 'text-right')]}>
        {items.map((i) => (
          <tr key={i.id} className={ROW}>
            <td className={`${TD} max-w-0 min-w-[12rem]`}><Value i={i}>{[str(i, 'port') && `port ${str(i, 'port')}`, i.threat_type && threatLabel(i.threat_type), str(i, 'status') && `C2 ${str(i, 'status')}`].filter(Boolean).join(' · ')}</Value></td>
            <td className={`${TD} hidden text-xs text-zinc-400 lg:table-cell`}>{str(i, 'as_name') ? <>{str(i, 'country') && <span className="mr-1.5 font-mono text-zinc-500">{str(i, 'country')}</span>}{str(i, 'as_name')}</> : '—'}</td>
            <td className={`${TD} hidden md:table-cell`}><MalwareCell i={i} onMalware={onMalware} /></td>
            <td className={`${TD} hidden sm:table-cell`}><Confidence c={i.confidence} /></td>
            <td className={`${TD} hidden text-xs text-zinc-400 xl:table-cell`}>{sourceName(i.source)}</td>
            <td className={`${TD} text-right`}><Seen i={i} /></td>
          </tr>
        ))}
      </Table>
    )
  }
  if (type === 'domain') {
    return (
      <Table columns={[C('Domain'), C('Malware', 'hidden md:table-cell'), C('Threat', 'hidden lg:table-cell'), C('Confidence', 'hidden sm:table-cell w-32'), C('Feed', 'hidden xl:table-cell'), C('Seen', 'text-right')]}>
        {items.map((i) => (
          <tr key={i.id} className={ROW}>
            <td className={`${TD} max-w-0 min-w-[14rem]`}><Value i={i}>{tags(i).slice(0, 3).join(' · ')}</Value></td>
            <td className={`${TD} hidden md:table-cell`}><MalwareCell i={i} onMalware={onMalware} /></td>
            <td className={`${TD} hidden text-xs text-zinc-400 lg:table-cell`}>{i.threat_type ? threatLabel(i.threat_type) : '—'}</td>
            <td className={`${TD} hidden sm:table-cell`}><Confidence c={i.confidence} /></td>
            <td className={`${TD} hidden text-xs text-zinc-400 xl:table-cell`}>{sourceName(i.source)}</td>
            <td className={`${TD} text-right`}><Seen i={i} /></td>
          </tr>
        ))}
      </Table>
    )
  }
  if (type === 'url') {
    return (
      <Table columns={[C('URL'), C('Status', 'hidden sm:table-cell'), C('Malware', 'hidden md:table-cell'), C('Feed', 'hidden xl:table-cell'), C('Seen', 'text-right')]}>
        {items.map((i) => {
          const st = str(i, 'url_status')
          return (
            <tr key={i.id} className={ROW}>
              <td className={`${TD} max-w-0 min-w-[16rem]`}><Value i={i}>{[str(i, 'host'), ...tags(i).slice(0, 3)].filter(Boolean).join(' · ')}</Value></td>
              <td className={`${TD} hidden sm:table-cell`}>{st ? <span className={`rounded-full px-2 py-0.5 text-[11px] font-medium ring-1 ring-inset ${st === 'online' ? TONE.red.pill : TONE.zinc.pill}`}>{st}</span> : <span className="text-zinc-600">—</span>}</td>
              <td className={`${TD} hidden md:table-cell`}><MalwareCell i={i} onMalware={onMalware} /></td>
              <td className={`${TD} hidden text-xs text-zinc-400 xl:table-cell`}>{sourceName(i.source)}</td>
              <td className={`${TD} text-right`}><Seen i={i} /></td>
            </tr>
          )
        })}
      </Table>
    )
  }
  return (
    <Table columns={[C('Hash'), C('File', 'hidden lg:table-cell'), C('Malware', 'hidden md:table-cell'), C('Feed', 'hidden xl:table-cell'), C('Seen', 'text-right')]}>
      {items.map((i) => {
        const algo = i.value.length === 32 ? 'MD5' : i.value.length === 40 ? 'SHA-1' : 'SHA-256'
        const size = Number(str(i, 'file_size'))
        return (
          <tr key={i.id} className={ROW}>
            <td className={`${TD} max-w-0 min-w-[16rem]`}><Value i={i}>{algo}{str(i, 'file_name') && ` · ${str(i, 'file_name')}`}</Value></td>
            <td className={`${TD} hidden text-xs text-zinc-400 lg:table-cell`}>{str(i, 'file_type') ? <><span className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-zinc-300">{str(i, 'file_type')}</span>{size > 0 && <span className="ml-2 tabular-nums">{fmtBytes(size)}</span>}</> : '—'}</td>
            <td className={`${TD} hidden md:table-cell`}><MalwareCell i={i} onMalware={onMalware} /></td>
            <td className={`${TD} hidden text-xs text-zinc-400 xl:table-cell`}>{sourceName(i.source)}</td>
            <td className={`${TD} text-right`}><Seen i={i} /></td>
          </tr>
        )
      })}
    </Table>
  )
}

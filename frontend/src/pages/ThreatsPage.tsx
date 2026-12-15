import { useQuery } from '@tanstack/react-query'
import { Activity, ArrowRight, Crosshair, Database, ExternalLink, Rss, ScanSearch, ShieldAlert, Skull, Sparkles, Tags } from 'lucide-react'
import { Link, Navigate, useSearchParams } from 'react-router'
import { api } from '../api/client'
import { AboutCard, ErrorPanel, Loading, ROW, StatCard, TD, Table } from '../components/AttackKit'
import { Breakdown, DailyBars, Panel, SOURCES, ThreatShell, TYPES, sourceName, threatLabel, typeMeta } from '../components/ThreatKit'
import { TONE } from '../lib/attack'
import { fmtNumber, relativeTime } from '../lib/format'

// ThreatsPage (/threats) is the threat-intel overview: how much, how fresh,
// which malware and feeds — and one card per indicator type that leads to
// that type's own page (/threats/ip, /domain, /url, /hash).

export function ThreatsPage() {
  const [params] = useSearchParams()
  const legacyType = params.get('type')
  const facets = useQuery({ queryKey: ['threat-facets', ''], queryFn: () => api.threatFacets(''), staleTime: 60_000, enabled: !legacyType })
  const stats = useQuery({ queryKey: ['threat-stats'], queryFn: () => api.threatStats(), staleTime: 60_000, enabled: !legacyType })
  const latest = useQuery({ queryKey: ['threats-latest'], queryFn: () => api.threats({ limit: 8 }), staleTime: 60_000, enabled: !legacyType })

  // Old links (/threats?type=ip&malware=…) moved to the type pages.
  if (legacyType) {
    const rest = new URLSearchParams(params)
    rest.delete('type')
    return <Navigate to={`/threats/${legacyType}${rest.size ? `?${rest}` : ''}`} replace />
  }

  const f = facets.data
  const families = stats.data?.insights.malware ?? []

  return (
    <ThreatShell>
      {facets.isError ? <ErrorPanel error={facets.error} /> : (
        <>
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-[1fr_1fr_1fr_1fr_1.6fr]">
            <StatCard icon={ShieldAlert} tone="rose" value={f ? fmtNumber(f.total) : '—'} label="Indicators" />
            <StatCard icon={Sparkles} tone="orange" value={f ? fmtNumber(f.new_7d) : '—'} label={f ? `New this week · ${fmtNumber(f.new_24h)} today` : 'New this week'} />
            <StatCard icon={Crosshair} tone="emerald" value={f ? fmtNumber(f.high_confidence) : '—'} label="High confidence (≥ 75%)" />
            <StatCard icon={Rss} tone="sky" value={f ? fmtNumber(f.sources.length) : '—'} label="Live feeds" />
            <AboutCard title="Weigh before you block" icon={ScanSearch}>One report doesn’t make a value malicious. Check confidence and recency{f?.last_synced ? ` — synced ${relativeTime(f.last_synced)}` : ''}.</AboutCard>
          </div>

          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            {TYPES.map((t) => {
              const sum = f?.types?.find((x) => x.type === t.key)
              const Icon = t.icon
              const share = f?.total && sum ? (sum.count / f.total) * 100 : 0
              return (
                <Link key={t.key} to={`/threats/${t.key}`} className="group relative flex flex-col overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/50 p-5 transition-colors hover:border-zinc-700 hover:bg-zinc-900">
                  <span className={`absolute inset-x-0 top-0 h-0.5 ${TONE[t.tone].bar}`} />
                  <div className="flex items-start justify-between">
                    <span className={`flex h-12 w-12 items-center justify-center rounded-xl ring-1 ${TONE[t.tone].tile}`}><Icon className={`h-6 w-6 ${TONE[t.tone].text}`} /></span>
                    <ArrowRight className="h-4 w-4 text-zinc-600 transition-transform group-hover:translate-x-0.5 group-hover:text-zinc-300" />
                  </div>
                  <div className="mt-4 text-3xl font-bold tracking-tight text-white tabular-nums">{sum ? fmtNumber(sum.count) : '—'}</div>
                  <div className="text-sm font-medium text-zinc-200">{t.plural}</div>
                  <p className="mt-1 text-xs text-zinc-500">{t.blurb}</p>
                  <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-zinc-800"><div className={`h-full rounded-full ${TONE[t.tone].bar}`} style={{ width: `${Math.max(2, share)}%` }} /></div>
                  <div className="mt-1.5 flex justify-between text-[11px] text-zinc-500 tabular-nums">
                    <span>{share.toFixed(0)}% of all</span>
                    <span>{sum ? `+${fmtNumber(sum.new_7d)} this week` : ''}</span>
                  </div>
                  {sum && sum.malware.length > 0 && (
                    <div className="mt-3 flex flex-wrap gap-1.5 border-t border-zinc-800/70 pt-3">
                      {sum.malware.map((m) => <span key={m.name} className={`rounded-full px-2 py-0.5 text-[11px] ring-1 ring-inset ${TONE[t.tone].pill}`}>{m.name}</span>)}
                    </div>
                  )}
                </Link>
              )
            })}
          </div>

          <div className="grid gap-5 xl:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)]">
            <Panel icon={Activity} title="New indicators · last 30 days" action={f && <span className="text-xs text-zinc-500 tabular-nums">{fmtNumber(f.daily.reduce((n, d) => n + d.count, 0))} total</span>}>
              {f ? <DailyBars days={f.daily} /> : <Loading />}
            </Panel>
            <Panel icon={Tags} title="Threat types" flush>
              {f ? <Breakdown items={f.threat_types} total={f.total} label={threatLabel} /> : <div className="p-5"><Loading /></div>}
            </Panel>
          </div>

          <div className="grid gap-5 xl:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)]">
            <Panel icon={Skull} title="Malware families" flush action={<span className="text-xs text-zinc-500">open a family on a type page</span>}>
              {stats.isPending ? <div className="p-5"><Loading /></div> : (
                <ul className="divide-y divide-zinc-800/70">
                  {families.map((m) => (
                    <li key={m.name} className="flex flex-wrap items-center gap-x-4 gap-y-2 px-5 py-2.5">
                      <span className={`w-44 truncate text-sm font-medium ${m.name.startsWith('Unknown') ? 'text-zinc-500' : 'text-zinc-200'}`}>{m.name}</span>
                      <span className="flex flex-1 flex-wrap gap-1.5">
                        {TYPES.filter((t) => m.by_type[t.key]).map((t) => {
                          const I = t.icon
                          return (
                            <Link key={t.key} to={`/threats/${t.key}?malware=${encodeURIComponent(m.name)}`} className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] ring-1 ring-inset hover:brightness-125 ${TONE[t.tone].pill}`}>
                              <I className="h-3 w-3" />{fmtNumber(m.by_type[t.key])}
                            </Link>
                          )
                        })}
                      </span>
                      <span className="text-sm text-zinc-400 tabular-nums">{fmtNumber(m.count)}</span>
                    </li>
                  ))}
                </ul>
              )}
            </Panel>
            <Panel icon={Database} title="Feeds" flush>
              <ul className="divide-y divide-zinc-800/70">
                {(f?.sources ?? []).map((s) => {
                  const meta = SOURCES[s.name]
                  return (
                    <li key={s.name} className="flex items-start gap-3 px-5 py-3">
                      <span className="mt-1.5 h-2 w-2 shrink-0 rounded-full bg-emerald-400" title="Syncing" />
                      <div className="min-w-0 flex-1">
                        <div className="flex items-baseline justify-between gap-2">
                          {meta ? <a href={meta.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-sm font-medium text-zinc-100 hover:text-rose-200">{meta.name}<ExternalLink className="h-3 w-3 text-zinc-600" /></a> : <span className="text-sm font-medium text-zinc-100">{s.name}</span>}
                          <span className="text-sm text-zinc-400 tabular-nums">{fmtNumber(s.count)}</span>
                        </div>
                        {meta && <p className="text-xs text-zinc-500">{meta.blurb}</p>}
                      </div>
                    </li>
                  )
                })}
              </ul>
            </Panel>
          </div>

          <Panel icon={Sparkles} title="Latest indicators" flush>
            {latest.isPending ? <div className="p-5"><Loading /></div> : latest.isError ? <div className="p-5"><ErrorPanel error={latest.error} /></div> : (
              <Table columns={[{ label: 'Indicator' }, { label: 'Malware', className: 'hidden md:table-cell' }, { label: 'Threat', className: 'hidden lg:table-cell' }, { label: 'Feed', className: 'hidden sm:table-cell' }, { label: 'Seen', className: 'text-right' }]}>
                {latest.data.items.map((i) => {
                  const t = typeMeta(i.type)
                  const I = t.icon
                  const seen = i.last_seen ?? i.first_seen
                  return (
                    <tr key={i.id} className={ROW}>
                      <td className={`${TD} max-w-0 min-w-[14rem]`}>
                        <Link to={`/threats/${i.id}`} className="flex items-center gap-3 hover:text-rose-200">
                          <span className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-md ring-1 ${TONE[t.tone].tile}`}><I className={`h-3.5 w-3.5 ${TONE[t.tone].text}`} /></span>
                          <span className="truncate font-mono text-[13px] text-zinc-200">{i.value}</span>
                        </Link>
                      </td>
                      <td className={`${TD} hidden text-sm text-zinc-300 md:table-cell`}>{i.malware || <span className="text-zinc-600">—</span>}</td>
                      <td className={`${TD} hidden text-xs text-zinc-400 lg:table-cell`}>{i.threat_type ? threatLabel(i.threat_type) : '—'}</td>
                      <td className={`${TD} hidden text-xs text-zinc-400 sm:table-cell`}>{sourceName(i.source)}</td>
                      <td className={`${TD} text-right text-xs text-zinc-500 tabular-nums`}>{seen ? relativeTime(seen) : '—'}</td>
                    </tr>
                  )
                })}
              </Table>
            )}
          </Panel>
        </>
      )}
    </ThreatShell>
  )
}

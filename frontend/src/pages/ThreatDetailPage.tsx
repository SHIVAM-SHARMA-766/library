import { useQuery } from '@tanstack/react-query'
import { ArrowRight, Clock, ExternalLink, Gauge as GaugeIcon, Layers, ListTree, Search, Skull } from 'lucide-react'
import type { ReactNode } from 'react'
import { Link, useParams } from 'react-router'
import { api, ApiError } from '../api/client'
import type { IOC, IOCDetail } from '../api/types'
import { Chip, Empty, ErrorPanel, FactList, Loading, ROW, SideCard, TD, Table } from '../components/AttackKit'
import { TONE } from '../lib/attack'
import { fmtDate, fmtNumber, relativeTime } from '../lib/format'
import { CopyButton, Panel, ThreatShell, fmtBytes, sourceName, threatLabel, typeMeta } from '../components/ThreatKit'

// ThreatDetailPage (/threats/:id): one indicator — what the feed says about
// it, where to look it up, and the other indicators of the same malware.

export function ThreatDetailPage() {
  const { id = '' } = useParams()
  const q = useQuery({ queryKey: ['threat', id], queryFn: () => api.threat(id) })
  const crumbs = [{ label: 'Indicators', to: '/threats' }, { label: q.data ? short(q.data.value) : `#${id}` }]

  if (q.isPending) return <ThreatShell crumbs={crumbs}><Loading /></ThreatShell>
  if (q.isError) {
    return (
      <ThreatShell crumbs={crumbs}>
        {q.error instanceof ApiError && q.error.status === 404 ? <Empty>This indicator is no longer in the feed.</Empty> : <ErrorPanel error={q.error} />}
      </ThreatShell>
    )
  }
  const d = q.data
  const t = typeMeta(d.type)
  const Icon = t.icon
  const det = d.detail ?? {}
  const str = (k: string) => (typeof det[k] === 'string' || typeof det[k] === 'number' ? String(det[k]) : '')
  const tags = Array.isArray(det.tags) ? (det.tags as string[]) : []

  return (
    <ThreatShell type={d.type} crumbs={[{ label: t.plural, to: `/threats/${d.type}` }, { label: short(d.value) }]}>
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_24rem]">
        <section className="relative overflow-hidden rounded-xl border border-zinc-800 bg-gradient-to-br from-zinc-900/80 to-zinc-950 p-5">
          <span className={`absolute inset-y-0 left-0 w-1 ${TONE[t.tone].bar}`} />
          <div className="flex flex-col gap-5 sm:flex-row">
            <span className={`flex h-20 w-20 shrink-0 items-center justify-center rounded-2xl ring-1 ${TONE[t.tone].tile}`}><Icon className={`h-10 w-10 ${TONE[t.tone].text}`} /></span>
            <div className="min-w-0 flex-1">
              <div className="text-[11px] font-semibold tracking-wider text-zinc-500 uppercase">{str('ioc_type_desc') || t.label}{str('port') && ` · port ${str('port')}`}</div>
              <div className="mt-1 flex items-start gap-2">
                <h1 className="min-w-0 font-mono text-xl font-bold break-all text-white">{d.value}</h1>
                <span className="mt-1.5"><CopyButton value={d.value} /></span>
              </div>
              <div className="mt-3 flex flex-wrap gap-2">
                {d.malware && <Link to={`/threats/${d.type}?malware=${encodeURIComponent(d.malware)}`}><Chip tone={d.malware.startsWith('Unknown') ? 'zinc' : 'rose'}><Skull className="h-3 w-3" />{d.malware}</Chip></Link>}
                {d.threat_type && <Chip tone="orange">{threatLabel(d.threat_type)}</Chip>}
                {tags.map((x) => <Chip key={x}>{x}</Chip>)}
              </div>
              <p className="mt-3 max-w-3xl text-sm leading-relaxed text-zinc-400">{summary(d)}</p>
            </div>
          </div>
        </section>
        <SideCard icon={GaugeIcon} title="Confidence">
          <ConfidenceMeter value={d.confidence} source={sourceName(d.source)} />
          <div className="mt-4 border-t border-zinc-800 pt-4">
            <FactList rows={[
              ['Feed', sourceName(d.source)],
              ['First seen', d.first_seen ? fmtDate(d.first_seen) : '—'],
              ['Last seen', d.last_seen ? relativeTime(d.last_seen) : <span className="text-zinc-500">not reported</span>],
              ['Synced', relativeTime(d.synced_at)],
            ]} />
          </div>
        </SideCard>
      </div>

      <div className="grid gap-5 xl:grid-cols-2">
        <Panel icon={ListTree} title="Feed details">
          <FeedFacts d={d} str={str} />
        </Panel>
        <Panel icon={Search} title="Look it up">
          <p className="mb-3 text-xs text-zinc-500">Open this indicator in free public services. Links open in a new tab; nothing is sent until you click.</p>
          <div className="grid gap-2 sm:grid-cols-2">
            {pivots(d).map((p) => (
              <a key={p.name} href={p.href} target="_blank" rel="noreferrer" className="group flex items-center gap-3 rounded-xl border border-zinc-800 bg-zinc-950/40 px-3.5 py-2.5 transition-colors hover:border-rose-500/30 hover:bg-zinc-900">
                <span className="min-w-0 flex-1">
                  <span className="block text-sm font-medium text-zinc-200 group-hover:text-white">{p.name}</span>
                  <span className="block truncate text-xs text-zinc-500">{p.what}</span>
                </span>
                <ExternalLink className="h-3.5 w-3.5 shrink-0 text-zinc-600 group-hover:text-rose-300" />
              </a>
            ))}
          </div>
        </Panel>
      </div>


      {d.other_sources.length > 0 && (
        <Panel icon={Layers} title={`Also reported by ${d.other_sources.length} other feed${d.other_sources.length === 1 ? '' : 's'}`} flush>
          <IocMini items={d.other_sources} />
        </Panel>
      )}

      {d.same_malware.length > 0 && (
        <Panel icon={Skull} title={`More ${d.malware} indicators`} flush action={<Link to={`/threats/${d.type}?malware=${encodeURIComponent(d.malware!)}`} className="inline-flex items-center gap-1 text-xs text-rose-300 hover:text-rose-200">All {fmtNumber(d.malware_total)} <ArrowRight className="h-3 w-3" /></Link>}>
          <IocMini items={d.same_malware} />
        </Panel>
      )}
    </ThreatShell>
  )
}

// ConfidenceMeter: the feed's confidence as a number, a verdict and a
// ten-step bar.
function ConfidenceMeter({ value, source }: { value: number; source: string }) {
  const level = !value ? { label: 'Not rated', text: 'text-zinc-400', pill: 'bg-zinc-800 text-zinc-300 ring-zinc-700', bar: 'bg-zinc-500' }
    : value >= 75 ? { label: 'High confidence', text: 'text-emerald-300', pill: 'bg-emerald-500/10 text-emerald-300 ring-emerald-500/30', bar: 'bg-emerald-500' }
    : value >= 50 ? { label: 'Medium confidence', text: 'text-amber-300', pill: 'bg-amber-500/10 text-amber-300 ring-amber-500/30', bar: 'bg-amber-500' }
    : { label: 'Low confidence', text: 'text-zinc-300', pill: 'bg-zinc-800 text-zinc-300 ring-zinc-700', bar: 'bg-zinc-400' }
  const filled = Math.round(value / 10)
  return (
    <div>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className={`text-4xl font-bold tracking-tight tabular-nums ${level.text}`}>{value ? `${value}%` : '—'}</span>
        <span className={`rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${level.pill}`}>{level.label}</span>
      </div>
      <div className="mt-3 flex gap-1" aria-hidden>
        {Array.from({ length: 10 }, (_, i) => <span key={i} className={`h-2 flex-1 rounded-sm ${i < filled ? level.bar : 'bg-zinc-800'}`} />)}
      </div>
      <p className="mt-2 text-xs text-zinc-500">{value ? `How sure ${source} is that this indicator is malicious.` : `${source} gives no confidence score for this indicator.`}</p>
    </div>
  )
}

const short = (v: string) => (v.length > 42 ? `${v.slice(0, 40)}…` : v)

function summary(d: IOCDetail) {
  const what = d.threat_type === 'botnet_cc' ? 'a botnet command-and-control server' : d.threat_type === 'payload_delivery' ? 'a malware delivery point' : d.threat_type === 'payload' ? 'a malware sample' : 'malicious'
  const fam = d.malware && !d.malware.startsWith('Unknown') ? ` for ${d.malware}` : ''
  const conf = d.confidence ? ` with ${d.confidence}% confidence` : ''
  return `${sourceName(d.source)} lists this ${typeMeta(d.type).label.toLowerCase()} as ${what}${fam}${conf}. Treat it as a lead to investigate — confirm with your own logs before blocking.`
}

function FeedFacts({ d, str }: { d: IOCDetail; str: (k: string) => string }) {
  const rows: [string, ReactNode][] = []
  const add = (k: string, v: ReactNode) => { if (v) rows.push([k, v]) }
  add('Threat', str('threat_type_desc') || (d.threat_type ? threatLabel(d.threat_type) : ''))
  add('Indicator type', str('ioc_type_desc') || str('ioc_type'))
  add('Port', str('port'))
  add('Hostname', str('hostname') && <span className="font-mono text-xs">{str('hostname')}</span>)
  add('Network (ASN)', str('as_number') && <>AS{str('as_number')} {str('as_name')}</>)
  add('Country', str('country'))
  add('C2 status', str('status') && <span className={str('status') === 'online' ? 'font-medium text-red-300' : 'text-zinc-400'}>{str('status')}</span>)
  add('URL status', str('url_status') && <span className={str('url_status') === 'online' ? 'font-medium text-red-300' : 'text-zinc-400'}>{str('url_status')}</span>)
  add('Host', str('host') && <span className="font-mono text-xs">{str('host')}</span>)
  add('Also blocklisted', Array.isArray(d.detail?.blacklists) && (d.detail!.blacklists as string[]).length > 0 && (d.detail!.blacklists as string[]).join(', '))
  add('File name', str('file_name') && <span className="font-mono text-xs break-all">{str('file_name')}</span>)
  add('File type', str('file_type') && <>{str('file_type')}{str('file_type_mime') && <span className="text-zinc-500"> · {str('file_type_mime')}</span>}</>)
  add('File size', Number(str('file_size')) > 0 && fmtBytes(Number(str('file_size'))))
  add('Submitted from', str('origin_country'))
  add('MD5', str('md5') && <span className="font-mono text-xs break-all">{str('md5')}</span>)
  add('SHA-1', str('sha1') && <span className="font-mono text-xs break-all">{str('sha1')}</span>)
  add('Imphash', str('imphash') && <span className="font-mono text-xs break-all">{str('imphash')}</span>)
  add('ssdeep', str('ssdeep') && <span className="font-mono text-xs break-all">{str('ssdeep')}</span>)
  add('TLSH', str('tlsh') && <span className="font-mono text-xs break-all">{str('tlsh')}</span>)
  add('Malware aliases', str('malware_alias'))
  add('Reported by', str('reporter'))
  add('Malpedia', str('malpedia') && <a href={str('malpedia')} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-rose-300 hover:text-rose-200">Malware profile <ExternalLink className="h-3 w-3" /></a>)
  add('Feed entry', (str('feed_url') || d.reference) && <a href={str('feed_url') || d.reference} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-rose-300 hover:text-rose-200">{str('feed_id') ? `${sourceName(d.source)} #${str('feed_id')}` : `Open in ${sourceName(d.source)}`} <ExternalLink className="h-3 w-3" /></a>)
  if (d.reference && str('feed_url')) add('Reference', <a href={d.reference} target="_blank" rel="noreferrer" className="break-all text-rose-300 hover:text-rose-200">{d.reference}</a>)
  return (
    <>
      <FactList rows={rows} />
      {rows.length <= 2 && <p className="mt-4 flex items-center gap-2 text-xs text-zinc-500"><Clock className="h-3.5 w-3.5" />Fuller feed details (port, ASN, tags, reporter) are stored from the next sync onward.</p>}
    </>
  )
}


function IocMini({ items }: { items: IOC[] }) {
  return (
    <Table columns={[{ label: 'Indicator' }, { label: 'Threat', className: 'hidden md:table-cell' }, { label: 'Source', className: 'hidden sm:table-cell' }, { label: 'Seen', className: 'text-right' }]}>
      {items.map((i) => {
        const t = typeMeta(i.type)
        const I = t.icon
        const seen = i.last_seen ?? i.first_seen
        return (
          <tr key={i.id} className={ROW}>
            <td className={`${TD} max-w-0 min-w-[12rem]`}>
              <Link to={`/threats/${i.id}`} className="flex items-center gap-2.5 hover:text-rose-200">
                <I className={`h-4 w-4 shrink-0 ${TONE[t.tone].text}`} />
                <span className="truncate font-mono text-[13px] text-zinc-200">{i.value}</span>
              </Link>
            </td>
            <td className={`${TD} hidden text-xs text-zinc-400 md:table-cell`}>{i.threat_type ? threatLabel(i.threat_type) : '—'}</td>
            <td className={`${TD} hidden text-xs text-zinc-400 sm:table-cell`}>{i.source}</td>
            <td className={`${TD} text-right text-xs text-zinc-500 tabular-nums`}>{seen ? relativeTime(seen) : '—'}</td>
          </tr>
        )
      })}
    </Table>
  )
}

// Free public lookups per indicator type.
function pivots(d: IOCDetail): { name: string; what: string; href: string }[] {
  const v = encodeURIComponent(d.value)
  const tf = { name: 'ThreatFox', what: 'abuse.ch IOC database', href: `https://threatfox.abuse.ch/browse.php?search=ioc%3A${v}` }
  switch (d.type) {
    case 'ip':
      return [
        { name: 'VirusTotal', what: 'Detections and passive DNS', href: `https://www.virustotal.com/gui/ip-address/${v}` },
        { name: 'AbuseIPDB', what: 'Abuse reports from the community', href: `https://www.abuseipdb.com/check/${v}` },
        { name: 'Shodan', what: 'Open ports and services', href: `https://www.shodan.io/host/${v}` },
        { name: 'GreyNoise', what: 'Internet scanner or targeted?', href: `https://viz.greynoise.io/ip/${v}` },
        tf,
      ]
    case 'domain':
      return [
        { name: 'VirusTotal', what: 'Detections and resolutions', href: `https://www.virustotal.com/gui/domain/${v}` },
        { name: 'urlscan.io', what: 'Recent scans of the site', href: `https://urlscan.io/domain/${v}` },
        { name: 'crt.sh', what: 'Certificates issued for it', href: `https://crt.sh/?q=${v}` },
        tf,
      ]
    case 'url':
      return [
        { name: 'VirusTotal', what: 'URL detections', href: `https://www.virustotal.com/gui/search/${encodeURIComponent(v)}` },
        { name: 'URLhaus', what: 'abuse.ch malware URL database', href: `https://urlhaus.abuse.ch/browse.php?search=${v}` },
        { name: 'urlscan.io', what: 'Scans of this URL', href: `https://urlscan.io/search/#${encodeURIComponent(`page.url:"${d.value}"`)}` },
        tf,
      ]
    default: {
      const kind = d.value.length === 32 ? 'md5' : d.value.length === 40 ? 'sha1' : 'sha256'
      return [
        { name: 'VirusTotal', what: 'Antivirus verdicts and behaviour', href: `https://www.virustotal.com/gui/file/${v}` },
        { name: 'MalwareBazaar', what: 'abuse.ch malware sample database', href: `https://bazaar.abuse.ch/browse.php?search=${kind}%3A${v}` },
        { name: 'Hybrid Analysis', what: 'Sandbox reports', href: `https://www.hybrid-analysis.com/search?query=${v}` },
        tf,
      ]
    }
  }
}


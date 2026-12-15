import { useQuery } from '@tanstack/react-query'
import { AlertTriangle, ArrowRight, Bomb, Boxes, Bug, Crosshair, ExternalLink, FileText, Fingerprint, Layers, Newspaper, Users, Workflow } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import { useState } from 'react'
import { Link, useLocation, useParams } from 'react-router'
import { api, ApiError } from '../api/client'
import { Empty, ErrorPanel, Loading } from '../components/AttackKit'
import { BookmarkButton, KIND_TEXT, SourceMark, TopicTags, malwarePath } from '../components/NewsKit'
import { CopyButton } from '../components/ThreatKit'
import { SeverityBadge } from '../components/ui'
import { TONE } from '../lib/attack'
import type { Tone } from '../lib/attack'
import { fmtDate, productPath, relativeTime, vendorPath } from '../lib/format'
import { AdvisoryShell } from './AdvisoriesPage'
import { NewsShell } from './NewsPage'

// ArticlePage (/news/:id, /advisories/:id): one story or bulletin and
// everything it maps to in Pahredar — CVEs and the products they affect,
// threat actors, malware, techniques and indicators (marked when Pahredar's threat feeds already know them).

export function ArticlePage() {
  const { id = '' } = useParams()
  const { pathname } = useLocation()
  const advisory = pathname.startsWith('/advisories')
  const q = useQuery({ queryKey: ['article', id], queryFn: () => api.article(id) })

  if (q.isPending) return <Shell advisory={advisory}><Loading /></Shell>
  if (q.isError) return <Shell advisory={advisory}>{q.error instanceof ApiError && q.error.status === 404 ? <Empty>This article has aged out of the feed window.</Empty> : <ErrorPanel error={q.error} />}</Shell>
  const a = q.data
  const short = a.title.length > 60 ? `${a.title.slice(0, 58)}…` : a.title
  const accent: Tone = advisory ? 'teal' : 'blue'
  const e = a.entities ?? {}
  const iocs = [...(e.ips ?? []).map((v) => ['ip', v]), ...(e.domains ?? []).map((v) => ['domain', v]), ...(e.urls ?? []).map((v) => ['url', v]), ...(e.hashes ?? []).map((v) => ['hash', v])] as [string, string][]
  const known = new Map(a.known_iocs.map((k) => [k.value, k]))
  const exploited = a.cves.filter((c) => c.kev).length

  const chain: { icon: LucideIcon; tone: Tone; n: number; label: string; href: string }[] = [
    { icon: Bug, tone: 'amber', n: a.cves.length, label: 'CVEs', href: '#cves' },
    { icon: Boxes, tone: 'sky', n: a.products.length, label: 'Products', href: '#products' },
    { icon: Users, tone: 'violet', n: e.actors?.length ?? 0, label: 'Threat actors', href: '#actors' },
    { icon: Bomb, tone: 'rose', n: e.malware?.length ?? 0, label: 'Malware', href: '#actors' },
    { icon: Crosshair, tone: 'red', n: e.techniques?.length ?? 0, label: 'Techniques', href: '#actors' },
    { icon: Fingerprint, tone: 'emerald', n: iocs.length, label: 'Indicators', href: '#iocs' },
  ]

  return (
    <Shell advisory={advisory} title={short}>
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_22rem]">
        <article className={`relative overflow-hidden rounded-xl border border-zinc-800 bg-gradient-to-br ${advisory ? 'from-teal-500/[0.07]' : 'from-blue-500/[0.07]'} via-zinc-900/80 to-zinc-950 p-6`}>
          <div className="flex flex-wrap items-center gap-2.5 text-xs">
            <SourceMark name={a.feed_name} kind={a.feed_kind} />
            <div>
              <div className="font-semibold text-zinc-200">{a.feed_name}</div>
              <div className="text-zinc-500">{KIND_TEXT[a.feed_kind] ?? ''} · {fmtDate(a.published)} · {relativeTime(a.published)}</div>
            </div>
            <span className="ml-auto"><BookmarkButton url={a.url} on={a.bookmarked} invalidate={['article', 'news']} /></span>
          </div>
          <h1 className="mt-4 text-2xl leading-snug font-bold tracking-tight text-white">{a.title}</h1>
          <div className="mt-2 flex flex-wrap gap-3"><TopicTags topics={e.topics} max={6} /></div>
          {a.summary && <p className="mt-3 line-clamp-4 max-w-4xl text-sm leading-relaxed text-zinc-400">{a.summary}</p>}
          <a href={a.url} target="_blank" rel="noreferrer" className={`mt-4 inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-medium ring-1 ${TONE[accent].pill}`}>Read the full {advisory ? 'advisory' : 'story'} at {a.feed_name} <ExternalLink className="h-3.5 w-3.5" /></a>
        </article>

        <aside className="space-y-3">
          {exploited > 0 && (
            <div className="flex items-center gap-3 rounded-xl border border-red-500/30 bg-red-500/[0.05] p-4">
              <AlertTriangle className="h-5 w-5 shrink-0 text-red-400" />
              <div className="text-sm text-zinc-200"><span className="font-semibold text-red-200">{exploited} CVE{exploited === 1 ? '' : 's'}</span> {exploited === 1 ? 'is' : 'are'} in CISA KEV — exploited in the wild.</div>
            </div>
          )}
          <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-4">
            <div className="flex items-center gap-2 text-xs font-semibold tracking-wider text-zinc-500 uppercase"><Workflow className={`h-4 w-4 ${TONE[accent].text}`} />Mapped in Pahredar</div>
            <div className="mt-3 grid grid-cols-3 gap-2">
              {chain.map((c) => (
                <a key={c.label} href={c.href} className={`rounded-lg p-2.5 ring-1 transition-colors ${c.n ? 'bg-zinc-950/50 ring-zinc-800 hover:ring-zinc-700' : 'bg-zinc-950/20 opacity-50 ring-zinc-800/60'}`}>
                  <c.icon className={`h-4 w-4 ${TONE[c.tone].text}`} />
                  <div className="mt-1 text-lg leading-none font-bold text-white tabular-nums">{c.n}</div>
                  <div className="mt-0.5 truncate text-[10px] text-zinc-500">{c.label}</div>
                </a>
              ))}
            </div>
          </div>
        </aside>
      </div>

      <Preview text={a.excerpt} source={a.feed_name} url={a.url} accent={accent} />

      {a.cves.length > 0 && (
        <Panel id="cves" icon={Bug} tone="amber" title="CVEs" count={a.cves.length}>
          <ul className="divide-y divide-zinc-800/70">
            {a.cves.map((c) => (
              <li key={c.id}>
                <Link to={`/cves/${c.id}`} className="flex items-center gap-3 px-5 py-2.5 hover:bg-zinc-800/30">
                  <span className="w-36 shrink-0 font-mono text-sm font-semibold text-amber-300">{c.id}</span>
                  <span className="w-24 shrink-0"><SeverityBadge severity={c.severity} score={c.score ?? undefined} /></span>
                  {c.kev && <span className={`shrink-0 rounded-full px-2 py-px text-[11px] font-semibold ring-1 ring-inset ${TONE.red.pill}`}>KEV</span>}
                  <span className="min-w-0 flex-1 truncate text-sm text-zinc-300">{c.title ?? ''}</span>
                  <ArrowRight className="h-4 w-4 shrink-0 text-zinc-600" />
                </Link>
              </li>
            ))}
          </ul>
        </Panel>
      )}

      {a.products.length > 0 && (
        <Panel id="products" icon={Boxes} tone="sky" title="Affected products" count={a.products.length} note="from the CVEs' affected-product data">
          <div className="flex flex-wrap gap-2 p-5">
            {a.products.map((p) => (
              <span key={p.vendor + p.product} className="inline-flex items-center overflow-hidden rounded-full text-xs ring-1 ring-zinc-700">
                <Link to={vendorPath(p.vendor)} className="bg-zinc-800/80 px-2.5 py-1 text-zinc-400 hover:text-white">{p.vendor_label || p.vendor}</Link>
                <Link to={productPath(p.vendor, p.product)} className="bg-sky-500/10 px-2.5 py-1 font-medium text-sky-200 hover:bg-sky-500/20">{p.product_label || p.product}</Link>
                {p.cves > 1 && <span className="bg-zinc-900 px-2 py-1 text-zinc-500 tabular-nums">{p.cves}</span>}
              </span>
            ))}
          </div>
        </Panel>
      )}

      {((e.actors?.length ?? 0) + (e.malware?.length ?? 0) + (e.techniques?.length ?? 0) + (e.vendors?.length ?? 0)) > 0 && (
        <div id="actors" className="grid gap-4 md:grid-cols-2 xl:grid-cols-[repeat(auto-fit,minmax(16rem,1fr))]">
          <EntityPanel icon={Users} tone="violet" title="Threat actors" items={(e.actors ?? []).map((x) => ({ key: x.id!, label: x.name, sub: x.id, to: `/attack/groups/${x.id}` }))} />
          <EntityPanel icon={Bomb} tone="rose" title="Malware & tools" items={(e.malware ?? []).map((x) => ({ key: x.name, label: x.name, sub: x.id ?? 'threat-intel family', to: malwarePath(x) }))} />
          <EntityPanel icon={Crosshair} tone="red" title="ATT&CK techniques" items={(e.techniques ?? []).map((x) => ({ key: x.id!, label: x.name, sub: x.id, to: `/attack/techniques/${x.id}` }))} />
          <EntityPanel icon={Layers} tone="sky" title="Vendors named" items={(e.vendors ?? []).map((x) => ({ key: x.id!, label: x.name, to: vendorPath(x.id!) }))} />
        </div>
      )}

      {iocs.length > 0 && (
        <Panel id="iocs" icon={Fingerprint} tone="emerald" title="Indicators" count={iocs.length} note={`${a.known_iocs.length} already in Pahredar's threat feeds`}>
          <ul className="divide-y divide-zinc-800/70">
            {iocs.slice(0, 200).map(([type, v]) => {
              const k = known.get(v)
              return (
                <li key={type + v} className="flex items-center gap-3 px-5 py-2">
                  <span className="w-16 shrink-0 text-[11px] tracking-wide text-zinc-500 uppercase">{type}</span>
                  <span className="min-w-0 flex-1 truncate font-mono text-[13px] text-zinc-200" title={v}>{v}</span>
                  <CopyButton value={v} />
                  {k ? <Link to={`/threats/${k.id}`} className={`shrink-0 rounded-full px-2 py-px text-[11px] font-medium ring-1 ring-inset ${TONE.rose.pill}`}>In threat intel{k.malware ? ` · ${k.malware}` : ''}</Link> : <span className="shrink-0 text-[11px] text-zinc-600">not in feeds</span>}
                </li>
              )
            })}
          </ul>
        </Panel>
      )}

      {a.related.length > 0 && (
        <Panel icon={Newspaper} tone={accent} title="Related coverage" note="shares a CVE or a threat actor">
          <ul className="divide-y divide-zinc-800/70">
            {a.related.map((r) => (
              <li key={r.id}>
                <Link to={`${r.feed_kind === 'vendor' || r.feed_kind === 'government' ? '/advisories' : '/news'}/${r.id}`} className="flex items-center gap-3 px-5 py-2.5 hover:bg-zinc-800/30">
                  <SourceMark name={r.feed_name} kind={r.feed_kind} size="sm" />
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-sm text-zinc-200">{r.title}</span>
                    <span className="text-[11px] text-zinc-500">{r.feed_name} · {relativeTime(r.published)}</span>
                  </span>
                </Link>
              </li>
            ))}
          </ul>
        </Panel>
      )}
    </Shell>
  )
}

function Shell({ advisory, title, children }: { advisory: boolean; title?: string; children: ReactNode }) {
  return advisory
    ? <AdvisoryShell crumbs={[{ label: title ?? 'Advisory' }]}>{children}</AdvisoryShell>
    : <NewsShell view="" crumbs={[{ label: title ?? 'Story' }]}>{children}</NewsShell>
}

// Preview: the article's opening paragraphs as read from its page, folded
// to a few blocks with "Show more"; always an excerpt, with a link to the
// full story at the publisher.
function Preview({ text, source, url, accent }: { text: string; source: string; url: string; accent: Tone }) {
  const [open, setOpen] = useState(false)
  if (!text) {
    return (
      <div className="flex items-center gap-3 rounded-xl border border-dashed border-zinc-800 px-5 py-4 text-sm text-zinc-500">
        <FileText className="h-4 w-4 shrink-0" />
        A readable preview appears once Pahredar reads this article’s page (on the next feed syncs). Until then, read it at <a href={url} target="_blank" rel="noreferrer" className={TONE[accent].text}>{source}</a>.
      </div>
    )
  }
  const blocks = text.split('\n\n')
  const long = blocks.length > 4 || text.length > 1400
  return (
    <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
      <div className="flex items-center gap-2.5 border-b border-zinc-800/70 px-5 py-3.5">
        <FileText className={`h-[18px] w-[18px] ${TONE[accent].text}`} />
        <h2 className="text-[15px] font-semibold text-zinc-100">From the article</h2>
        <span className="ml-auto text-xs text-zinc-500">opening excerpt · {source}</span>
      </div>
      <div className={`relative px-6 py-5 ${long && !open ? 'max-h-80 overflow-hidden' : ''}`}>
        <div className="max-w-3xl space-y-3.5 text-[15px] leading-7 text-zinc-300">
          {blocks.map((b, i) => b.startsWith('## ')
            ? <h3 key={i} className="pt-2 text-base font-semibold text-zinc-100">{b.slice(3)}</h3>
            : b.startsWith('• ')
              ? <p key={i} className="flex gap-2.5 pl-1"><span className={`mt-3 h-1.5 w-1.5 shrink-0 rounded-full ${TONE[accent].bar}`} /><span>{b.slice(2)}</span></p>
              : <p key={i}>{b}</p>)}
        </div>
        {long && !open && <div className="pointer-events-none absolute inset-x-0 bottom-0 h-24 bg-gradient-to-t from-zinc-950 to-transparent" />}
      </div>
      <div className="flex flex-wrap items-center gap-3 border-t border-zinc-800/70 px-5 py-3">
        {long && <button onClick={() => setOpen(!open)} className={`text-sm font-medium ${TONE[accent].text} hover:brightness-125`}>{open ? 'Show less' : 'Show more'}</button>}
        <a href={url} target="_blank" rel="noreferrer" className="ml-auto inline-flex items-center gap-1.5 text-sm text-zinc-400 hover:text-white">Continue reading at {source} <ExternalLink className="h-3.5 w-3.5" /></a>
      </div>
    </section>
  )
}

function Panel({ id, icon: Icon, tone, title, count, note, children }: { id?: string; icon: LucideIcon; tone: Tone; title: string; count?: number; note?: string; children: ReactNode }) {
  return (
    <section id={id} className="scroll-mt-24 overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
      <div className="flex flex-wrap items-center gap-2.5 border-b border-zinc-800/70 px-5 py-3.5">
        <Icon className={`h-[18px] w-[18px] ${TONE[tone].text}`} />
        <h2 className="text-[15px] font-semibold text-zinc-100">{title}</h2>
        {count !== undefined && <span className={`rounded-full px-2 py-px text-xs font-semibold tabular-nums ring-1 ring-inset ${TONE[tone].pill}`}>{count}</span>}
        {note && <span className="ml-auto text-xs text-zinc-500">{note}</span>}
      </div>
      {children}
    </section>
  )
}

function EntityPanel({ icon: Icon, tone, title, items }: { icon: LucideIcon; tone: Tone; title: string; items: { key: string; label: string; sub?: string; to: string }[] }) {
  if (items.length === 0) return null
  return (
    <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
      <div className="flex items-center gap-2 border-b border-zinc-800/70 px-4 py-3"><Icon className={`h-4 w-4 ${TONE[tone].text}`} /><h3 className="text-sm font-semibold text-zinc-100">{title}</h3><span className="ml-auto text-[11px] text-zinc-500">{items.length}</span></div>
      {items.length === 0 ? <p className="px-4 py-3 text-xs text-zinc-600">None named.</p> : (
        <ul className="py-1">
          {items.map((x) => (
            <li key={x.key}>
              <Link to={x.to} className="group flex items-center gap-2 px-4 py-2 hover:bg-zinc-800/40">
                <span className="min-w-0 flex-1"><span className="block truncate text-sm text-zinc-200 group-hover:text-white">{x.label}</span>{x.sub && <span className="block font-mono text-[11px] text-zinc-500">{x.sub}</span>}</span>
                <ArrowRight className="h-3.5 w-3.5 shrink-0 text-zinc-600 group-hover:text-zinc-300" />
              </Link>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}


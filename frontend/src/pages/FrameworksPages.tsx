import { useQuery } from '@tanstack/react-query'
import { AlertTriangle, BadgeCheck, BarChart3, BookOpen, ClipboardCheck, FileText, FolderTree, GitBranch, Grid3x3, Info, Layers, Lightbulb, Link2, ListChecks, ListOrdered, Network, ShieldCheck, Target } from 'lucide-react'
import { useMemo } from 'react'
import type { ReactNode } from 'react'
import { Link, useParams, useSearchParams } from 'react-router'
import { api } from '../api/client'
import type { FrameworkControl, FrameworkMeta } from '../api/types'
import { AttackHeatmap } from '../components/AttackHeatmap'
import { TacticSpread, TechniqueTable } from '../components/AttackEntity'
import {
  AboutCard, ActionLink, Chip, CountBadge, DetailHero, Empty, ErrorPanel, ExtLink, FactList, FilterSelect, IconTile, IdLink, LinkRows,
  Loading, Pager, Panel, ROW, SectionTabs, SideCard, StatCard, TD, Table, Toolbar, usePaged, useTab, ViewDetails,
} from '../components/AttackKit'
import type { SectionTab } from '../components/AttackKit'
import { StandardsShell } from '../components/KbShells'
import { TONE } from '../lib/attack'
import type { Tone } from '../lib/attack'
import { frameworkStyle, KIND_LABEL, refLink, useCsf, useFrameworkControls, useFrameworks } from '../lib/standards'

// Frameworks explorer: the catalogue of frameworks (/compliance/frameworks),
// one framework's controls (/compliance/frameworks/:fw) and one control
// (/compliance/frameworks/:fw/:id). Summary frameworks carry Pahredar's own
// wording and say so on every page.

const base = '/compliance/frameworks'

// Official frameworks show their publisher; summaries and the catalogue a
// neutral mark, so a summary never wears another publisher's name.
function wordmark(meta?: FrameworkMeta) {
  return meta?.kind === 'official' ? meta.publisher : undefined
}
const ctlPath = (fw: string, id: string) => `${base}/${fw}/${encodeURIComponent(id)}`

// --- shared bits -----------------------------------------------------------------

function SummaryNotice({ meta }: { meta?: FrameworkMeta }) {
  if (!meta || meta.kind !== 'summary') return null
  return (
    <div className="flex items-start gap-3 rounded-xl border border-amber-500/30 bg-amber-500/[0.06] px-4 py-3 text-sm text-amber-100">
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
      <span className="min-w-0 flex-1">{meta.notice}</span>
      <a href={meta.url} target="_blank" rel="noreferrer" className="shrink-0 text-amber-300 underline-offset-2 hover:underline">Official source ↗</a>
    </div>
  )
}


function KindBadge({ kind, id }: { kind: 'official' | 'summary'; id?: string }) {
  void id
  return kind === 'official' ? <Chip tone="emerald">Official text</Chip> : <Chip tone="amber">Plain-language summary</Chip>
}

// Statements keep their item structure: two leading spaces per nesting level.
function Statement({ text }: { text?: string }) {
  if (!text) return <p className="text-sm text-zinc-500">No statement published.</p>
  return (
    <div className="space-y-1.5 text-sm leading-relaxed text-zinc-200">
      {text.split('\n').map((line, i) => {
        const depth = (line.match(/^ */)?.[0].length ?? 0) / 2
        return <p key={i} style={{ paddingLeft: `${depth * 1.25}rem` }}>{line.trim()}</p>
      })}
    </div>
  )
}

function attrList(v: unknown): string[] {
  if (Array.isArray(v)) return v.map(String)
  return v === undefined || v === null || v === '' ? [] : [String(v)]
}

const LEVEL_TONE: Record<string, Tone> = { High: 'red', Medium: 'amber', Low: 'sky', Moderate: 'amber', Privacy: 'violet' }

// Framework-specific tags shown in tables and heroes.
function ControlTags({ fw, c }: { fw: string; c: FrameworkControl }) {
  const a = c.attrs ?? {}
  const tags: { label: string; tone: Tone }[] = []
  for (const b of attrList(a.baselines)) tags.push({ label: b, tone: LEVEL_TONE[b] ?? 'zinc' })
  if (a.impact) tags.push({ label: `Impact: ${a.impact}`, tone: LEVEL_TONE[String(a.impact)] ?? 'zinc' })
  if (a.complexity) tags.push({ label: `Complexity: ${a.complexity}`, tone: 'zinc' })
  for (const t of attrList(a.control_type)) tags.push({ label: t, tone: 'sky' })
  if (a.new_in_2022) tags.push({ label: 'New in 2022', tone: 'emerald' })
  if (a.focus) tags.push({ label: String(a.focus), tone: 'violet' })
  const ig = attrList(a.ig)
  if (ig.length) tags.push({ label: `${ig[0]}+`, tone: ig[0] === 'IG1' ? 'emerald' : ig[0] === 'IG2' ? 'amber' : 'red' })
  if (a.security_function) tags.push({ label: String(a.security_function), tone: 'violet' })
  if (a.asset_type) tags.push({ label: String(a.asset_type), tone: 'zinc' })
  if (fw === 'soc2' && a.category && c.kind === 'family') tags.push({ label: String(a.category), tone: 'fuchsia' })
  if (tags.length === 0) return null
  return <span className="flex flex-wrap gap-1">{tags.map((t) => <Chip key={t.label} tone={t.tone}>{t.label}</Chip>)}</span>
}

function useFamilyOf(items: FrameworkControl[]) {
  return useMemo(() => {
    const byId = new Map(items.map((c) => [c.id, c]))
    const fam = new Map<string, string>()
    for (const c of items) {
      let p: FrameworkControl | undefined = c
      for (let i = 0; p && i < 6; i++) {
        if (p.kind === 'family') break
        p = p.parent ? byId.get(p.parent) : undefined
      }
      if (p?.kind === 'family') fam.set(c.id, p.id)
    }
    return fam
  }, [items])
}

// --- catalogue -----------------------------------------------------------------------

const CATEGORY: Record<string, { title: string; subtitle: string; noun: string }> = {
  framework: { title: 'Security Frameworks', noun: 'frameworks', subtitle: 'Outcome- and practice-based frameworks for running a security programme: NIST CSF 2.0, the SSDF and CISA\'s performance goals.' },
  catalogue: { title: 'Control Catalogues', noun: 'catalogues', subtitle: 'Detailed control sets to implement and assess against: NIST SP 800-53, SP 800-171 and the CIS Controls.' },
  standard: { title: 'Standards & Attestations', noun: 'standards', subtitle: 'Certifiable standards and audit frameworks — ISO/IEC 27001, PCI DSS and SOC 2 — as plain-language summaries.' },
}

export function FrameworksPage() {
  const fws = useFrameworks()
  const csf = useCsf()
  const [params] = useSearchParams()
  const category = params.get('category') ?? ''
  const cat = CATEGORY[category]
  const items = (fws.data?.items ?? []).filter((f) => !cat || f.category === category)
  // CSF 2.0 has its own pages; list it with the frameworks.
  const csfCard: GridItem | null = !cat || category === 'framework' ? {
    id: 'nist-csf', to: '/compliance/csf', name: 'NIST Cybersecurity Framework 2.0', publisher: 'NIST', version: '2.0', kind: 'official',
    count: (csf.data?.items ?? []).filter((e) => e.kind === 'subcategory').length, noun: 'outcomes',
    description: 'Six functions of security outcomes — Govern, Identify, Protect, Detect, Respond, Recover — with categories and subcategories.',
  } : null
  const official: GridItem[] = [...(csfCard ? [csfCard] : []), ...items.filter((f) => f.kind === 'official')]
  const summary: GridItem[] = items.filter((f) => f.kind === 'summary')
  const total = official.reduce((n, f) => n + f.count, 0) + summary.reduce((n, f) => n + f.count, 0)

  return (
    <StandardsShell title={cat?.title ?? 'Frameworks & Standards'} subtitle={cat?.subtitle ?? 'Every framework, control catalogue and standard in Pahredar.'} crumbs={[{ label: cat?.title ?? 'All frameworks' }]}>
      <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        <StatCard icon={Layers} tone="emerald" value={fws.data ? official.length + summary.length : '—'} label={cat ? cat.noun[0].toUpperCase() + cat.noun.slice(1) : 'Frameworks & standards'} />
        <StatCard icon={ListChecks} tone="sky" value={total ? total.toLocaleString() : '—'} label="Controls, requirements & outcomes" />
        <StatCard icon={FileText} tone="teal" value={fws.data ? official.length : '—'} label="Official text (NIST, CISA)" />
        <StatCard icon={BookOpen} tone="amber" value={fws.data ? summary.length : '—'} label="Plain-language summaries" />
      </div>

      {fws.isPending ? <Loading /> : fws.isError ? <ErrorPanel error={fws.error} /> : (
        <>
          {official.length > 0 && (
            <Panel title="Official text" icon={FileText}>
              <p className="mb-4 text-sm text-zinc-400">Published by US government agencies and reproduced from their official releases (public domain).</p>
              <FrameworkGrid items={official} />
            </Panel>
          )}
          {summary.length > 0 && (
            <Panel title="Proprietary standards — plain-language summaries" icon={BookOpen}>
              <div className="mb-4 flex items-start gap-3 rounded-lg border border-amber-500/25 bg-amber-500/[0.05] px-3.5 py-2.5 text-sm text-amber-100/90">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                These standards are copyrighted. Pahredar shows control numbers and short names with original summaries in its own words — not the official text. Use the publisher's documents for audits and certification.
              </div>
              <FrameworkGrid items={summary} />
            </Panel>
          )}
        </>
      )}
    </StandardsShell>
  )
}

type GridItem = Pick<FrameworkMeta, 'id' | 'name' | 'publisher' | 'version' | 'kind' | 'count' | 'description'> & { to?: string; noun?: string }

function FrameworkGrid({ items }: { items: GridItem[] }) {
  return (
    <div className="grid gap-3 md:grid-cols-2">
      {items.map((f) => {
        const s = f.id === 'nist-csf' ? { icon: BadgeCheck, tone: 'violet' as Tone } : frameworkStyle(f.id)
        return (
          <Link key={f.id} to={f.to ?? `${base}/${f.id}`} className="group relative flex items-start gap-4 overflow-hidden rounded-xl border border-zinc-800 bg-zinc-950/40 p-4 pl-5 transition-colors hover:border-zinc-700 hover:bg-zinc-900">
            <span className={`absolute inset-y-0 left-0 w-1 ${TONE[s.tone].bar}`} />
            <IconTile icon={s.icon} tone={s.tone} />
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-semibold text-zinc-100 group-hover:text-white">{f.name}</span>
                <KindBadge kind={f.kind} id={f.id} />
              </div>
              <div className="mt-0.5 text-xs text-zinc-500">{f.publisher} · {f.version}</div>
              <div className="mt-1 text-xs font-medium text-sky-400">{f.count.toLocaleString()} {f.noun ?? 'entries'}</div>
              <p className="mt-1 text-sm text-zinc-400">{f.description}</p>
            </div>
          </Link>
        )
      })}
    </div>
  )
}

// --- one framework -----------------------------------------------------------------------

export function FrameworkPage() {
  const { fw = '' } = useParams()
  const fws = useFrameworks()
  const meta = fws.byId.get(fw)
  const q = useFrameworkControls(fw)
  const [params, setParams] = useSearchParams()
  const set = (k: string, v: string) => setParams((p) => { const n = new URLSearchParams(p); if (v) n.set(k, v); else n.delete(k); return n }, { replace: true })

  const items = useMemo(() => q.data?.items ?? [], [q.data])
  const familyOf = useFamilyOf(items)
  const families = useMemo(() => items.filter((c) => c.kind === 'family'), [items])
  const kinds = useMemo(() => [...new Set(items.filter((c) => c.kind !== 'family').map((c) => c.kind))], [items])
  const counts = useMemo(() => {
    const m = new Map<string, number>()
    for (const c of items) if (c.kind !== 'family') { const f = familyOf.get(c.id); if (f) m.set(f, (m.get(f) ?? 0) + 1) }
    return m
  }, [items, familyOf])

  const is53 = fw === 'nist-800-53'
  const query = params.get('q') ?? ''
  const family = params.get('family') ?? ''
  const kind = params.get('kind') ?? (is53 ? 'control' : '')
  const baseline = params.get('baseline') ?? ''
  const mapped = params.get('mapped') ?? ''

  const rows = useMemo(() => {
    const s = query.trim().toLowerCase()
    return items.filter((c) => c.kind !== 'family'
      && (!s || c.id.toLowerCase().includes(s) || c.title.toLowerCase().includes(s) || (c.statement ?? '').toLowerCase().includes(s))
      && (!family || familyOf.get(c.id) === family)
      && (!kind || kind === 'all' || c.kind === kind)
      && (!baseline || attrList(c.attrs?.baselines).includes(baseline))
      && (!mapped || c.attack_count > 0 || (c.refs ?? []).some((r) => r.framework === 'attack')))
  }, [items, query, family, kind, baseline, mapped, familyOf])

  const p = usePaged(rows, 25)
  const filtering = !!(query || family || params.get('kind') || baseline || mapped)
  const style = frameworkStyle(fw)
  const famTitle = new Map(families.map((f) => [f.id, f.title]))

  if (!fws.isPending && !meta) return <StandardsShell title="Security Frameworks" crumbs={[{ label: 'Frameworks', to: base }, { label: fw }]}><Empty>Unknown framework.</Empty></StandardsShell>

  return (
    <StandardsShell brandName={wordmark(meta)} title={meta?.name ?? 'Framework'} subtitle={meta?.description} url={meta?.url} crumbs={[{ label: CATEGORY[meta?.category ?? '']?.title ?? 'Frameworks', to: `${base}?category=${meta?.category ?? ''}` }, { label: meta?.short ?? fw }]}>
      <SummaryNotice meta={meta} />

      <Toolbar query={query} onQuery={(v) => { set('q', v); p.setPage(1) }} placeholder={`Search ${meta?.short ?? ''} by ID, name or text…`} onClear={() => setParams({}, { replace: true })} canClear={filtering}>
        {families.length > 0 && <FilterSelect label="Family" value={family} onChange={(v) => { set('family', v); p.setPage(1) }} options={families.map((f) => ({ value: f.id, label: `${f.id} · ${f.title}` }))} />}
        {/* 800-53 defaults to base controls; "All" there is stored as kind=all so the default can apply. */}
        {kinds.length > 1 && <FilterSelect label="Type" value={kind === 'all' ? '' : kind} onChange={(v) => { set('kind', v === '' && is53 ? 'all' : v); p.setPage(1) }} options={kinds.map((k) => ({ value: k, label: KIND_LABEL[k] ?? k }))} />}
        {is53 && <FilterSelect label="Baseline" value={baseline} onChange={(v) => { set('baseline', v); p.setPage(1) }} options={['Low', 'Moderate', 'High', 'Privacy'].map((b) => ({ value: b, label: b }))} />}
        {(is53 || fw === 'cisa-cpg') && <FilterSelect label="ATT&CK" value={mapped} onChange={(v) => { set('mapped', v); p.setPage(1) }} options={[{ value: '1', label: 'Mapped only' }]} />}
      </Toolbar>

      <div className="grid gap-3 lg:grid-cols-[1fr_1fr_2fr]">
        <StatCard icon={style.icon} tone={style.tone} value={q.data ? rows.length.toLocaleString() : '—'} label={filtering ? `Matching of ${items.filter((c) => c.kind !== 'family').length.toLocaleString()}` : kind && kind !== 'all' ? `${KIND_LABEL[kind] ?? kind}s` : 'Entries'} />
        <StatCard icon={FolderTree} tone="sky" value={families.length || '—'} label="Families" />
        {meta && <AboutCard title={`${meta.publisher} · ${meta.version}`} href={meta.url}>{meta.kind === 'official' ? 'Reproduced from the official machine-readable release.' : 'Control numbers and short names with original summaries — not the official text.'}</AboutCard>}
      </div>

      {families.length > 1 && (
        <Panel title="Families" icon={FolderTree}>
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-4">
            {families.map((f) => {
              const on = f.id === family
              return (
                <button key={f.id} type="button" onClick={() => { set('family', on ? '' : f.id); p.setPage(1) }} aria-pressed={on}
                  className={`flex items-center gap-3 rounded-lg border px-3 py-2 text-left transition-colors ${on ? 'border-sky-500/50 bg-sky-500/10' : 'border-zinc-800 bg-zinc-950/40 hover:border-zinc-700 hover:bg-zinc-900'}`}>
                  <span className="w-14 shrink-0 truncate font-mono text-xs font-semibold text-sky-400" title={f.id}>{f.id}</span>
                  <span className="min-w-0 flex-1 truncate text-sm text-zinc-200" title={f.title}>{f.title}</span>
                  <span className="shrink-0 text-xs text-zinc-500 tabular-nums">{counts.get(f.id) ?? 0}</span>
                </button>
              )
            })}
          </div>
        </Panel>
      )}

      <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
        {q.isPending ? <div className="p-5"><Loading /></div> : q.isError ? <div className="p-5"><ErrorPanel error={q.error} /></div> : rows.length === 0 ? <Empty>Nothing matches these filters.</Empty> : (
          <Table columns={[{ label: 'ID', className: 'w-32' }, { label: 'Name' }, { label: 'Family', className: 'hidden xl:table-cell' }, { label: 'Details', className: 'hidden md:table-cell' }, ...(is53 ? [{ label: 'ATT&CK', className: 'text-center' }] : []), { label: '', className: 'hidden lg:table-cell' }]}>
            {p.slice.map((c) => (
              <tr key={c.id} className={ROW}>
                <td className={`${TD} align-top`}><IdLink to={ctlPath(fw, c.id)}>{c.id}</IdLink></td>
                <td className={`${TD} max-w-xl`}>
                  <Link to={ctlPath(fw, c.id)} className="font-medium text-zinc-100 hover:text-sky-200">{c.title || c.id}</Link>
                  {c.statement && c.statement !== c.title && <p className="mt-0.5 line-clamp-1 text-xs text-zinc-500">{c.statement.trim()}</p>}
                </td>
                <td className={`${TD} hidden text-xs text-zinc-400 xl:table-cell`}>{famTitle.get(familyOf.get(c.id) ?? '') ?? '—'}</td>
                <td className={`${TD} hidden md:table-cell`}><ControlTags fw={fw} c={c} />{c.children > 0 && <span className="mt-1 block text-xs text-zinc-500">{c.children} sub-items</span>}</td>
                {is53 && <td className={`${TD} text-center`}>{c.attack_count > 0 ? <CountBadge n={c.attack_count} /> : <span className="text-zinc-600">—</span>}</td>}
                <td className={`${TD} hidden text-right lg:table-cell`}><ViewDetails to={ctlPath(fw, c.id)} /></td>
              </tr>
            ))}
          </Table>
        )}
        <Pager {...p} noun="entries" />
      </section>
    </StandardsShell>
  )
}

// --- one control ---------------------------------------------------------------------------

const STATEMENT_TITLE: Record<string, string> = {
  'nist-800-53': 'Control statement', 'nist-800-171': 'Security requirement', 'nist-ssdf': 'Practice / task', 'cisa-cpg': 'Recommended action',
}
const GUIDANCE_TITLE: Record<string, string> = { 'nist-800-53': 'Discussion', 'nist-800-171': 'Discussion', 'cisa-cpg': 'Risk addressed' }
const PRACTICE_TITLE: Record<string, string> = { 'nist-ssdf': 'Implementation examples' }
const CHILDREN_TITLE: Record<string, string> = { 'nist-800-53': 'Control enhancements', 'nist-ssdf': 'Tasks', 'pci-dss': 'Requirements', 'cis-controls': 'Safeguards' }

export function FrameworkControlPage() {
  const { fw = '', id = '' } = useParams()
  const fws = useFrameworks()
  const meta = fws.byId.get(fw)
  const q = useQuery({ queryKey: ['framework-control', fw, id], queryFn: () => api.frameworkControl(fw, id) })
  const d = q.data
  const c = d?.control

  const attackIds = useMemo(() => {
    const ids = new Set((d?.techniques ?? []).map((t) => t.id))
    for (const r of c?.refs ?? []) if (r.framework === 'attack') r.ids.forEach((x) => ids.add(x))
    return [...ids].sort()
  }, [d, c])

  const tabs: SectionTab[] = [
    { key: 'overview', label: 'Overview', icon: Info },
    ...(attackIds.length ? [{ key: 'attack', label: 'ATT&CK techniques', icon: Grid3x3, count: attackIds.length }, { key: 'matrix', label: 'Matrix', icon: BarChart3 }] : []),
  ]
  const [tab, setTab] = useTab(tabs)
  const plain = true
  const showTabs = true

  const catCrumb = { label: CATEGORY[meta?.category ?? '']?.title ?? 'Frameworks', to: `${base}?category=${meta?.category ?? ''}` }
  const crumbs = [catCrumb, { label: meta?.short ?? fw, to: `${base}/${fw}` }, ...(d?.ancestors ?? []).filter((a) => a.kind !== 'family').map((a) => ({ label: a.id, to: ctlPath(fw, a.id) })), { label: id }]
  if (q.isPending) return <StandardsShell brandName={wordmark(meta)} title={meta?.name ?? 'Framework'} crumbs={crumbs}><Loading /></StandardsShell>
  if (q.isError || !d || !c) return <StandardsShell brandName={wordmark(meta)} title={meta?.name ?? 'Framework'} crumbs={crumbs}><ErrorPanel error={q.error} /></StandardsShell>

  const style = frameworkStyle(fw)
  const family = d.ancestors.find((a) => a.kind === 'family')
  const a = c.attrs ?? {}
  const facts: [string, ReactNode][] = [
    ['Framework', meta?.name ?? fw],
    ...(family ? [['Family', `${family.id} · ${family.title}`] as [string, string]] : []),
    ['Type', KIND_LABEL[c.kind] ?? c.kind],
    ...(attrList(a.baselines).length ? [['Baselines', attrList(a.baselines).join(', ')] as [string, string]] : []),
    ...(a.impact ? [['Impact', String(a.impact)] as [string, string]] : []),
    ...(a.complexity ? [['Complexity', String(a.complexity)] as [string, string]] : []),
    ...(a.category ? [['Category', String(a.category)] as [string, string]] : []),
    ...(attrList(a.control_type).length ? [['Control type', attrList(a.control_type).join(', ')] as [string, string]] : []),
    ...(attrList(a.ig).length ? [['Implementation groups', attrList(a.ig).join(', ')] as [string, string]] : []),
    ...(a.applies_to ? [['Applies to', String(a.applies_to)] as [string, string]] : []),
  ]
  const crossRefs = (c.refs ?? []).filter((r) => r.framework !== 'attack')

  return (
    <StandardsShell brandName={wordmark(meta)} title={meta?.name ?? 'Framework'} subtitle={`${c.id} — ${c.title}`} url={meta?.url} crumbs={crumbs}>
      <SummaryNotice meta={meta} />

      <DetailHero
        icon={style.icon}
        tone={style.tone}
        title={<>{c.id} <span className="text-zinc-500">–</span> {c.title || c.id}</>}
        badges={<><Chip>{KIND_LABEL[c.kind] ?? c.kind}</Chip>{meta && <KindBadge kind={meta.kind} id={fw} />}</>}
        description={c.statement && !c.statement.startsWith(c.title.replace(/…$/, '')) ? c.statement.split('\n')[0] : undefined}
        side={
          <SideCard icon={ShieldCheck} title={attackIds.length ? 'Mitigates ATT&CK' : 'At a glance'} action={meta ? <ActionLink href={meta.url}>Official source</ActionLink> : undefined}>
            {attackIds.length > 0 && <div className="mb-3 text-4xl font-bold tracking-tight text-sky-400 tabular-nums">{attackIds.length}</div>}
            <FactList rows={facts} />
          </SideCard>
        }
      >
        <ControlTags fw={fw} c={c} />
      </DetailHero>

      {showTabs && <SectionTabs tabs={tabs} active={tab} onChange={setTab} />}


      {plain && tab === 'overview' && (
        <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_24rem]">
          <div className="min-w-0 space-y-5">
            <Panel title={STATEMENT_TITLE[fw] ?? (meta?.kind === 'summary' ? 'Summary' : 'Statement')} icon={FileText}><Statement text={c.statement} /></Panel>
            {Boolean(a.objective) && (
              <div className="flex items-start gap-3 rounded-xl border border-l-4 border-zinc-800 border-l-sky-500 bg-sky-500/[0.04] px-5 py-4">
                <Target className="mt-0.5 h-5 w-5 shrink-0 text-sky-400" />
                <div><div className="text-sm font-semibold text-zinc-100">Why it matters</div><p className="mt-0.5 text-sm text-zinc-300">{String(a.objective)}</p></div>
              </div>
            )}
            {c.guidance && <Panel title={GUIDANCE_TITLE[fw] ?? 'Guidance'} icon={Info}><p className="text-sm leading-relaxed whitespace-pre-line text-zinc-300">{c.guidance}</p></Panel>}
            {attrList(a.points_of_focus).length > 0 && (
              <Panel title="Points of focus" icon={ListChecks}>
                <ul className="space-y-2">{attrList(a.points_of_focus).map((x, i) => <li key={i} className="flex gap-3 text-sm text-zinc-300"><span className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-sky-400" />{x}</li>)}</ul>
              </Panel>
            )}
            {attrList(a.implementation).length > 0 && (
              <Panel title="How to implement" icon={ListOrdered}>
                <ol className="space-y-2.5">{attrList(a.implementation).map((x, i) => (
                  <li key={i} className="flex gap-3 text-sm text-zinc-300"><span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-sky-500/15 text-xs font-semibold text-sky-300 ring-1 ring-sky-400/40">{i + 1}</span><span className="pt-0.5">{x}</span></li>
                ))}</ol>
              </Panel>
            )}
            {(attrList(a.evidence).length > 0 || attrList(a.pitfalls).length > 0) && (
              <div className="grid gap-5 lg:grid-cols-2">
                {attrList(a.evidence).length > 0 && (
                  <Panel title="Evidence auditors ask for" icon={ClipboardCheck}>
                    <ul className="space-y-2">{attrList(a.evidence).map((x, i) => <li key={i} className="flex gap-3 text-sm text-zinc-300"><ClipboardCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />{x}</li>)}</ul>
                  </Panel>
                )}
                {attrList(a.pitfalls).length > 0 && (
                  <Panel title="Common gaps" icon={AlertTriangle}>
                    <ul className="space-y-2">{attrList(a.pitfalls).map((x, i) => <li key={i} className="flex gap-3 text-sm text-zinc-300"><AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />{x}</li>)}</ul>
                  </Panel>
                )}
              </div>
            )}
            {(c.practice?.length ?? 0) > 0 && (
              <Panel title={PRACTICE_TITLE[fw] ?? 'In practice'} icon={Lightbulb}>
                <ul className="space-y-2">{c.practice!.map((x, i) => <li key={i} className="flex gap-3 text-sm text-zinc-300"><ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />{x}</li>)}</ul>
              </Panel>
            )}
            {Boolean(a.ig1_starting_point || a.free_resources) && (
              <Panel title={a.ig1_starting_point ? 'Where a small organisation starts' : 'Free resources'} icon={Lightbulb}>
                <p className="text-sm leading-relaxed text-zinc-300">{String(a.ig1_starting_point ?? a.free_resources)}</p>
              </Panel>
            )}
            {d.children.length > 0 && (
              <Panel title={`${CHILDREN_TITLE[fw] ?? 'Sub-items'} (${d.children.length})`} icon={GitBranch} flush>
                <Table columns={[{ label: 'ID', className: 'w-32' }, { label: 'Name' }, { label: 'Details', className: 'hidden md:table-cell' }]}>
                  {d.children.map((k) => (
                    <tr key={k.id} className={ROW}>
                      <td className={`${TD} align-top`}><IdLink to={ctlPath(fw, k.id)}>{k.id}</IdLink></td>
                      <td className={TD}><Link to={ctlPath(fw, k.id)} className="text-zinc-200 hover:text-sky-200">{k.title || k.id}</Link>{k.statement && k.statement !== k.title && <p className="mt-0.5 line-clamp-2 text-xs text-zinc-500">{k.statement.trim()}</p>}</td>
                      <td className={`${TD} hidden md:table-cell`}><ControlTags fw={fw} c={k} /></td>
                    </tr>
                  ))}
                </Table>
              </Panel>
            )}
          </div>
          <div className="space-y-5">
            {(c.related?.length ?? 0) > 0 && (
              <Panel title={`Related ${meta?.short ?? ''} controls`} icon={Network}>
                <div className="flex flex-wrap gap-1.5">{c.related!.map((r) => <Chip key={r} tone="emerald" to={ctlPath(fw, r)}><span className="font-mono">{r}</span></Chip>)}</div>
              </Panel>
            )}
            {crossRefs.length > 0 && (
              <Panel title="Cross-references" icon={Link2}>
                <ul className="space-y-3">
                  {crossRefs.map((r, i) => (
                    <li key={i}>
                      <div className="text-xs font-semibold text-zinc-400">{r.source}</div>
                      <div className="mt-1 flex flex-wrap gap-1">
                        {r.ids.map((x) => {
                          const to = refLink(r.framework, x)
                          if (x.length > 24) return <span key={x} className="text-sm text-zinc-300">{x}</span>
                          return <Chip key={x} tone={to ? 'sky' : 'zinc'} to={to ?? undefined}><span className="font-mono">{x}</span></Chip>
                        })}
                      </div>
                    </li>
                  ))}
                </ul>
              </Panel>
            )}
            {d.referred_by.length > 0 && (
              <Panel title="Referenced by" icon={Link2}>
                <LinkRows icon={Layers} tone="sky" limit={10} items={d.referred_by.map((r) => ({ to: ctlPath(r.framework, r.id), id: `${fws.byId.get(r.framework)?.short ?? r.framework} ${r.id}`, name: r.title }))} />
              </Panel>
            )}
            {attackIds.length > 0 && <Panel title="ATT&CK techniques by tactic" icon={BarChart3}><TacticSpread ids={attackIds} /></Panel>}
            {meta && <Panel title="References" icon={Link2}><ExtLink href={meta.url}>{meta.name}</ExtLink></Panel>}
          </div>
        </div>
      )}

      {tab === 'attack' && <Panel title={`ATT&CK techniques (${attackIds.length})`} icon={Grid3x3} flush><TechniqueTable ids={attackIds} describe /></Panel>}
      {tab === 'matrix' && <AttackHeatmap highlight={attackIds} caption={`ATT&CK techniques addressed by ${c.id}`} />}
    </StandardsShell>
  )
}

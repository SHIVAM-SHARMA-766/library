import { BookOpen, ClipboardCheck } from 'lucide-react'
import { useMemo } from 'react'
import { useSearchParams } from 'react-router'
import { AboutCard, Chip, Empty, ErrorPanel, FilterSelect, Loading, Pager, Panel, ROW, StatCard, TD, Table, Toolbar, usePaged } from '../components/AttackKit'
import { OwaspShell } from '../components/KbShells'
import { ASVS_LEVELS, asvsLevelTone, useAsvs } from '../lib/owaspkb'

// AsvsPage is the ASVS v5 requirements table (/owasp/asvs): filter by chapter
// and minimum verification level; filters live in the URL.

export function AsvsPage() {
  const q = useAsvs()
  const [params, setParams] = useSearchParams()
  const query = params.get('q') ?? ''
  const chapter = params.get('chapter') ?? ''
  const level = params.get('level') ?? ''
  const set = (k: string, v: string) => setParams((p) => { const n = new URLSearchParams(p); if (v) n.set(k, v); else n.delete(k); return n }, { replace: true })

  const items = useMemo(() => q.data?.items ?? [], [q.data])
  const chapters = useMemo(() => {
    const m = new Map<string, { id: string; name: string; n: number }>()
    for (const r of items) {
      const c = m.get(r.chapter_id) ?? { id: r.chapter_id, name: r.chapter_name, n: 0 }
      c.n++
      m.set(r.chapter_id, c)
    }
    return [...m.values()]
  }, [items])

  const rows = useMemo(() => {
    const s = query.trim().toLowerCase()
    return items.filter((r) => (!s || r.req_id.toLowerCase().includes(s) || r.description.toLowerCase().includes(s) || r.section_name.toLowerCase().includes(s))
      && (!chapter || r.chapter_id === chapter)
      && (!level || r.level === Number(level)))
  }, [items, query, chapter, level])

  const p = usePaged(rows, 25)
  const filtering = !!(query || chapter || level)

  return (
    <OwaspShell title="OWASP ASVS — Application Security Verification Standard" subtitle="Security requirements for designing, building and verifying web applications, tagged by verification level." url="https://owasp.org/www-project-application-security-verification-standard/" crumbs={[{ label: 'ASVS' }]}>
      <Toolbar query={query} onQuery={(v) => { set('q', v); p.setPage(1) }} placeholder="Search requirements by ID, text or section (session, V3.4, password)…" onClear={() => setParams({}, { replace: true })} canClear={filtering}>
        <FilterSelect label="Chapter" value={chapter} onChange={(v) => { set('chapter', v); p.setPage(1) }} options={chapters.map((c) => ({ value: c.id, label: `${c.id} ${c.name}` }))} />
        <FilterSelect label="Level" value={level} onChange={(v) => { set('level', v); p.setPage(1) }} options={ASVS_LEVELS.map((l) => ({ value: String(l.level), label: l.label }))} />
      </Toolbar>

      <div className="grid gap-3 lg:grid-cols-[1fr_1fr_2fr]">
        <StatCard icon={ClipboardCheck} tone="sky" value={q.data ? rows.length : '—'} label={filtering ? `Matching of ${items.length} requirements` : 'Requirements'} />
        <StatCard icon={BookOpen} tone="violet" value={chapters.length || '—'} label="Chapters" />
        <AboutCard title="Verification levels" href="https://owasp.org/www-project-application-security-verification-standard/">L1 is the baseline for every app, L2 suits apps handling sensitive data, L3 critical ones. Each level includes the ones below it.</AboutCard>
      </div>

      <Panel title="Chapters" icon={BookOpen}>
        {q.isPending ? <Loading /> : (
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-4">
            {chapters.map((c) => {
              const on = c.id === chapter
              return (
                <button key={c.id} type="button" onClick={() => { set('chapter', on ? '' : c.id); p.setPage(1) }} aria-pressed={on}
                  className={`flex items-center gap-3 rounded-lg border px-3 py-2 text-left transition-colors ${on ? 'border-sky-500/50 bg-sky-500/10' : 'border-zinc-800 bg-zinc-950/40 hover:border-zinc-700 hover:bg-zinc-900'}`}>
                  <span className="w-9 shrink-0 font-mono text-xs font-semibold text-sky-400">{c.id}</span>
                  <span className="min-w-0 flex-1 truncate text-sm text-zinc-200">{c.name}</span>
                  <span className="shrink-0 text-xs text-zinc-500 tabular-nums">{c.n}</span>
                </button>
              )
            })}
          </div>
        )}
      </Panel>

      <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
        {q.isPending ? <div className="p-5"><Loading /></div> : q.isError ? <div className="p-5"><ErrorPanel error={q.error} /></div> : rows.length === 0 ? <Empty>No requirements match these filters.</Empty> : (
          <Table columns={[{ label: 'Req. ID', className: 'w-24' }, { label: 'Requirement' }, { label: 'Level', className: 'w-28' }]}>
            {p.slice.map((r) => (
              <tr key={r.req_id} className={ROW}>
                <td className={`${TD} align-top font-mono text-sm font-medium whitespace-nowrap text-sky-400`}>{r.req_id}</td>
                <td className={`${TD} max-w-3xl`}>
                  <p className="text-sm leading-relaxed text-zinc-200">{r.description}</p>
                  <p className="mt-1 text-xs text-zinc-500">{r.section_id} · {r.section_name}</p>
                </td>
                <td className={`${TD} align-top`}>{r.level > 0 ? <Chip tone={asvsLevelTone(r.level)}>L{r.level}</Chip> : <span className="text-zinc-600">—</span>}</td>
              </tr>
            ))}
          </Table>
        )}
        <Pager {...p} noun="requirements" />
      </section>
    </OwaspShell>
  )
}

import { Layers, Smartphone } from 'lucide-react'
import { useMemo } from 'react'
import { useSearchParams } from 'react-router'
import { AboutCard, Chip, Empty, ErrorPanel, IconTile, Loading, Panel, ROW, StatCard, TD, Table, Toolbar } from '../components/AttackKit'
import { OwaspShell } from '../components/KbShells'
import { TONE } from '../lib/attack'
import { masvsTone, useMasvs } from '../lib/owaspkb'

// MasvsPage is the MASVS v2 controls view (/owasp/masvs): the eight control
// areas and every control, filterable by area.

export function MasvsPage() {
  const q = useMasvs()
  const [params, setParams] = useSearchParams()
  const query = params.get('q') ?? ''
  const group = params.get('group') ?? ''
  const set = (k: string, v: string) => setParams((p) => { const n = new URLSearchParams(p); if (v) n.set(k, v); else n.delete(k); return n }, { replace: true })

  const items = useMemo(() => q.data?.items ?? [], [q.data])
  const groups = useMemo(() => {
    const m = new Map<string, { id: string; title: string; n: number }>()
    for (const c of items) {
      const g = m.get(c.group_id) ?? { id: c.group_id, title: c.group_title, n: 0 }
      g.n++
      m.set(c.group_id, g)
    }
    return [...m.values()]
  }, [items])
  const groupIds = groups.map((g) => g.id)

  const rows = useMemo(() => {
    const s = query.trim().toLowerCase()
    return items.filter((c) => (!s || c.id.toLowerCase().includes(s) || c.statement.toLowerCase().includes(s) || (c.description ?? '').toLowerCase().includes(s))
      && (!group || c.group_id === group))
  }, [items, query, group])

  return (
    <OwaspShell title="OWASP MASVS — Mobile Application Security Verification Standard" subtitle="The mobile counterpart to ASVS: security controls for Android and iOS apps, in eight areas." url="https://mas.owasp.org/MASVS/" crumbs={[{ label: 'MASVS' }]}>
      <Toolbar query={query} onQuery={(v) => set('q', v)} placeholder="Search controls (storage, certificate pinning, MASVS-AUTH-1)…" onClear={() => setParams({}, { replace: true })} canClear={!!(query || group)} />

      <div className="grid gap-3 lg:grid-cols-[1fr_1fr_2fr]">
        <StatCard icon={Smartphone} tone="violet" value={q.data ? items.length : '—'} label="Controls" />
        <StatCard icon={Layers} tone="sky" value={groups.length || '—'} label="Control areas" />
        <AboutCard title="About MASVS" href="https://mas.owasp.org/">MASVS defines what a secure mobile app must do; the companion MASTG explains how to test each control.</AboutCard>
      </div>

      <Panel title="Control Areas" icon={Layers}>
        {q.isPending ? <Loading /> : q.isError ? <ErrorPanel error={q.error} /> : (
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            {groups.map((g) => {
              const tone = masvsTone(groupIds, g.id)
              const on = g.id === group
              return (
                <button key={g.id} type="button" onClick={() => set('group', on ? '' : g.id)} aria-pressed={on}
                  className={`relative flex items-start gap-3.5 overflow-hidden rounded-xl border p-4 pl-5 text-left transition-colors ${on ? 'border-sky-500/50 bg-sky-500/10' : 'border-zinc-800 bg-zinc-950/40 hover:border-zinc-700 hover:bg-zinc-900'}`}>
                  <span className={`absolute inset-y-0 left-0 w-1 ${TONE[tone].bar}`} />
                  <IconTile icon={Smartphone} tone={tone} size="sm" />
                  <div className="min-w-0 flex-1">
                    <div className="text-sm font-semibold text-zinc-100">{g.title}</div>
                    <div className="font-mono text-[11px] text-zinc-500">{g.id}</div>
                    <div className="mt-0.5 text-xs font-medium text-sky-400">{g.n} controls</div>
                  </div>
                </button>
              )
            })}
          </div>
        )}
      </Panel>

      <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
        {q.isPending ? <div className="p-5"><Loading /></div> : rows.length === 0 ? <Empty>No controls match.</Empty> : (
          <Table columns={[{ label: 'Control ID', className: 'w-44' }, { label: 'Control' }, { label: 'Area', className: 'hidden md:table-cell' }]}>
            {rows.map((c) => (
              <tr key={c.id} className={ROW}>
                <td className={`${TD} align-top font-mono text-sm font-medium whitespace-nowrap text-sky-400`}>{c.id}</td>
                <td className={`${TD} max-w-3xl`}>
                  <p className="text-sm font-medium text-zinc-100">{c.statement}</p>
                  {c.description && <p className="mt-1 text-sm leading-relaxed text-zinc-400">{c.description}</p>}
                </td>
                <td className={`${TD} hidden align-top md:table-cell`}><Chip tone={masvsTone(groupIds, c.group_id)}>{c.group_title}</Chip></td>
              </tr>
            ))}
          </Table>
        )}
      </section>
    </OwaspShell>
  )
}

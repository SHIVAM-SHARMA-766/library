// CVE page cards: NVD change history, fix commits and Debian status. (The
// ATT&CK/CAPEC context lives in the Library tab.)
import { useQuery } from '@tanstack/react-query'
import { api } from '../api/client'
import type { CveDetail, DebianStatus } from '../api/types'
import { fmtDate } from '../lib/format'
import { Spinner, Tag } from './ui'
import { Card } from './CveCard'
import { HistoryTimeline } from './CveTimeline'

const link = 'text-amber-300 hover:text-amber-200'

export function useAttack(id: string) {
  return useQuery({ queryKey: ['attack', id], queryFn: () => api.getAttack(id), staleTime: 10 * 60_000 })
}

function useReport(id: string, source: 'history' | 'commits') {
  return useQuery({ queryKey: ['reports', id, source], queryFn: () => api.getCveReports(id, [source]), staleTime: 10 * 60_000 })
}

export function HistoryCard({ id }: { id: string }) {
  const q = useReport(id, 'history')
  if (q.isPending) return <Card title="Change history (NVD)"><Spinner label="Loading NVD change history…" /></Card>
  const status = q.data?.sources[0]
  const changes = q.data?.reports.history ?? []
  if (!changes.length) {
    return (
      <Card title="Change history (NVD)">
        <p className="text-sm text-zinc-500">{status?.status === 'error' ? 'NVD is unavailable right now; try again later.' : 'NVD has no recorded changes for this CVE.'}</p>
      </Card>
    )
  }
  return <HistoryTimeline changes={changes} />
}

function DiffLine({ line }: { line: string }) {
  const tone = line.startsWith('+') ? 'bg-emerald-500/10 text-emerald-200' : line.startsWith('-') ? 'bg-red-500/10 text-red-200' : line.startsWith('@@') ? 'text-amber-300/80' : 'text-zinc-400'
  return <div className={`px-3 ${tone}`}>{line || ' '}</div>
}

export function CommitsCard({ id }: { id: string }) {
  const q = useReport(id, 'commits')
  if (q.isPending) return <Card title="Fix commits"><Spinner label="Loading commits from GitHub…" /></Card>
  const status = q.data?.sources[0]
  const commits = q.data?.reports.commits ?? []
  if (!commits.length) {
    return (
      <Card title="Fix commits">
        <p className="text-sm text-zinc-500">
          {status?.status === 'error' ? 'GitHub is unavailable or rate-limited right now (60 requests an hour without a token); try again later.' : 'The CVE references no GitHub commit.'}
        </p>
      </Card>
    )
  }
  return (
    <Card title={`Fix commits · ${commits.length}`}>
      <p className="mb-3 text-xs text-zinc-500">GitHub commits the CVE references, usually the fix. The diff shows exactly what changed; open a file to see it.</p>
      <div className="space-y-4">
        {commits.map((cm) => (
          <div key={cm.sha} className="rounded-md border border-zinc-800">
            <div className="border-b border-zinc-800 px-3 py-2">
              <div className="flex flex-wrap items-baseline gap-x-2 text-sm">
                <a href={cm.url} target="_blank" rel="noreferrer" className={`font-mono text-xs ${link}`}>{cm.repo}@{cm.sha.slice(0, 10)}</a>
                <span className="text-xs text-zinc-500">{cm.author}{cm.date && <> · {fmtDate(cm.date)}</>}</span>
                <span className="ml-auto font-mono text-xs"><span className="text-emerald-300">+{cm.additions}</span> <span className="text-red-300">−{cm.deletions}</span></span>
              </div>
              <p className="mt-1 text-sm whitespace-pre-line text-zinc-200">{cm.message}</p>
            </div>
            <ul className="divide-y divide-zinc-800/70">
              {cm.files.map((f) => (
                <li key={f.name}>
                  <details>
                    <summary className="flex cursor-pointer list-none items-baseline gap-2 px-3 py-1.5 text-xs hover:bg-zinc-800/40">
                      <span className="min-w-0 flex-1 truncate font-mono text-zinc-300">{f.name}</span>
                      {f.status !== 'modified' && <Tag>{f.status}</Tag>}
                      <span className="font-mono"><span className="text-emerald-300">+{f.additions}</span> <span className="text-red-300">−{f.deletions}</span></span>
                    </summary>
                    {f.patch ? (
                      <pre className="max-h-[32rem] overflow-auto bg-zinc-950 py-2 font-mono text-xs leading-relaxed">
                        {f.patch.split('\n').map((l, i) => <DiffLine key={i} line={l} />)}
                        {f.truncated && <div className="px-3 text-zinc-500">… diff truncated; open the commit for the rest.</div>}
                      </pre>
                    ) : (
                      <p className="bg-zinc-950 px-3 py-2 text-xs text-zinc-500">No text diff (binary or too large).</p>
                    )}
                  </details>
                </li>
              ))}
              {cm.more_files ? <li className="px-3 py-1.5 text-xs text-zinc-500">+ {cm.more_files} more files on GitHub</li> : null}
            </ul>
          </div>
        ))}
      </div>
    </Card>
  )
}

const debianTone: Record<string, string> = { resolved: 'text-emerald-300', open: 'text-amber-200', undetermined: 'text-zinc-400' }

function debianCell(s: DebianStatus | undefined) {
  if (!s) return <span className="text-zinc-700">—</span>
  if (s.status === 'resolved' && s.fixed_version === '0') return <span className="text-zinc-500" title="This release never had the vulnerable code">not affected</span>
  if (s.status === 'resolved') return <span className={`font-mono ${debianTone.resolved}`} title="Fixed in this version">{s.fixed_version}</span>
  return <span className={debianTone[s.status] ?? 'text-zinc-300'}>{s.status === 'open' ? 'vulnerable' : s.status}</span>
}

export function DebianCard({ c }: { c: CveDetail }) {
  if (!c.debian.length) return null
  const releases = [...new Set(c.debian.map((d) => d.release))]
  const packages = [...new Set(c.debian.map((d) => d.package))]
  const at = (pkg: string, rel: string) => c.debian.find((d) => d.package === pkg && d.release === rel)
  return (
    <Card title="Debian" actions={<a href={`https://security-tracker.debian.org/tracker/${c.id}`} target="_blank" rel="noreferrer" className={`text-xs ${link}`}>Security tracker</a>}>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[520px] text-sm">
          <thead>
            <tr className="border-b border-zinc-800 text-left text-[11px] font-semibold tracking-wider text-zinc-500 uppercase">
              <th className="py-1.5 pr-3">Source package</th>
              {releases.map((r) => <th key={r} className="py-1.5 pr-3">{r}</th>)}
              <th className="py-1.5">Urgency</th>
            </tr>
          </thead>
          <tbody>
            {packages.map((p) => (
              <tr key={p} className="border-b border-zinc-800/60">
                <td className="py-1.5 pr-3 font-mono text-xs text-zinc-200">{p}</td>
                {releases.map((r) => <td key={r} className="py-1.5 pr-3 text-xs">{debianCell(at(p, r))}</td>)}
                <td className="py-1.5 text-xs text-zinc-500">{[...new Set(c.debian.filter((d) => d.package === p).map((d) => d.urgency).filter(Boolean))].join(', ') || '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="mt-2 text-xs text-zinc-500">A version means the release is fixed from that version on. Compare with <code className="text-zinc-400">dpkg-query -W PACKAGE</code>.</p>
    </Card>
  )
}

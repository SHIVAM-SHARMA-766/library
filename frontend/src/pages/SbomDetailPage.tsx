import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useNavigate, useParams } from 'react-router'
import { api } from '../api/client'
import { Breadcrumbs, Card, ErrorBox, PageHeader, Spinner, Stat, Tag } from '../components/ui'

// SbomDetailPage shows one scanned SBOM: its components with the OSV
// vulnerabilities found for each, vulnerable components first.

export function SbomDetailPage() {
  const { id = '' } = useParams()
  const nav = useNavigate()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['sbom', id], queryFn: () => api.sbom(Number(id)) })
  const [onlyVuln, setOnlyVuln] = useState(false)

  const del = useMutation({
    mutationFn: () => api.deleteSbom(Number(id)),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['sboms'] }); nav('/sbom') },
  })

  if (q.isPending) return <div className="space-y-4"><PageHeader title="SBOM" /><Spinner /></div>
  if (q.isError) return <div className="space-y-4"><Breadcrumbs items={[{ label: 'SBOM scanner', to: '/sbom' }, { label: id }]} /><ErrorBox error={q.error} /></div>
  const d = q.data!
  const rows = onlyVuln ? d.components.filter((c) => c.vuln_ids.length > 0) : d.components

  return (
    <div className="space-y-6">
      <Breadcrumbs items={[{ label: 'SBOM scanner', to: '/sbom' }, { label: d.name }]} />

      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white">{d.name}</h1>
          <p className="mt-1 text-sm text-zinc-400">
            Scanned {new Date(d.created_at).toLocaleString()} against OSV
          </p>
        </div>
        <button onClick={() => del.mutate()} className="rounded-lg border border-red-500/30 px-3 py-1.5 text-xs text-red-300 hover:bg-red-500/10">Delete</button>
      </div>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
        <Stat label="Components" value={d.component_count.toLocaleString()} />
        <Stat label="Vulnerable" value={d.vulnerable_count.toLocaleString()} />
        <Stat label="Vulnerabilities" value={d.vuln_count.toLocaleString()} />
      </div>

      <Card title="Components">
        <div className="mb-3 flex items-center gap-2">
          <button onClick={() => setOnlyVuln(false)} className={`rounded-lg px-2.5 py-1 text-xs ${!onlyVuln ? 'bg-cyan-500/15 text-cyan-200 ring-1 ring-cyan-400/30' : 'text-zinc-400 hover:bg-zinc-800'}`}>All ({d.components.length})</button>
          <button onClick={() => setOnlyVuln(true)} className={`rounded-lg px-2.5 py-1 text-xs ${onlyVuln ? 'bg-cyan-500/15 text-cyan-200 ring-1 ring-cyan-400/30' : 'text-zinc-400 hover:bg-zinc-800'}`}>Vulnerable ({d.vulnerable_count})</button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-zinc-800 text-left text-xs text-zinc-500">
                <th className="py-2 pr-3 font-medium">Component</th>
                <th className="py-2 pr-3 font-medium">Version</th>
                <th className="py-2 pr-3 font-medium">Ecosystem</th>
                <th className="py-2 font-medium">Vulnerabilities</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800">
              {rows.map((c, i) => (
                <tr key={`${c.name}@${c.version}-${i}`} className="align-top hover:bg-zinc-900/50">
                  <td className="py-2 pr-3 font-medium text-zinc-200">{c.name}</td>
                  <td className="py-2 pr-3 font-mono text-xs text-zinc-400">{c.version || '—'}</td>
                  <td className="py-2 pr-3 text-xs text-zinc-500">{c.ecosystem || '—'}</td>
                  <td className="py-2">
                    {c.vuln_ids.length === 0 ? (
                      <span className="text-xs text-zinc-600">clean</span>
                    ) : (
                      <div className="flex flex-wrap gap-1">
                        {c.vuln_ids.map((v) => (
                          <a key={v} href={`https://osv.dev/vulnerability/${encodeURIComponent(v)}`} target="_blank" rel="noreferrer">
                            <Tag tone="red">{v}</Tag>
                          </a>
                        ))}
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {rows.length === 0 && <p className="py-6 text-center text-sm text-zinc-500">No components to show.</p>}
        </div>
      </Card>

      {d.components.some((c) => c.vuln_ids.some((v) => v.startsWith('CVE-'))) && (
        <p className="text-xs text-zinc-500">Vulnerability ids link to osv.dev. Many map to GHSA/CVE ids tracked in the CVE explorer.</p>
      )}
    </div>
  )
}

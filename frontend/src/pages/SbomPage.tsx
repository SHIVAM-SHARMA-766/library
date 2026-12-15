import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { UploadCloud } from 'lucide-react'
import { useRef, useState } from 'react'
import { Link, useNavigate } from 'react-router'
import { api, ApiError } from '../api/client'
import type { SbomSummary } from '../api/types'
import { Card, ErrorBox, PageHeader, Spinner, Tag } from '../components/ui'

// SbomPage is the supply-chain module: upload a CycloneDX SBOM to scan its
// components against OSV, and review previously scanned SBOMs.

export function SbomPage() {
  const qc = useQueryClient()
  const nav = useNavigate()
  const list = useQuery({ queryKey: ['sboms'], queryFn: () => api.sboms() })

  const fileRef = useRef<HTMLInputElement>(null)
  const [content, setContent] = useState('')
  const [name, setName] = useState('')
  const [fileErr, setFileErr] = useState('')

  const upload = useMutation({
    mutationFn: () => api.uploadSbom(content, name || 'SBOM'),
    onSuccess: (d) => {
      qc.invalidateQueries({ queryKey: ['sboms'] })
      nav(`/sbom/${d.id}`)
    },
  })

  function onFile(e: React.ChangeEvent<HTMLInputElement>) {
    setFileErr('')
    const f = e.target.files?.[0]
    if (!f) return
    if (!name) setName(f.name.replace(/\.json$/i, ''))
    const reader = new FileReader()
    reader.onload = () => setContent(String(reader.result ?? ''))
    reader.onerror = () => setFileErr('Could not read the file.')
    reader.readAsText(f)
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="SBOM scanner"
        subtitle="Upload a CycloneDX SBOM to scan every component against the OSV database of open-source vulnerabilities. Results are stored so dependency risk can be reviewed over time."
      />

      <Card title="Scan a new SBOM">
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-3">
            <input ref={fileRef} type="file" accept=".json,application/json" onChange={onFile} className="hidden" />
            <button onClick={() => fileRef.current?.click()} className="inline-flex items-center gap-2 rounded-lg border border-zinc-700 px-3 py-1.5 text-sm text-zinc-200 hover:bg-zinc-800">
              <UploadCloud className="h-4 w-4" /> Choose CycloneDX file…
            </button>
            {content && <span className="text-xs text-emerald-300">{(content.length / 1024).toFixed(0)} KB loaded</span>}
          </div>
          <div className="flex flex-wrap gap-3">
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Name (e.g. web-app prod)" className="min-w-0 flex-1 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-sm text-zinc-200 placeholder-zinc-600" />
            <button
              disabled={!content || upload.isPending}
              onClick={() => upload.mutate()}
              className="rounded-lg bg-cyan-500/15 px-4 py-1.5 text-sm font-medium text-cyan-200 ring-1 ring-cyan-400/30 hover:bg-cyan-500/25 disabled:opacity-40"
            >
              {upload.isPending ? 'Scanning…' : 'Scan'}
            </button>
          </div>
          {fileErr && <p className="text-xs text-red-300">{fileErr}</p>}
          {upload.isError && <p className="text-xs text-red-300">{upload.error instanceof ApiError ? upload.error.message : 'Upload failed'}</p>}
          <p className="text-xs text-zinc-500">Export a CycloneDX JSON SBOM with Syft, Trivy, cdxgen or your build tool, then upload it here.</p>
        </div>
      </Card>

      <Card title={list.data ? `Scanned SBOMs (${groupSboms(list.data.items).length} targets, ${list.data.items.length} scans)` : 'Scanned SBOMs'}>
        {list.isPending ? <Spinner /> : list.isError ? <ErrorBox error={list.error} /> : list.data!.items.length === 0 ? (
          <p className="py-8 text-center text-sm text-zinc-500">No SBOMs scanned yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <p className="mb-2 text-xs text-zinc-500">The newest scan of each name, with the change since the scan before it.</p>
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-zinc-800 text-left text-xs text-zinc-500">
                  <th className="py-2 pr-3 font-medium">Name</th>
                  <th className="py-2 pr-3 font-medium">Components</th>
                  <th className="py-2 pr-3 font-medium">Vulnerable</th>
                  <th className="py-2 pr-3 font-medium">Vulns</th>
                  <th className="py-2 pr-3 font-medium">Since last scan</th>
                  <th className="py-2 font-medium">Scanned</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800">
                {groupSboms(list.data!.items).map(({ latest: b, prev, older }) => {
                  const d = prev ? b.vuln_count - prev.vuln_count : null
                  return (
                    <tr key={b.id} className="hover:bg-zinc-900/50">
                      <td className="py-2 pr-3"><Link to={`/sbom/${b.id}`} className="font-medium text-cyan-300 hover:text-cyan-200">{b.name}</Link>{older > 0 && <span className="ml-2 text-[11px] text-zinc-600">+{older} older scan{older === 1 ? '' : 's'}</span>}</td>
                      <td className="py-2 pr-3 text-zinc-300">{b.component_count}</td>
                      <td className="py-2 pr-3">{b.vulnerable_count > 0 ? <Tag tone="red">{b.vulnerable_count}</Tag> : <span className="text-emerald-300">0</span>}</td>
                      <td className="py-2 pr-3 text-zinc-300">{b.vuln_count}</td>
                      <td className="py-2 pr-3 text-xs">{d === null ? <span className="text-zinc-600">first scan</span> : d === 0 ? <span className="text-zinc-500">no change</span> : d < 0 ? <span className="text-emerald-300">{d} vulns</span> : <span className="text-red-300">+{d} vulns</span>}</td>
                      <td className="py-2 text-xs text-zinc-500">{new Date(b.created_at).toLocaleDateString()}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  )
}

// groupSboms keeps the newest scan per target and remembers the one before
// it for the change column. Input is newest first.
function groupSboms(items: SbomSummary[]) {
  const out: { latest: SbomSummary; prev?: SbomSummary; older: number }[] = []
  const at = new Map<string, number>()
  for (const b of items) {
    const key = b.name
    const i = at.get(key)
    if (i === undefined) { at.set(key, out.length); out.push({ latest: b, older: 0 }) }
    else if (!out[i].prev) out[i].prev = b
    else out[i].older++
  }
  return out
}

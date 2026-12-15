import { useQuery } from '@tanstack/react-query'
import { CloudDownload, ExternalLink, Scale } from 'lucide-react'
import { api, type Licences } from '../api/client'
import { ErrorPanel, Loading, Panel, ROW, TD, Table } from '../components/AttackKit'
import { relativeTime } from '../lib/format'

// LicencesPage (/licences) lists every data source, its licence and the
// attribution it asks for. In the free edition the list comes from the hub's
// signed manifest, with where and how recently this install synced.

export function LicencesPage() {
  const q = useQuery({ queryKey: ['licences'], queryFn: api.licences })
  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-xl font-semibold text-zinc-100">Data sources and licences</h1>
        <p className="mt-1 max-w-3xl text-sm text-zinc-400">
          Pahredar brings together public security data. Each source keeps its own licence, and some ask to be credited
          wherever their data is shown. Every source and its terms are listed below.
        </p>
      </header>
      {q.isPending ? <Loading /> : q.isError ? <ErrorPanel error={q.error} /> : (
        <>
          {q.data.hub && <HubPanel hub={q.data.hub} />}
          <Panel title={`Sources (${q.data.notices.length})`} icon={Scale} flush>
            {q.data.notices.length === 0
              ? <p className="px-5 py-4 text-sm text-zinc-400">The list arrives with the first sync from the hub.</p>
              : <NoticeTable notices={q.data.notices} />}
          </Panel>
        </>
      )}
    </div>
  )
}

function HubPanel({ hub }: { hub: NonNullable<Licences['hub']> }) {
  return (
    <Panel title="Where this data comes from" icon={CloudDownload}>
      <p className="text-sm text-zinc-300">
        This install downloads all of its data from the Pahredar hub at{' '}
        <a href={hub.url} className="text-sky-400 hover:text-sky-300">{hub.url.replace(/^https?:\/\//, '')}</a>.
        Every download is checked against the hub's signature before it is used.
      </p>
      <dl className="mt-4 grid gap-4 text-sm sm:grid-cols-3">
        <div>
          <dt className="text-zinc-500">Release</dt>
          <dd className="mt-0.5 font-medium text-zinc-100">{hub.seq > 0 ? `#${hub.seq}` : 'First download in progress'}</dd>
        </div>
        <div>
          <dt className="text-zinc-500">Hub published it</dt>
          <dd className="mt-0.5 font-medium text-zinc-100">{hub.generated_at ? relativeTime(hub.generated_at) : 'Not yet'}</dd>
        </div>
        <div>
          <dt className="text-zinc-500">Applied here</dt>
          <dd className="mt-0.5 font-medium text-zinc-100">{hub.applied_at ? relativeTime(hub.applied_at) : 'Not yet'}</dd>
        </div>
      </dl>
    </Panel>
  )
}

function NoticeTable({ notices }: { notices: Licences['notices'] }) {
  return (
    <Table columns={[{ label: 'Source' }, { label: 'Licence' }, { label: 'Notice' }]}>
      {notices.map((n) => (
        <tr key={n.source} className={ROW}>
          <td className={`${TD} min-w-[14rem]`}>
            <a href={n.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1.5 font-medium text-zinc-100 hover:text-sky-300">
              {n.source}
              <ExternalLink className="h-3.5 w-3.5 shrink-0 text-zinc-500" />
            </a>
          </td>
          <td className={`${TD} min-w-[10rem] text-zinc-300`}>{n.license}</td>
          <td className={`${TD} text-zinc-400`}>{n.notice ?? '—'}</td>
        </tr>
      ))}
    </Table>
  )
}

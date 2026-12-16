import { useQuery } from '@tanstack/react-query'
import { Biohazard, Link2 } from 'lucide-react'
import { useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client'
import type { AttackDomain, AttackEntityRow } from '../api/types'
import {
  AboutCard, AttackShell, Chip, CountBadge, Empty, ErrorPanel, FilterSelect, IdLink, Loading, Pager, PlatformIcons,
  ROW, StatCard, TD, Table, Toolbar, usePaged, ViewDetails,
} from '../components/AttackKit'
import { cleanText, ENTITY, fmtDate, useAttackDomain } from '../lib/attack'
import { SoftwareType } from '../components/AttackEntity'

// AttackListPage is the table view for ATT&CK groups, software, mitigations and
// campaigns (/attack/<kind>): search, filters, sortable usage counts, paging.

type Kind = 'groups' | 'software' | 'mitigations' | 'campaigns'

const META: Record<Kind, { title: string; subtitle: string; noun: string; entity: keyof typeof ENTITY; about: string; url: string; fn: (d: AttackDomain) => Promise<{ items: AttackEntityRow[] }>; key: (d: AttackDomain) => string[] }> = {
  groups: {
    title: 'Groups', noun: 'groups', entity: 'group', url: 'https://attack.mitre.org/groups/',
    subtitle: 'Known threat groups and the techniques and software they have been observed using.',
    about: 'Threat groups are sets of related intrusion activity tracked under a common name, often with several vendor aliases.',
    fn: (d) => api.attackGroups(d), key: (d) => ['attack-groups-list', d],
  },
  software: {
    title: 'Software', noun: 'software entries', entity: 'software', url: 'https://attack.mitre.org/software/',
    subtitle: 'Malware and legitimate tools adversaries use, and the techniques each implements.',
    about: 'Software covers custom or commercial malware and dual-use tools (built-in OS utilities, admin and pentest tools) used during intrusions.',
    fn: (d) => api.attackSoftwareList(d), key: (d) => ['attack-software-list', d],
  },
  mitigations: {
    title: 'Mitigations', noun: 'mitigations', entity: 'mitigation', url: 'https://attack.mitre.org/mitigations/',
    subtitle: 'Security concepts and classes of technology that prevent a technique from succeeding.',
    about: 'Mitigations are preventive controls; detection lives with the techniques themselves. Each lists the techniques it counters.',
    fn: (d) => api.attackMitigations(d), key: (d) => ['attack-list', d, 'mitigations'],
  },
  campaigns: {
    title: 'Campaigns', noun: 'campaigns', entity: 'campaign', url: 'https://attack.mitre.org/campaigns/',
    subtitle: 'Intrusion activity over a defined period with common targets and objectives.',
    about: 'Campaigns group activity conducted over a specific time window, linked to the groups, software and techniques involved.',
    fn: (d) => api.attackCampaigns(d), key: (d) => ['attack-list', d, 'campaigns'],
  },
}

type Sort = '' | 'name' | 'techniques' | 'recent'

export function AttackListPage({ kind }: { kind: Kind }) {
  // Remount per kind so filters and paging never leak between tabs.
  const { domain } = useAttackDomain()
  return <ListBody key={`${domain}-${kind}`} kind={kind} />
}

function ListBody({ kind }: { kind: Kind }) {
  const { base, domain } = useAttackDomain()
  const meta = META[kind]
  const list = useQuery({ queryKey: meta.key(domain), queryFn: () => meta.fn(domain) })
  const groups = useQuery({ queryKey: ['attack-groups-list', domain], queryFn: () => api.attackGroups(domain), enabled: kind === 'campaigns' })
  const groupName = useMemo(() => new Map((groups.data?.items ?? []).map((g) => [g.id, g.name])), [groups.data])

  const [q, setQ] = useState('')
  const [type, setType] = useState('')
  const [platform, setPlatform] = useState('')
  const [sort, setSort] = useState<Sort>('')

  const items = list.data?.items ?? []
  const platforms = useMemo(() => [...new Set(items.flatMap((i) => i.platforms ?? []))].sort(), [items])

  const rows = useMemo(() => {
    const s = q.trim().toLowerCase()
    const out = items.filter((i) => (!s || i.id.toLowerCase().includes(s) || i.name.toLowerCase().includes(s) || (i.aliases ?? []).some((a) => a.toLowerCase().includes(s)))
      && (!type || i.type === type)
      && (!platform || (i.platforms ?? []).includes(platform)))
    const by = sort || (kind === 'campaigns' ? 'recent' : '')
    if (by === 'name') out.sort((a, b) => a.name.localeCompare(b.name))
    if (by === 'techniques') out.sort((a, b) => b.technique_count - a.technique_count)
    if (by === 'recent') out.sort((a, b) => (b.last_seen ?? '').localeCompare(a.last_seen ?? ''))
    return out
  }, [items, q, type, platform, sort, kind])

  const p = usePaged(rows, 25)
  const { icon, tone } = ENTITY[meta.entity]

  const extraStat: ReactNode = kind === 'software'
    ? <StatCard icon={Biohazard} tone="red" value={items.filter((i) => i.type === 'malware').length} label={`Malware · ${items.filter((i) => i.type === 'tool').length} tools`} />
    : kind === 'mitigations'
      ? <StatCard icon={Link2} tone="sky" value={items.filter((i) => i.technique_count > 0).length} label="Mapped to techniques" />
      : null

  const sortOptions = [
    { value: 'name', label: 'Name (A–Z)' },
    { value: 'techniques', label: 'Most techniques' },
    ...(kind === 'campaigns' ? [{ value: 'recent', label: 'Most recent' }] : []),
  ]

  return (
    <AttackShell title={`MITRE ATT&CK — ${meta.title}`} subtitle={meta.subtitle} url={meta.url} crumbs={[{ label: meta.title }]}>
      <Toolbar query={q} onQuery={(v) => { setQ(v); p.setPage(1) }} placeholder={kind === 'groups' ? 'Search by group name, ID or alias…' : `Search ${meta.title.toLowerCase()} by name or ID…`} onClear={() => { setQ(''); setType(''); setPlatform(''); setSort('') }} canClear={!!q || !!type || !!platform || !!sort}>
        {kind === 'software' && <FilterSelect label="Type" value={type} onChange={(v) => { setType(v); p.setPage(1) }} options={[{ value: 'malware', label: 'Malware' }, { value: 'tool', label: 'Tool' }]} />}
        {kind === 'software' && <FilterSelect label="Platform" value={platform} onChange={(v) => { setPlatform(v); p.setPage(1) }} options={platforms.map((x) => ({ value: x, label: x }))} />}
        <FilterSelect label="Sort" value={sort} onChange={(v) => setSort(v as Sort)} options={sortOptions} />
      </Toolbar>

      <div className={`grid gap-3 ${extraStat ? 'sm:grid-cols-2' : 'lg:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]'}`}>
        <StatCard icon={icon} tone={tone} value={list.data ? items.length.toLocaleString() : '—'} label={`Total ${meta.noun}`} />
        {extraStat}
        <AboutCard beside={!extraStat} title={`About MITRE ATT&CK ${meta.title}`} href={meta.url}>{meta.about}</AboutCard>
      </div>

      <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
        {list.isPending ? <div className="p-5"><Loading /></div> : list.isError ? <div className="p-5"><ErrorPanel error={list.error} /></div> : rows.length === 0 ? (
          <Empty>{items.length ? 'No matches.' : 'Not ingested yet.'}</Empty>
        ) : kind === 'groups' ? (
          <Table columns={[{ label: 'Group ID' }, { label: 'Group name' }, { label: 'Aliases', className: 'hidden md:table-cell' }, { label: 'Description', className: 'hidden xl:table-cell' }, { label: 'Software', className: 'text-center hidden sm:table-cell' }, { label: 'Techniques', className: 'text-center' }, { label: '', className: 'hidden lg:table-cell' }]}>
            {p.slice.map((g) => {
              const aliases = (g.aliases ?? []).filter((a) => a !== g.name)
              return (
                <tr key={g.id} className={ROW}>
                  <td className={TD}><IdLink to={`${base}/groups/${g.id}`}>{g.id}</IdLink></td>
                  <td className={TD}><NameLink to={`${base}/groups/${g.id}`}>{g.name}</NameLink></td>
                  <td className={`${TD} hidden md:table-cell`}>
                    <span className="flex flex-wrap gap-1">
                      {aliases.slice(0, 2).map((a, i) => <Chip key={a} tone={i === 0 ? 'red' : 'zinc'}>{a}</Chip>)}
                      {aliases.length > 2 && <span className="text-xs text-zinc-500">+{aliases.length - 2}</span>}
                    </span>
                  </td>
                  <td className={`${TD} hidden max-w-md xl:table-cell`}><Summary text={g.summary} /></td>
                  <td className={`${TD} hidden text-center sm:table-cell`}><span className="text-zinc-300 tabular-nums">{g.software?.length ?? 0}</span></td>
                  <td className={`${TD} text-center`}><CountBadge n={g.technique_count} /></td>
                  <td className={`${TD} hidden text-right lg:table-cell`}><ViewDetails to={`${base}/groups/${g.id}`} /></td>
                </tr>
              )
            })}
          </Table>
        ) : kind === 'software' ? (
          <Table columns={[{ label: 'Software ID' }, { label: 'Name' }, { label: 'Type' }, { label: 'Platforms', className: 'hidden md:table-cell' }, { label: 'Groups', className: 'text-center hidden sm:table-cell' }, { label: 'Techniques', className: 'text-center' }, { label: 'Description', className: 'hidden xl:table-cell' }, { label: '', className: 'hidden lg:table-cell' }]}>
            {p.slice.map((s) => (
              <tr key={s.id} className={ROW}>
                <td className={TD}><IdLink to={`${base}/software/${s.id}`}>{s.id}</IdLink></td>
                <td className={TD}><NameLink to={`${base}/software/${s.id}`}>{s.name}</NameLink></td>
                <td className={TD}><SoftwareType type={s.type} /></td>
                <td className={`${TD} hidden md:table-cell`}><PlatformIcons platforms={s.platforms} /></td>
                <td className={`${TD} hidden text-center sm:table-cell`}><span className="text-zinc-300 tabular-nums">{s.groups?.length ?? 0}</span></td>
                <td className={`${TD} text-center`}><CountBadge n={s.technique_count} /></td>
                <td className={`${TD} hidden max-w-sm xl:table-cell`}><Summary text={s.summary} /></td>
                <td className={`${TD} hidden text-right lg:table-cell`}><ViewDetails to={`${base}/software/${s.id}`} /></td>
              </tr>
            ))}
          </Table>
        ) : kind === 'mitigations' ? (
          <Table columns={[{ label: 'Mitigation ID' }, { label: 'Mitigation name' }, { label: 'Description', className: 'hidden md:table-cell' }, { label: 'Techniques', className: 'text-center' }, { label: '', className: 'hidden lg:table-cell' }]}>
            {p.slice.map((m) => (
              <tr key={m.id} className={ROW}>
                <td className={TD}><IdLink to={`${base}/mitigations/${m.id}`}>{m.id}</IdLink></td>
                <td className={TD}><NameLink to={`${base}/mitigations/${m.id}`}>{m.name}</NameLink></td>
                <td className={`${TD} hidden max-w-xl md:table-cell`}><Summary text={m.summary} /></td>
                <td className={`${TD} text-center`}><CountBadge n={m.technique_count} suffix="techniques" /></td>
                <td className={`${TD} hidden text-right lg:table-cell`}><ViewDetails to={`${base}/mitigations/${m.id}`} /></td>
              </tr>
            ))}
          </Table>
        ) : (
          <Table columns={[{ label: 'Campaign ID' }, { label: 'Campaign name' }, { label: 'Associated groups', className: 'hidden md:table-cell' }, { label: 'First seen', className: 'hidden sm:table-cell' }, { label: 'Last seen' }, { label: 'Techniques', className: 'text-center' }, { label: 'Description', className: 'hidden 2xl:table-cell' }, { label: '', className: 'hidden lg:table-cell' }]}>
            {p.slice.map((c) => (
              <tr key={c.id} className={ROW}>
                <td className={TD}><IdLink to={`${base}/campaigns/${c.id}`}>{c.id}</IdLink></td>
                <td className={TD}><NameLink to={`${base}/campaigns/${c.id}`}>{c.name}</NameLink></td>
                <td className={`${TD} hidden md:table-cell`}>
                  {(c.groups ?? []).length === 0 ? <span className="text-zinc-600">Unattributed</span> : (
                    <span className="flex items-center gap-1">
                      <Chip tone="violet" to={`${base}/groups/${c.groups![0]}`}>{groupName.get(c.groups![0]) ?? c.groups![0]}</Chip>
                      {c.groups!.length > 1 && <Chip tone="zinc">+{c.groups!.length - 1}</Chip>}
                    </span>
                  )}
                </td>
                <td className={`${TD} hidden whitespace-nowrap text-zinc-300 tabular-nums sm:table-cell`}>{fmtDate(c.first_seen) || '—'}</td>
                <td className={`${TD} whitespace-nowrap text-zinc-300 tabular-nums`}>{fmtDate(c.last_seen) || '—'}</td>
                <td className={`${TD} text-center`}><CountBadge n={c.technique_count} /></td>
                <td className={`${TD} hidden max-w-sm 2xl:table-cell`}><Summary text={c.summary} /></td>
                <td className={`${TD} hidden text-right lg:table-cell`}><ViewDetails to={`${base}/campaigns/${c.id}`} /></td>
              </tr>
            ))}
          </Table>
        )}
        <Pager {...p} noun={meta.noun} />
      </section>
    </AttackShell>
  )
}

function NameLink({ to, children }: { to: string; children: ReactNode }) {
  return <Link to={to} className="font-medium whitespace-nowrap text-zinc-100 hover:text-sky-200">{children}</Link>
}

function Summary({ text }: { text?: string }) {
  return <span className="line-clamp-2 text-zinc-400">{cleanText(text)}</span>
}

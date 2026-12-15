import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { AlertTriangle, Building2, Flame, Package, ShieldAlert } from 'lucide-react'
import { useDeferredValue } from 'react'
import { Link, useSearchParams } from 'react-router'
import { api } from '../api/client'
import type { ProductSummary, VendorSummary } from '../api/types'
import { AboutCard, Empty, ErrorPanel, Loading, ROW, StatCard, TD, Table, Toolbar, ViewDetails } from '../components/AttackKit'
import { CveShell } from '../components/KbShells'
import { SeverityBar } from '../components/ui'
import { fmtDate, fmtNumber, productPath, vendorPath } from '../lib/format'
import { useOrigin } from '../lib/origin'

// VendorsPage lists the vendors (/cves/vendors) or products (/cves/products)
// CVEs affect, ranked by CVE count; `?q=` filters by name.
export function VendorsPage({ tab }: { tab: 'vendors' | 'products' }) {
  const [params, setParams] = useSearchParams()
  useOrigin(tab === 'vendors' ? 'Vendors' : 'Products')
  const q = params.get('q') ?? ''
  const deferred = useDeferredValue(q.trim().toLowerCase())
  const setQ = (v: string) => setParams(v ? { q: v } : {}, { replace: true })

  const vendors = useQuery({ queryKey: ['vendors', deferred], queryFn: () => api.listVendors(deferred, 100), placeholderData: keepPreviousData, enabled: tab === 'vendors' })
  const products = useQuery({ queryKey: ['products', deferred], queryFn: () => api.listProducts(deferred, 100), placeholderData: keepPreviousData, enabled: tab === 'products' })
  const list = tab === 'vendors' ? vendors : products
  const items: (VendorSummary | ProductSummary)[] = list.data?.items ?? []
  const sum = (k: 'cves' | 'critical' | 'kev') => items.reduce((n, i) => n + i[k], 0)
  const noun = tab === 'vendors' ? 'vendors' : 'products'

  return (
    <CveShell
      title={tab === 'vendors' ? 'Vendors' : 'Products'}
      subtitle={tab === 'vendors' ? 'Who ships the most vulnerabilities, and how severe they are.' : 'The products CVEs affect, ranked by how many and how severe.'}
      crumbs={[{ label: tab === 'vendors' ? 'Vendors' : 'Products' }]}
    >
      <Toolbar query={q} onQuery={setQ} placeholder={tab === 'vendors' ? 'Search vendors, e.g. fortinet, microsoft…' : 'Search products, e.g. log4j, exchange server…'} onClear={() => setQ('')} canClear={!!q} />

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-[1fr_1fr_1fr_2fr]">
        <StatCard icon={tab === 'vendors' ? Building2 : Package} tone="amber" value={list.data ? fmtNumber(items.length) : '—'} label={q ? `Matching ${noun}` : `Top ${noun} shown`} />
        <StatCard icon={ShieldAlert} tone="orange" value={list.data ? fmtNumber(sum('cves')) : '—'} label="CVEs across these" />
        <StatCard icon={AlertTriangle} tone="red" value={list.data ? fmtNumber(sum('kev')) : '—'} label="Known exploited (KEV)" />
        <AboutCard title="One name per vendor">Spellings from CVE records and NVD CPEs are merged, so “Oracle Corporation” and “oracle” count as one vendor.</AboutCard>
      </div>

      <section className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/40">
        <div className="flex items-center gap-2.5 border-b border-zinc-800/70 px-5 py-3.5">
          <Flame className="h-[18px] w-[18px] text-amber-400" />
          <h2 className="text-[15px] font-semibold text-zinc-100">{q ? `${tab === 'vendors' ? 'Vendors' : 'Products'} matching “${q}”` : `Top 100 ${noun} by CVE count`}</h2>
        </div>
        {list.isPending ? <div className="p-5"><Loading /></div> : list.isError ? <div className="p-5"><ErrorPanel error={list.error} /></div> : items.length === 0 ? <Empty>No {noun} match.</Empty> : (
          <div className={list.isPlaceholderData ? 'opacity-60' : ''}>
            {tab === 'vendors' ? <VendorTable items={items as VendorSummary[]} /> : <ProductTable items={items as ProductSummary[]} showVendor />}
          </div>
        )}
      </section>
    </CveShell>
  )
}

function Rank({ n }: { n: number }) {
  return <span className="font-mono text-xs text-zinc-500 tabular-nums">{n}</span>
}

function Kev({ n }: { n: number }) {
  return n > 0 ? <span className="inline-flex rounded-full bg-red-500/10 px-2 py-0.5 text-xs font-semibold text-red-300 tabular-nums ring-1 ring-red-500/25">{fmtNumber(n)}</span> : <span className="text-zinc-600">—</span>
}

function VendorTable({ items }: { items: VendorSummary[] }) {
  return (
    <Table columns={[{ label: '#', className: 'w-10' }, { label: 'Vendor' }, { label: 'CVEs', className: 'text-right' }, { label: 'Severity mix', className: 'hidden md:table-cell w-56' }, { label: 'Critical', className: 'text-right hidden sm:table-cell' }, { label: 'KEV', className: 'text-center' }, { label: 'Products', className: 'text-right hidden lg:table-cell' }, { label: 'Latest CVE', className: 'hidden xl:table-cell' }, { label: '', className: 'hidden lg:table-cell' }]}>
      {items.map((v, i) => (
        <tr key={v.vendor} className={ROW}>
          <td className={TD}><Rank n={i + 1} /></td>
          <td className={TD}><Link to={vendorPath(v.vendor)} className="font-medium text-zinc-100 hover:text-amber-200">{v.label}</Link></td>
          <td className={`${TD} text-right font-semibold text-zinc-200 tabular-nums`}>{fmtNumber(v.cves)}</td>
          <td className={`${TD} hidden md:table-cell`}><SeverityBar counts={v} /></td>
          <td className={`${TD} hidden text-right text-zinc-300 tabular-nums sm:table-cell`}>{fmtNumber(v.critical)}</td>
          <td className={`${TD} text-center`}><Kev n={v.kev} /></td>
          <td className={`${TD} hidden text-right text-zinc-300 tabular-nums lg:table-cell`}>{fmtNumber(v.products)}</td>
          <td className={`${TD} hidden whitespace-nowrap text-zinc-500 tabular-nums xl:table-cell`}>{fmtDate(v.latest_published)}</td>
          <td className={`${TD} hidden text-right lg:table-cell`}><ViewDetails to={vendorPath(v.vendor)} /></td>
        </tr>
      ))}
    </Table>
  )
}

export function ProductTable({ items, showVendor = false }: { items: ProductSummary[]; showVendor?: boolean }) {
  return (
    <Table columns={[{ label: '#', className: 'w-10' }, { label: 'Product' }, ...(showVendor ? [{ label: 'Vendor', className: 'hidden sm:table-cell' }] : []), { label: 'CVEs', className: 'text-right' }, { label: 'Severity mix', className: 'hidden md:table-cell w-56' }, { label: 'Critical', className: 'text-right hidden sm:table-cell' }, { label: 'KEV', className: 'text-center' }, { label: 'Latest CVE', className: 'hidden xl:table-cell' }, { label: '', className: 'hidden lg:table-cell' }]}>
      {items.map((p, i) => (
        <tr key={p.vendor + '/' + p.product} className={ROW}>
          <td className={TD}><Rank n={i + 1} /></td>
          <td className={TD}><Link to={productPath(p.vendor, p.product)} className="font-medium text-zinc-100 hover:text-amber-200">{p.label}</Link></td>
          {showVendor && <td className={`${TD} hidden sm:table-cell`}><Link to={vendorPath(p.vendor)} className="text-zinc-400 hover:text-zinc-100">{p.vendor_label}</Link></td>}
          <td className={`${TD} text-right font-semibold text-zinc-200 tabular-nums`}>{fmtNumber(p.cves)}</td>
          <td className={`${TD} hidden md:table-cell`}><SeverityBar counts={p} /></td>
          <td className={`${TD} hidden text-right text-zinc-300 tabular-nums sm:table-cell`}>{fmtNumber(p.critical)}</td>
          <td className={`${TD} text-center`}><Kev n={p.kev} /></td>
          <td className={`${TD} hidden whitespace-nowrap text-zinc-500 tabular-nums xl:table-cell`}>{fmtDate(p.latest_published)}</td>
          <td className={`${TD} hidden text-right lg:table-cell`}><ViewDetails to={productPath(p.vendor, p.product)} /></td>
        </tr>
      ))}
    </Table>
  )
}

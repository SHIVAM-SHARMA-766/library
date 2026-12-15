import { useQuery } from '@tanstack/react-query'
import { AlertTriangle, BarChart3, Building2, Flame, Gauge as GaugeIcon, Package, Search, ShieldAlert, TriangleAlert } from 'lucide-react'
import { useState } from 'react'
import type { ReactNode } from 'react'
import { Link, useParams, useSearchParams } from 'react-router'
import { api } from '../api/client'
import type { SeverityCounts } from '../api/types'
import { ActionLink, DetailHero, Empty, ErrorPanel, FactList, Loading, Panel, SideCard, StatCard } from '../components/AttackKit'
import { YearChart } from '../components/charts'
import { Gauge } from '../components/Gauge'
import { CveShell } from '../components/KbShells'
import { SeverityBar, SeverityStats } from '../components/ui'
import { fmtDate, fmtNumber, vendorPath } from '../lib/format'
import { useOrigin } from '../lib/origin'
import { explorerLink } from '../lib/query'
import { CveResults } from './CveListPage'
import { ProductTable } from './VendorsPage'

// VendorPage (/cves/vendors/:vendor) and ProductPage (.../products/:product):
// how many CVEs, how severe and how exploited, by year, with the CVE list.

export function VendorPage() {
  const { vendor = '' } = useParams()
  const query = useQuery({ queryKey: ['vendor', vendor], queryFn: () => api.getVendor(vendor) })
  const [filter, setFilter] = useState('')
  const [view, setView] = useSearchParams()
  useOrigin(query.data?.label)

  const crumbs = [{ label: 'Vendors', to: '/cves/vendors' }, { label: query.data?.label ?? vendor }]
  if (query.isPending) return <CveShell title="Vendor" crumbs={crumbs}><Loading /></CveShell>
  if (query.isError) return <CveShell title="Vendor" crumbs={crumbs}><ErrorPanel error={query.error} /></CveShell>
  const v = query.data
  const f = filter.trim().toLowerCase()
  const products = v.top_products.filter((p) => !f || p.product.includes(f) || p.label.toLowerCase().includes(f))
  const vq = `vendor:"${v.vendor}"`

  return (
    <CveShell title={v.label} subtitle={`Vulnerabilities affecting ${v.label} products.`} crumbs={crumbs}>
      <DetailHero
        icon={Building2}
        tone="amber"
        title={v.label}
        description={`${fmtNumber(v.cves)} CVEs across ${fmtNumber(v.products)} products; the latest was published ${fmtDate(v.latest_published)}.`}
        side={<RiskSide counts={v} extra={[['Products', fmtNumber(v.products)], ['Latest CVE', fmtDate(v.latest_published)]]} />}
      >
        <div className="flex flex-wrap gap-2">
          <ActionLink to={explorerLink(vq)}>All CVEs in explorer</ActionLink>
          <ActionLink to={explorerLink(`${vq} is:kev`, 'kev_added')}>Known exploited</ActionLink>
        </div>
      </DetailHero>

      <SeverityStrip counts={v} q={vq} />

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
        <Panel title="Published CVEs per year" icon={BarChart3}><YearChart years={v.years} /></Panel>
        <Panel
          title={v.products > v.top_products.length ? `Top ${v.top_products.length} of ${fmtNumber(v.products)} products` : `Products (${v.products})`}
          icon={Package}
          flush
          action={
            <div className="relative">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
              <input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter products…"
                className="w-44 rounded-lg border border-zinc-800 bg-zinc-950 py-1.5 pr-2 pl-8 text-sm placeholder:text-zinc-500 focus:border-amber-400/40 focus:outline-none" />
            </div>
          }
        >
          <div className="max-h-[26rem] overflow-y-auto">
            {products.length === 0 ? <Empty>No products match.</Empty> : <ProductTable items={products} />}
          </div>
        </Panel>
      </div>

      <CveResults filters={new URLSearchParams({ vendor: v.vendor })} view={view} onView={setView} title={`CVEs affecting ${v.label}`} />
    </CveShell>
  )
}

export function ProductPage() {
  const { vendor = '', product = '' } = useParams()
  const query = useQuery({ queryKey: ['product', vendor, product], queryFn: () => api.getProduct(vendor, product) })
  const [view, setView] = useSearchParams()
  useOrigin(query.data?.label)

  const crumbs = [{ label: 'Vendors', to: '/cves/vendors' }, { label: query.data?.vendor_label ?? vendor, to: vendorPath(vendor) }, { label: query.data?.label ?? product }]
  if (query.isPending) return <CveShell title="Product" crumbs={crumbs}><Loading /></CveShell>
  if (query.isError) return <CveShell title="Product" crumbs={crumbs}><ErrorPanel error={query.error} /></CveShell>
  const p = query.data
  const pq = `vendor:"${p.vendor}" product:"${p.product}"`

  return (
    <CveShell title={p.label} subtitle={`Vulnerabilities affecting ${p.vendor_label} ${p.label}.`} crumbs={crumbs}>
      <DetailHero
        icon={Package}
        tone="amber"
        title={p.label}
        description={`${fmtNumber(p.cves)} CVEs; the latest was published ${fmtDate(p.latest_published)}.`}
        side={<RiskSide counts={p} extra={[['Vendor', <Link key="v" to={vendorPath(p.vendor)} className="text-amber-300 hover:text-amber-200">{p.vendor_label}</Link>], ['Latest CVE', fmtDate(p.latest_published)]]} />}
      >
        <div className="flex flex-wrap gap-2">
          <ActionLink to={explorerLink(pq)}>Open in explorer</ActionLink>
          <ActionLink to={explorerLink(`${pq} is:kev`, 'kev_added')}>Known exploited</ActionLink>
        </div>
      </DetailHero>

      <SeverityStrip counts={p} q={pq} />

      <Panel title="Published CVEs per year" icon={BarChart3}><YearChart years={p.years} /></Panel>

      <CveResults filters={new URLSearchParams({ vendor: p.vendor, product: p.product })} view={view} onView={setView} title={`CVEs affecting ${p.label}`} />
    </CveShell>
  )
}

type Counts = SeverityCounts & { cves: number }

// RiskSide: the share of CVEs that are critical or high, as a gauge.
function RiskSide({ counts, extra }: { counts: Counts; extra: [string, ReactNode][] }) {
  const pct = counts.cves ? Math.round(((counts.critical + counts.high) / counts.cves) * 100) : 0
  const color = pct >= 40 ? '#f87171' : pct >= 20 ? '#fb923c' : '#fbbf24'
  const risk = pct >= 40 ? 'High-severity heavy' : pct >= 20 ? 'Elevated' : 'Mostly lower severity'
  return (
    <SideCard icon={GaugeIcon} title="Severity profile">
      <div className="flex items-center gap-4">
        <Gauge value={pct} max={100} display={`${pct}%`} caption="crit + high" color={color} risk={risk} />
        <FactList rows={extra} />
      </div>
    </SideCard>
  )
}

function SeverityStrip({ counts, q }: { counts: Counts; q: string }) {
  return (
    <>
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatCard icon={ShieldAlert} tone="amber" value={fmtNumber(counts.cves)} label="CVEs" to={explorerLink(q)} />
        <StatCard icon={Flame} tone="red" value={fmtNumber(counts.critical)} label="Critical" to={explorerLink(`${q} severity:critical`)} />
        <StatCard icon={TriangleAlert} tone="orange" value={fmtNumber(counts.high)} label="High" to={explorerLink(`${q} severity:high`)} />
        <StatCard icon={AlertTriangle} tone="rose" value={fmtNumber(counts.kev)} label="Known exploited (KEV)" to={explorerLink(`${q} is:kev`, 'kev_added')} />
      </div>
      <section className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-5">
        <SeverityStats counts={counts} />
        <SeverityBar counts={counts} className="mt-4 h-2.5" />
      </section>
    </>
  )
}

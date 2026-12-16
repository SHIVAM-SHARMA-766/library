import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { lazy, StrictMode, Suspense, type ReactNode } from 'react'
import { createRoot } from 'react-dom/client'
import { createBrowserRouter, RouterProvider, Navigate, useLocation, useParams } from 'react-router'
import { LoginModal, RequireLogin } from './components/LoginModal'
import { Layout } from './components/Layout'
import { AuthProvider } from './lib/auth'
import { ErrorBox, Spinner } from './components/ui'
import './index.css'
import { CveListPage } from './pages/CveListPage'

// Pages with charts pull in Recharts; load them on first visit so the list
// view stays small.
const CveDetailPage = lazy(() => import('./pages/CveDetailPage').then((m) => ({ default: m.CveDetailPage })))
const VendorPage = lazy(() => import('./pages/VendorPage').then((m) => ({ default: m.VendorPage })))
const ProductPage = lazy(() => import('./pages/VendorPage').then((m) => ({ default: m.ProductPage })))
const VendorsPage = lazy(() => import('./pages/VendorsPage').then((m) => ({ default: m.VendorsPage })))
const DashboardPage = lazy(() => import('./pages/DashboardPage').then((m) => ({ default: m.DashboardPage })))
const NewsPage = lazy(() => import('./pages/NewsPage').then((m) => ({ default: m.NewsPage })))
const ScanPage = lazy(() => import('./pages/ScanPage').then((m) => ({ default: m.ScanPage })))
const IPScanPage = lazy(() => import('./pages/IPScanPage').then((m) => ({ default: m.IPScanPage })))
const LicencesPage = lazy(() => import('./pages/LicencesPage').then((m) => ({ default: m.LicencesPage })))
const SyncPage = lazy(() => import('./pages/SyncPage').then((m) => ({ default: m.SyncPage })))
const UsersPage = lazy(() => import('./pages/UsersPage').then((m) => ({ default: m.UsersPage })))
const ThreatsPage = lazy(() => import('./pages/ThreatsPage').then((m) => ({ default: m.ThreatsPage })))
const ToolDashboardPage = lazy(() => import('./pages/ToolDashboardPage').then((m) => ({ default: m.ToolDashboardPage })))
const ArticlePage = lazy(() => import('./pages/ArticlePage').then((m) => ({ default: m.ArticlePage })))
const ThreatTypePage = lazy(() => import('./pages/ThreatTypePage').then((m) => ({ default: m.ThreatTypePage })))
const ThreatDetailPage = lazy(() => import('./pages/ThreatDetailPage').then((m) => ({ default: m.ThreatDetailPage })))
const AdvisoriesPage = lazy(() => import('./pages/AdvisoriesPage').then((m) => ({ default: m.AdvisoriesPage })))
const OwaspPage = lazy(() => import('./pages/OwaspPage').then((m) => ({ default: m.OwaspPage })))
const OwaspDetailPage = lazy(() => import('./pages/OwaspDetailPage').then((m) => ({ default: m.OwaspDetailPage })))
const OwaspTop10Page = lazy(() => import('./pages/OwaspTop10Page').then((m) => ({ default: m.OwaspTop10Page })))
const CwePage = lazy(() => import('./pages/CwePage').then((m) => ({ default: m.CwePage })))
const CweDetailPage = lazy(() => import('./pages/CweDetailPage').then((m) => ({ default: m.CweDetailPage })))
const CapecPage = lazy(() => import('./pages/CapecPage').then((m) => ({ default: m.CapecPage })))
const CapecDetailPage = lazy(() => import('./pages/CapecDetailPage').then((m) => ({ default: m.CapecDetailPage })))
const CweListPage = lazy(() => import('./pages/CweListPage').then((m) => ({ default: m.CweListPage })))
const CapecListPage = lazy(() => import('./pages/CapecListPage').then((m) => ({ default: m.CapecListPage })))
const AsvsPage = lazy(() => import('./pages/AsvsPage').then((m) => ({ default: m.AsvsPage })))
const SbomPage = lazy(() => import('./pages/SbomPage').then((m) => ({ default: m.SbomPage })))
const SbomDetailPage = lazy(() => import('./pages/SbomDetailPage').then((m) => ({ default: m.SbomDetailPage })))
const D3fendPage = lazy(() => import('./pages/D3fendPage').then((m) => ({ default: m.D3fendPage })))
const CompliancePage = lazy(() => import('./pages/CompliancePage').then((m) => ({ default: m.CompliancePage })))
const KnowledgeBasePage = lazy(() => import('./pages/KnowledgeBasePage').then((m) => ({ default: m.KnowledgeBasePage })))
const OpenCrePage = lazy(() => import('./pages/OpenCrePage').then((m) => ({ default: m.OpenCrePage })))
const CsfPage = lazy(() => import('./pages/CsfPage').then((m) => ({ default: m.CsfPage })))
const FrameworksPage = lazy(() => import('./pages/FrameworksPages').then((m) => ({ default: m.FrameworksPage })))
const FrameworkPage = lazy(() => import('./pages/FrameworksPages').then((m) => ({ default: m.FrameworkPage })))
const FrameworkControlPage = lazy(() => import('./pages/FrameworksPages').then((m) => ({ default: m.FrameworkControlPage })))
const CarPage = lazy(() => import('./pages/CarPage').then((m) => ({ default: m.CarPage })))
const CarListPage = lazy(() => import('./pages/CarListPage').then((m) => ({ default: m.CarListPage })))
const CarDetailPage = lazy(() => import('./pages/CarDetailPage').then((m) => ({ default: m.CarDetailPage })))
const D3fendListPage = lazy(() => import('./pages/D3fendListPage').then((m) => ({ default: m.D3fendListPage })))
const MasvsPage = lazy(() => import('./pages/MasvsPage').then((m) => ({ default: m.MasvsPage })))
const WstgPage = lazy(() => import('./pages/WstgPage').then((m) => ({ default: m.WstgPage })))
const D3fendDetailPage = lazy(() => import('./pages/D3fendDetailPage').then((m) => ({ default: m.D3fendDetailPage })))
const AttackPage = lazy(() => import('./pages/AttackPage').then((m) => ({ default: m.AttackPage })))
const AttackTechniquePage = lazy(() => import('./pages/AttackTechniquePage').then((m) => ({ default: m.AttackTechniquePage })))
const AttackTacticPage = lazy(() => import('./pages/AttackTacticPage').then((m) => ({ default: m.AttackTacticPage })))
const AttackListPage = lazy(() => import('./pages/AttackListPage').then((m) => ({ default: m.AttackListPage })))
const AttackGroupPage = lazy(() => import('./pages/AttackGroupPage').then((m) => ({ default: m.AttackGroupPage })))
const AttackSoftwarePage = lazy(() => import('./pages/AttackSoftwarePage').then((m) => ({ default: m.AttackSoftwarePage })))
const AttackMitigationPage = lazy(() => import('./pages/AttackMitigationPage').then((m) => ({ default: m.AttackMitigationPage })))
const AttackCampaignPage = lazy(() => import('./pages/AttackCampaignPage').then((m) => ({ default: m.AttackCampaignPage })))
const AttackDataSourcesPage = lazy(() => import('./pages/AttackDataSourcesPage').then((m) => ({ default: m.AttackDataSourcesPage })))
const AttackDataSourcePage = lazy(() => import('./pages/AttackDataSourcesPage').then((m) => ({ default: m.AttackDataSourcePage })))
const AttackTacticsPage = lazy(() => import('./pages/AttackTacticsPage').then((m) => ({ default: m.AttackTacticsPage })))
const AttackTechniquesPage = lazy(() => import('./pages/AttackTechniquesPage').then((m) => ({ default: m.AttackTechniquesPage })))


const page = (el: ReactNode) => <Suspense fallback={<Spinner />}>{el}</Suspense>
// A page for signed-in users.
const priv = (el: ReactNode) => <RequireLogin>{page(el)}</RequireLogin>

// The ATT&CK explorer serves three matrices from one set of pages; each page
// reads its domain from the route prefix.
// Vendors and products moved into the CVE explorer.
function LegacyVendors() {
  const { pathname, search } = useLocation()
  if (pathname === '/vendors') return <Navigate to={new URLSearchParams(search).get('tab') === 'products' ? '/cves/products' : '/cves/vendors'} replace />
  return <Navigate to={`/cves${pathname}`} replace />
}

// The ATT&CK-mapped 800-53 pages became part of the full 800-53 framework.
function Legacy80053() {
  const { id } = useParams()
  const { search } = useLocation()
  const params = new URLSearchParams(search)
  const q = params.get('q')
  const qs = new URLSearchParams({ ...(q ? { q } : {}), ...(params.get('family') ? { family: params.get('family')! } : {}) }).toString()
  return <Navigate to={`/compliance/frameworks/nist-800-53${id ? `/${encodeURIComponent(id)}` : ''}${qs ? `?${qs}` : ''}`} replace />
}


const attackRoutes = ['attack', 'attack/ics', 'attack/mobile'].flatMap((b) => [
  { path: b, element: page(<AttackPage />) },
  { path: `${b}/tactics`, element: page(<AttackTacticsPage />) },
  { path: `${b}/tactics/:id`, element: page(<AttackTacticPage />) },
  { path: `${b}/techniques`, element: page(<AttackTechniquesPage />) },
  { path: `${b}/techniques/:id`, element: page(<AttackTechniquePage />) },
  { path: `${b}/groups`, element: page(<AttackListPage kind="groups" />) },
  { path: `${b}/groups/:id`, element: page(<AttackGroupPage />) },
  { path: `${b}/software`, element: page(<AttackListPage kind="software" />) },
  { path: `${b}/software/:id`, element: page(<AttackSoftwarePage />) },
  { path: `${b}/mitigations`, element: page(<AttackListPage kind="mitigations" />) },
  { path: `${b}/mitigations/:id`, element: page(<AttackMitigationPage />) },
  { path: `${b}/campaigns`, element: page(<AttackListPage kind="campaigns" />) },
  { path: `${b}/campaigns/:id`, element: page(<AttackCampaignPage />) },
  { path: `${b}/datasources`, element: page(<AttackDataSourcesPage />) },
  { path: `${b}/datasources/:id`, element: page(<AttackDataSourcePage />) },
])

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 60_000,
      retry: (failures, error) => failures < 2 && !('status' in error && (error.status === 400 || error.status === 401 || error.status === 404)),
      refetchOnWindowFocus: false,
    },
  },
})

const router = createBrowserRouter([
  {
    element: <Layout />,
    children: [
      { index: true, element: page(<DashboardPage />) },
      { path: 'dashboard', element: page(<ToolDashboardPage />) },
      { path: 'cves', element: <CveListPage /> },
      { path: 'cves/:id', element: page(<CveDetailPage />) },
      { path: 'cves/vendors', element: page(<VendorsPage tab="vendors" />) },
      { path: 'cves/products', element: page(<VendorsPage tab="products" />) },
      { path: 'cves/sources', element: <Navigate to="/sync?section=cve" replace /> },
      { path: 'cves/vendors/:vendor', element: page(<VendorPage />) },
      { path: 'cves/vendors/:vendor/products/:product', element: page(<ProductPage />) },
      { path: 'vendors', element: <LegacyVendors /> },
      { path: 'vendors/:vendor', element: <LegacyVendors /> },
      { path: 'vendors/:vendor/products/:product', element: <LegacyVendors /> },
      { path: 'news', element: page(<NewsPage />) },
      { path: 'news/sources', element: <Navigate to="/sync?section=news" replace /> },
      { path: 'news/:id', element: page(<ArticlePage />) },
      { path: 'threats', element: page(<ThreatsPage />) },
      ...(['ip', 'domain', 'url', 'hash'] as const).map((t) => ({ path: `threats/${t}`, element: page(<ThreatTypePage type={t} />) })),
      { path: 'threats/sources', element: <Navigate to="/sync?section=threat" replace /> },
      { path: 'threats/:id', element: page(<ThreatDetailPage />) },
      { path: 'advisories', element: page(<AdvisoriesPage />) },
      { path: 'advisories/sources', element: <Navigate to="/sync?section=news" replace /> },
      { path: 'advisories/:id', element: page(<ArticlePage />) },
      { path: 'kb', element: page(<KnowledgeBasePage />) },
      { path: 'kb/sources', element: <Navigate to="/sync?section=library" replace /> },
      { path: 'owasp', element: page(<OwaspPage />) },
      { path: 'owasp/top10', element: page(<OwaspTop10Page />) },
      { path: 'owasp/asvs', element: page(<AsvsPage />) },
      { path: 'owasp/masvs', element: page(<MasvsPage />) },
      { path: 'owasp/wstg', element: page(<WstgPage />) },
      { path: 'owasp/:list/:slug', element: page(<OwaspDetailPage />) },
      { path: 'cwe', element: page(<CwePage />) },
      { path: 'cwe/weaknesses', element: page(<CweListPage />) },
      { path: 'cwe/:id', element: page(<CweDetailPage />) },
      { path: 'capec', element: page(<CapecPage />) },
      { path: 'capec/patterns', element: page(<CapecListPage />) },
      { path: 'capec/:id', element: page(<CapecDetailPage />) },
      { path: 'asvs', element: <Navigate to="/owasp/asvs" replace /> },
      { path: 'd3fend', element: page(<D3fendPage />) },
      { path: 'compliance', element: page(<CompliancePage />) },
      { path: 'compliance/sources', element: <Navigate to="/sync?section=standards" replace /> },
      { path: 'compliance/frameworks', element: page(<FrameworksPage />) },
      { path: 'compliance/frameworks/:fw', element: page(<FrameworkPage />) },
      { path: 'compliance/frameworks/:fw/:id', element: page(<FrameworkControlPage />) },
      { path: 'compliance/800-53', element: <Legacy80053 /> },
      { path: 'compliance/800-53/:id', element: <Legacy80053 /> },
      { path: 'compliance/csf', element: page(<CsfPage />) },
      { path: 'compliance/opencre', element: page(<OpenCrePage />) },
      { path: 'opencre', element: <Navigate to="/compliance/opencre" replace /> },
      { path: 'csf', element: <Navigate to="/compliance/csf" replace /> },
      { path: 'car', element: page(<CarPage />) },
      { path: 'car/analytics', element: page(<CarListPage />) },
      { path: 'car/:id', element: page(<CarDetailPage />) },
      { path: 'masvs', element: <Navigate to="/owasp/masvs" replace /> },
      { path: 'wstg', element: <Navigate to="/owasp/wstg" replace /> },
      { path: 'd3fend/techniques', element: page(<D3fendListPage />) },
      { path: 'd3fend/:id', element: page(<D3fendDetailPage />) },
      ...attackRoutes,
      { path: 'scan', element: priv(<ScanPage />) },
      { path: 'ipscan', element: priv(<IPScanPage />) },
      { path: 'sbom', element: priv(<SbomPage />) },
      { path: 'sbom/:id', element: priv(<SbomDetailPage />) },
      { path: 'sync', element: page(<SyncPage />) },
      { path: 'licences', element: page(<LicencesPage />) },
      { path: 'users', element: priv(<UsersPage />) },
      { path: '*', element: <ErrorBox error="Page not found." /> },
    ],
  },
])

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <RouterProvider router={router} />
        <LoginModal />
      </AuthProvider>
    </QueryClientProvider>
  </StrictMode>,
)

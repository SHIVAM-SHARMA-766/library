import type {
  AttackMapping,
  CapecPattern,
  CapecItem,
  ASVSRequirement,
  OpenCreTopic,
  CSFElement,
  FrameworkControl,
  FrameworkControlDetail,
  FrameworkMeta,
  MASVSControl,
  WSTGTest,
  CARAnalytic,
  KBStats,
  KBHit,
  ControlRef,
  ControlEntry,
  SbomSummary,
  SbomDetail,
  D3fendTechnique,
  D3fendDetail,
  CveDetail,
  CveLibrary,
  IOCPage,
  IOCStats,
  IOCDetail,
  IOCFacets,
  AdvisoryPage,
  CWEItem,
  CWEDetail,
  AttackMatrix,
  AttackTechniqueDetail,
  AttackDomain,
  AttackEntityRow,
  AttackTechniqueRow,
  AttackGroup,
  AttackSoftware,
  AttackMitigationEntity,
  AttackCampaign,
  AttackDataSource,
  CveFacets,
  CveList,
  CveReports,
  DetectionRule,
  FeedArticle,
  FeedInfo,
  Me,
  NewsPage,
  ArticleFacets,
  ArticleDetail,
  NewsQuery,
  IPScanReport,
  ScanConfig,
  ScanJob,
  ScanReport,
  ScanSummary,
  ScanTarget,
  Dashboard,
  ProductDetail,
  ProductSummary,
  RelatedGroup,
  Series,
  TrendingItem,
  SyncStatus,
  SourceHealth,
  User,
  VendorDetail,
  VendorSummary,
} from './types'

export class ApiError extends Error {
  status: number

  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

import { requireAuth } from '../lib/auth'

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json', ...(init?.headers as Record<string, string>) }
  // Send the session cookie; the SPA authenticates by account, not API key.
  const res = await fetch(path, { ...init, headers, credentials: 'include' })
  const body = await res.json().catch(() => null)
  if (res.status === 401) {
    requireAuth()
    throw new ApiError(401, body?.error ?? 'unauthorized')
  }
  if (!res.ok) {
    throw new ApiError(res.status, body?.error ?? res.statusText)
  }
  return body as T
}

const enc = encodeURIComponent

export const api = {
  dashboard: () => request<Dashboard>('/api/v1/stats/dashboard'),
  listCves: (params: URLSearchParams) => request<CveList>(`/api/v1/cves?${params}`),
  cveFacets: (params: URLSearchParams) => request<CveFacets>(`/api/v1/cves/facets?${params}`),
  getCve: (id: string) => request<CveDetail>(`/api/v1/cves/${enc(id)}`),
  getCveLibrary: (id: string) => request<CveLibrary>(`/api/v1/cves/${enc(id)}/library`),
  getCveReports: (id: string, sources: string[]) =>
    request<CveReports>(`/api/v1/cves/${enc(id)}/reports?${new URLSearchParams({ sources: sources.join(',') })}`),
  getAttack: (id: string) => request<{ mappings: AttackMapping[]; capec: CapecPattern[]; controls: ControlRef[] }>(`/api/v1/cves/${enc(id)}/attack`),
  compliance: () => request<{ items: ControlEntry[] }>('/api/v1/compliance/controls'),
  techniqueControls: (id: string) => request<{ items: ControlRef[] }>(`/api/v1/attack/techniques/${encodeURIComponent(id)}/controls`),
  techniqueD3fend: (id: string) => request<{ items: ControlRef[] }>(`/api/v1/attack/techniques/${encodeURIComponent(id)}/d3fend`),
  d3fendAttack: (id: string) => request<{ items: ControlRef[] }>(`/api/v1/d3fend/${encodeURIComponent(id)}/attack`),
  getDetection: (id: string) => request<{ rules: DetectionRule[] }>(`/api/v1/cves/${enc(id)}/detection`),
  getArticles: (id: string) => request<{ items: FeedArticle[] }>(`/api/v1/cves/${enc(id)}/articles`),
  trending: (days = 7, limit = 10) =>
    request<{ days: number; items: TrendingItem[] }>(`/api/v1/stats/trending?${new URLSearchParams({ days: String(days), limit: String(limit) })}`),
  latestAdvisories: (limit = 10) => request<{ items: FeedArticle[] }>(`/api/v1/feeds/advisories?limit=${limit}`),
  feeds: () => request<{ items: FeedInfo[] }>('/api/v1/feeds'),
  news: (q: NewsQuery) => {
    const p = new URLSearchParams()
    for (const [k, v] of Object.entries(q)) {
      if (v === undefined || v === '' || v === false) continue
      p.set(k, v === true ? '1' : String(v))
    }
    return request<NewsPage>(`/api/v1/news?${p}`)
  },
  newsFacets: (kind: string, days = 7) => request<ArticleFacets>(`/api/v1/news/facets?kind=${kind}&days=${days}`),
  article: (id: string) => request<ArticleDetail>(`/api/v1/articles/${enc(id)}`),
  scan: (target: string, opts: { fresh?: boolean } = {}) =>
    request<{ id: number }>('/api/v1/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target, ...opts }),
    }),
  scanJob: (id: number) => request<ScanJob>(`/api/v1/scan/jobs/${id}`),
  scanConfig: () => request<ScanConfig>('/api/v1/scan/config'),
  ipScan: (ip: string) => request<IPScanReport>(`/api/v1/ipscan?ip=${encodeURIComponent(ip)}`),
  recentScans: () => request<{ items: ScanSummary[] }>('/api/v1/scans'),
  hostScans: (host: string) => request<{ items: ScanSummary[] }>(`/api/v1/scans?limit=50&host=${encodeURIComponent(host)}`),
  scanTargets: (visitors: boolean) => request<{ items: ScanTarget[]; visitor_only: number }>(`/api/v1/scans/targets${visitors ? '?visitors=1' : ''}`),
  getScan: (id: number) => request<ScanReport>(`/api/v1/scans/${id}`),
  setBookmark: (url: string, bookmarked: boolean) =>
    request<{ url: string; bookmarked: boolean }>('/api/v1/news/bookmark', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url, bookmarked }),
    }),
  getRelated: (id: string) => request<{ groups: RelatedGroup[] }>(`/api/v1/cves/${enc(id)}/related`),
  series: (metric: string, from: string, to: string) =>
    request<Series>(`/api/v1/stats/series?${new URLSearchParams({ metric, from, to })}`),
  listVendors: (q: string, pageSize = 50) =>
    request<{ items: VendorSummary[] }>(`/api/v1/vendors?${new URLSearchParams({ q, page_size: String(pageSize) })}`),
  listProducts: (q: string, pageSize = 50) =>
    request<{ items: ProductSummary[] }>(`/api/v1/products?${new URLSearchParams({ q, page_size: String(pageSize) })}`),
  getVendor: (vendor: string) => request<VendorDetail>(`/api/v1/vendors/${enc(vendor)}`),
  getProduct: (vendor: string, product: string) =>
    request<ProductDetail>(`/api/v1/vendors/${enc(vendor)}/products/${enc(product)}`),
  syncStatus: () => request<SyncStatus>('/api/v1/sync/status'),
  syncSources: () => request<{ scheduler_enabled: boolean; sources: SourceHealth[] }>('/api/v1/sync/sources'),
  setSyncSchedule: (source: string, intervalSeconds: number, paused: boolean) =>
    request<{ source: string }>(`/api/v1/sync/${enc(source)}/schedule`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ interval_seconds: intervalSeconds, paused }) }),
  resetSync: (source: string) => request<{ status: string }>(`/api/v1/sync/${enc(source)}/reset`, { method: 'POST' }),
  triggerSync: (source: string) =>
    request<{ status: string; source: string }>(`/api/v1/sync/${enc(source)}`, { method: 'POST' }),

  // Which edition the server is and what it serves.
  edition: () => request<{ edition: string; features: string[] }>('/api/v1/edition'),
  // The data sources' licences, and (free edition) the hub it syncs from.
  licences: () => request<Licences>('/api/v1/licences'),

  // Auth + accounts.
  me: () => request<Me>('/api/v1/auth/me'),
  login: (email: string, password: string) =>
    request<{ user: User }>('/api/v1/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    }),
  logout: () => request<{ ok: boolean }>('/api/v1/auth/logout', { method: 'POST' }),
  users: () => request<{ items: User[] }>('/api/v1/users'),
  createUser: (body: { email: string; password: string; role: string }) =>
    request<User>('/api/v1/users', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  updateUser: (id: number, body: { role?: string; disabled?: boolean }) =>
    request<User>(`/api/v1/users/${id}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  resetUserPassword: (id: number, password: string) =>
    request<{ ok: boolean }>(`/api/v1/users/${id}/password`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password }) }),
  deleteUser: (id: number) => request<{ deleted: number }>(`/api/v1/users/${id}`, { method: 'DELETE' }),

  threats: (params: { type?: string; source?: string; q?: string; malware?: string; threat_type?: string; facet?: string; value?: string; limit?: number; offset?: number }) => {
    const qs = new URLSearchParams()
    for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== '') qs.set(k, String(v))
    return request<IOCPage>(`/api/v1/threats?${qs.toString()}`)
  },
  threatStats: () => request<IOCStats>('/api/v1/threats/stats'),
  threatFacets: (type: string) => request<IOCFacets>(`/api/v1/threats/facets${type ? `?type=${type}` : ''}`),
  threat: (id: string) => request<IOCDetail>(`/api/v1/threats/${enc(id)}`),
  advisories: (params: { severity?: string; ecosystem?: string; q?: string; limit?: number; offset?: number }) => {
    const qs = new URLSearchParams()
    for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== '') qs.set(k, String(v))
    return request<AdvisoryPage>(`/api/v1/advisories?${qs.toString()}`)
  },
  cwes: (q?: string, limit = 300) => request<{ items: CWEItem[] }>(`/api/v1/cwes?limit=${limit}${q ? `&q=${encodeURIComponent(q)}` : ''}`),
  cweDetail: (id: string) => request<CWEDetail>(`/api/v1/cwes/${encodeURIComponent(id)}`),
  cweCapec: (id: string) => request<{ items: CapecPattern[] }>(`/api/v1/cwes/${encodeURIComponent(id)}/capec`),
  cweStandards: (id: string) => request<{ items: OpenCreTopic[] }>(`/api/v1/cwes/${encodeURIComponent(id)}/standards`),
  capec: (q?: string, limit = 300) => request<{ items: CapecItem[] }>(`/api/v1/capec?limit=${limit}${q ? `&q=${encodeURIComponent(q)}` : ''}`),
  capecDetail: (id: string) => request<CapecPattern>(`/api/v1/capec/${encodeURIComponent(id)}`),
  sboms: () => request<{ items: SbomSummary[] }>('/api/v1/sbom'),
  sbom: (id: number) => request<SbomDetail>(`/api/v1/sbom/${id}`),
  uploadSbom: (cyclonedx: string, name: string) => request<SbomDetail>(`/api/v1/sbom?name=${enc(name)}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: cyclonedx }),
  deleteSbom: (id: number) => request<{ deleted: number }>(`/api/v1/sbom/${id}`, { method: 'DELETE' }),
  asvs: () => request<{ items: ASVSRequirement[] }>('/api/v1/asvs'),
  opencre: () => request<{ items: OpenCreTopic[] }>('/api/v1/opencre'),
  masvs: () => request<{ items: MASVSControl[] }>('/api/v1/masvs'),
  wstg: () => request<{ items: WSTGTest[] }>('/api/v1/wstg'),
  csf: () => request<{ items: CSFElement[] }>('/api/v1/csf'),
  frameworks: () => request<{ items: FrameworkMeta[] }>('/api/v1/frameworks'),
  frameworkControls: (fw: string) => request<{ items: FrameworkControl[] }>(`/api/v1/frameworks/${encodeURIComponent(fw)}/controls`),
  frameworkControl: (fw: string, id: string) => request<FrameworkControlDetail>(`/api/v1/frameworks/${encodeURIComponent(fw)}/controls/${encodeURIComponent(id)}`),
  car: () => request<{ items: CARAnalytic[] }>('/api/v1/car'),
  kbStats: () => request<KBStats>('/api/v1/kb/stats'),
  kbSearch: (q: string) => request<{ items: KBHit[] }>(`/api/v1/kb/search?q=${encodeURIComponent(q)}`),
  techniqueCAR: (id: string) => request<{ items: ControlRef[] }>(`/api/v1/attack/techniques/${encodeURIComponent(id)}/car`),
  d3fend: () => request<{ items: D3fendTechnique[] }>('/api/v1/d3fend'),
  d3fendDetail: (id: string) => request<D3fendDetail>(`/api/v1/d3fend/${encodeURIComponent(id)}`),
  techniqueCapec: (id: string) => request<{ items: CapecPattern[] }>(`/api/v1/attack/techniques/${encodeURIComponent(id)}/capec`),
  attackTechniques: (d: AttackDomain) => request<{ items: AttackTechniqueRow[] }>(`/api/v1/attack/techniques?domain=${d}`),
  attackMatrix: (d: AttackDomain) => request<AttackMatrix>(`/api/v1/attack/matrix?domain=${d}`),
  attackTechnique: (d: AttackDomain, id: string) => request<AttackTechniqueDetail>(`/api/v1/attack/techniques/${encodeURIComponent(id)}?domain=${d}`),
  attackGroups: (d: AttackDomain) => request<{ items: AttackEntityRow[] }>(`/api/v1/attack/groups?domain=${d}`),
  attackGroup: (d: AttackDomain, id: string) => request<AttackGroup>(`/api/v1/attack/groups/${encodeURIComponent(id)}?domain=${d}`),
  attackSoftwareList: (d: AttackDomain) => request<{ items: AttackEntityRow[] }>(`/api/v1/attack/software?domain=${d}`),
  attackSoftware: (d: AttackDomain, id: string) => request<AttackSoftware>(`/api/v1/attack/software/${encodeURIComponent(id)}?domain=${d}`),
  attackMitigations: (d: AttackDomain) => request<{ items: AttackEntityRow[] }>(`/api/v1/attack/mitigations?domain=${d}`),
  attackMitigation: (d: AttackDomain, id: string) => request<AttackMitigationEntity>(`/api/v1/attack/mitigations/${encodeURIComponent(id)}?domain=${d}`),
  attackCampaigns: (d: AttackDomain) => request<{ items: AttackEntityRow[] }>(`/api/v1/attack/campaigns?domain=${d}`),
  attackCampaign: (d: AttackDomain, id: string) => request<AttackCampaign>(`/api/v1/attack/campaigns/${encodeURIComponent(id)}?domain=${d}`),
  attackDataSources: (d: AttackDomain) => request<{ items: AttackDataSource[] }>(`/api/v1/attack/datasources?domain=${d}`),
}

// One data source's licence and the attribution it asks for.
export interface DataNotice {
  source: string
  tables: string[]
  license: string
  url: string
  notice?: string
}

export interface Licences {
  notices: DataNotice[]
  // Only in the free edition: the hub this install syncs from.
  hub?: { url: string; seq: number; generated_at: string | null; applied_at: string | null }
}

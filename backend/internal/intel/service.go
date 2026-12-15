// Package intel is the Vulnerability Intelligence service: the CVE knowledge
// base (search, detail, vendors, dashboard) and the ingestion sync. It is the
// source of truth the other services read from.
package intel

import (
	"context"
	"net/http"
	"time"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/reports"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/syncer"
)

// Service holds the intelligence service's dependencies over the platform.
type Service struct {
	*platform.Platform
	// sched is nil when the scheduler is disabled.
	sched   *syncer.Scheduler
	reports *reports.Client
	dash    *dashboardCache
	// controlDetail, when set, adds written guidance to a framework control.
	controlDetail ControlDetailFunc
}

// ControlDetailFunc returns written guidance for one framework control, if
// there is any. The value is sent as the control's "detail" field.
type ControlDetailFunc func(framework, id string) (any, bool)

// WithControlDetail sets the hook that adds written guidance to framework
// controls.
func (s *Service) WithControlDetail(f ControlDetailFunc) *Service {
	s.controlDetail = f
	return s
}

// New builds the intelligence service.
func New(p *platform.Platform, sched *syncer.Scheduler, rc *reports.Client) *Service {
	svc := &Service{Platform: p, sched: sched, reports: rc}
	if p != nil && p.Store != nil {
		svc.dash = &dashboardCache{load: func(ctx context.Context) (*db.Dashboard, error) {
			return p.Store.Dashboard(ctx, time.Now())
		}}
		go func() { _, _ = svc.dash.get(context.Background()) }()
		go svc.WarmSourceFacts(context.Background())
	}
	return svc
}

func (s *Service) Name() string { return "intelligence" }

func (s *Service) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/cves", s.listCVEs)
	mux.HandleFunc("GET /api/v1/cves/facets", s.cveFacets)
	mux.HandleFunc("GET /api/v1/cves/{id}", s.getCVE)
	mux.HandleFunc("GET /api/v1/cves/{id}/reports", s.cveReports)
	mux.HandleFunc("GET /api/v1/cves/{id}/related", s.relatedCVEs)
	mux.HandleFunc("GET /api/v1/cves/{id}/detection", s.cveDetection)
	mux.HandleFunc("GET /api/v1/cves/{id}/attack", s.cveAttack)
	mux.HandleFunc("GET /api/v1/cves/{id}/library", s.cveLibrary)
	mux.HandleFunc("GET /api/v1/stats/dashboard", s.dashboard)
	mux.HandleFunc("GET /api/v1/stats/series", s.series)
	mux.HandleFunc("GET /api/v1/cwes", s.cwes)
	mux.HandleFunc("GET /api/v1/cwes/{id}", s.cweDetail)
	mux.HandleFunc("GET /api/v1/cwes/{id}/diagram", s.cweDiagram)
	mux.HandleFunc("GET /api/v1/cwes/{id}/capec", s.cweCapec)
	mux.HandleFunc("GET /api/v1/cwes/{id}/standards", s.cweStandards)
	mux.HandleFunc("GET /api/v1/capec", s.capecList)
	mux.HandleFunc("GET /api/v1/capec/{id}", s.capecDetail)
	mux.HandleFunc("GET /api/v1/asvs", s.asvsList)
	mux.HandleFunc("GET /api/v1/opencre", s.opencreList)
	mux.HandleFunc("GET /api/v1/masvs", s.masvsList)
	mux.HandleFunc("GET /api/v1/wstg", s.wstgList)
	mux.HandleFunc("GET /api/v1/compliance/controls", s.complianceControls)
	mux.HandleFunc("GET /api/v1/csf", s.csfList)
	mux.HandleFunc("GET /api/v1/car", s.carList)
	mux.HandleFunc("GET /api/v1/kb/stats", s.kbStats)
	mux.HandleFunc("GET /api/v1/kb/search", s.kbSearch)
	mux.HandleFunc("GET /api/v1/attack/techniques/{id}/car", s.techniqueCAR)
	mux.HandleFunc("GET /api/v1/attack/techniques/{id}/controls", s.techniqueControls)
	mux.HandleFunc("GET /api/v1/d3fend", s.d3fendList)
	mux.HandleFunc("GET /api/v1/d3fend/{id}", s.d3fendDetail)
	mux.HandleFunc("GET /api/v1/d3fend/{id}/attack", s.attackForD3fend)
	mux.HandleFunc("GET /api/v1/attack/techniques/{id}/d3fend", s.d3fendForTechnique)
	mux.HandleFunc("GET /api/v1/advisories", s.advisories)
	mux.HandleFunc("GET /api/v1/attack/matrix", s.attackMatrix)
	mux.HandleFunc("GET /api/v1/frameworks", s.frameworksList)
	mux.HandleFunc("GET /api/v1/frameworks/{framework}/controls", s.frameworkControls)
	mux.HandleFunc("GET /api/v1/frameworks/{framework}/controls/{id}", s.frameworkControl)
	mux.HandleFunc("GET /api/v1/attack/techniques", s.attackTechniques)
	mux.HandleFunc("GET /api/v1/attack/techniques/{id}", s.attackTechnique)
	mux.HandleFunc("GET /api/v1/attack/techniques/{id}/capec", s.techniqueCapec)
	mux.HandleFunc("GET /api/v1/attack/groups", s.attackGroups)
	mux.HandleFunc("GET /api/v1/attack/groups/{id}", s.attackGroup)
	mux.HandleFunc("GET /api/v1/attack/software", s.attackSoftwareList)
	mux.HandleFunc("GET /api/v1/attack/software/{id}", s.attackSoftware)
	mux.HandleFunc("GET /api/v1/attack/mitigations", s.attackMitigations)
	mux.HandleFunc("GET /api/v1/attack/mitigations/{id}", s.attackMitigation)
	mux.HandleFunc("GET /api/v1/attack/campaigns", s.attackCampaigns)
	mux.HandleFunc("GET /api/v1/attack/campaigns/{id}", s.attackCampaign)
	mux.HandleFunc("GET /api/v1/attack/datasources", s.attackDataSources)
	mux.HandleFunc("GET /api/v1/vendors", s.listVendors)
	mux.HandleFunc("GET /api/v1/products", s.listProducts)
	mux.HandleFunc("GET /api/v1/vendors/{vendor}", s.getVendor)
	mux.HandleFunc("GET /api/v1/vendors/{vendor}/products/{product}", s.getProduct)
	mux.HandleFunc("GET /api/v1/sync/status", platform.Guard(platform.RoleViewer, s.syncStatus))
	mux.HandleFunc("GET /api/v1/sync/sources", platform.Guard(platform.RoleViewer, s.syncSources))
	mux.HandleFunc("POST /api/v1/sync/{source}", platform.Guard(platform.RoleAdmin, s.triggerSync))
	mux.HandleFunc("PUT /api/v1/sync/{source}/schedule", platform.Guard(platform.RoleAdmin, s.setSchedule))
	mux.HandleFunc("POST /api/v1/sync/{source}/reset", platform.Guard(platform.RoleAdmin, s.resetSource))
}

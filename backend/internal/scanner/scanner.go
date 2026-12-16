// Package scanner is the Endpoint Scanner service: recon and stored results. It registers its routes and its scan.run
// job handler against the shared platform.
package scanner

import (
	"net/http"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/scan"
)

// Service holds the scanner's dependencies over the shared platform.
type Service struct {
	*platform.Platform
	scanner *scan.Scanner
	// scanSem bounds concurrent endpoint scans.
	scanSem chan struct{}
}

// Config is the scanner's settings: AllowPrivate lets it reach private and
// internal addresses; ExtraConfig is the edition's (config_*.go).
type Config struct {
	AllowPrivate bool
	ExtraConfig
}

// New builds the scanner service and registers its job handler.
func New(p *platform.Platform, cfg Config) *Service {
	s := &Service{
		Platform: p,
		scanner:  scan.NewScanner(p.Store, cfg.AllowPrivate),
		scanSem:  make(chan struct{}, 3),
	}
	s.configure(cfg.ExtraConfig)
	s.registerScanJobs()
	return s
}

func (s *Service) Name() string { return "scanner" }

func (s *Service) Routes(mux *http.ServeMux) {
	// Every scanner needs an account (runScan may gate options by role).
	// Listing all scans is an operator overview.
	mux.HandleFunc("POST /api/v1/scan", platform.Guard(platform.RoleViewer, s.runScan))
	mux.HandleFunc("GET /api/v1/scans", platform.Guard(platform.RoleOperator, s.listScans))
	mux.HandleFunc("GET /api/v1/scans/targets", platform.Guard(platform.RoleOperator, s.listTargets))
	mux.HandleFunc("GET /api/v1/scans/{id}", platform.Guard(platform.RoleViewer, s.getScan))
	mux.HandleFunc("GET /api/v1/scan/jobs/{id}", platform.Guard(platform.RoleViewer, s.scanJobStatus))
	mux.HandleFunc("GET /api/v1/scan/config", platform.Guard(platform.RoleViewer, s.scanConfig))
	// IP scanner: aggregate one IP's reputation/info from public databases.
	mux.HandleFunc("GET /api/v1/ipscan", platform.Guard(platform.RoleViewer, s.ipScan))
}

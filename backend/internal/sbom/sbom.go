// Package sbom is the supply-chain module: it takes an uploaded CycloneDX SBOM,
// scans its components against the public OSV database, and stores the result so
// dependency risk can be reviewed later.
package sbom

import (
	"net/http"
	"time"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
)

// Service holds the SBOM module's dependencies.
type Service struct {
	*platform.Platform
	http *http.Client
}

// New builds the SBOM module.
func New(p *platform.Platform) *Service {
	return &Service{Platform: p, http: &http.Client{Timeout: 45 * time.Second}}
}

func (s *Service) Name() string { return "sbom" }

func (s *Service) Routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/sbom", platform.Guard(platform.RoleOperator, s.upload))
	mux.HandleFunc("GET /api/v1/sbom", platform.Guard(platform.RoleViewer, s.list))
	mux.HandleFunc("GET /api/v1/sbom/{id}", platform.Guard(platform.RoleViewer, s.get))
	mux.HandleFunc("DELETE /api/v1/sbom/{id}", platform.Guard(platform.RoleOperator, s.remove))
}

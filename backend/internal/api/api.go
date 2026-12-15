// Package api assembles the HTTP handler from the product-service modules
// (intelligence, news, scanner, SBOM, threat intel, and the edition's own)
// plus the auth service, over the shared platform core, and wraps it in
// principal resolution. Adding a service means adding its module to New; the
// others are untouched. Per-route authorization is each module's own concern
// via platform.Guard.
package api

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/auth"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/bundle"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/edition"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/intel"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/news"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sbom"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/scanner"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/reports"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/syncer"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/threatintel"
)

// New builds the HTTP handler: each service module registers its own routes,
// and the whole mux is wrapped in principal resolution (session cookie / API
// key / anonymous) so every route sees a principal.
func New(p *platform.Platform, sched *syncer.Scheduler, rc *reports.Client, scanCfg scanner.Config, authOpts auth.Options) http.Handler {
	in := intel.New(p, sched, rc)
	modules := []platform.Module{
		in,
		news.New(p),
		scanner.New(p, scanCfg),
		sbom.New(p),
		threatintel.New(p),
		auth.New(p, authOpts),
	}
	// The edition's own modules (modules_*.go).
	modules = append(modules, editionModules(p, in)...)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", healthz(p))
	mux.HandleFunc("GET /api/v1/edition", editionInfo)
	mux.HandleFunc("GET /api/v1/licences", licences(p))
	for _, m := range modules {
		m.Routes(mux)
	}
	return auth.Resolve(p.Store, authOpts)(mux)
}

// editionInfo tells the web app which edition this is and what it serves.
func editionInfo(w http.ResponseWriter, _ *http.Request) {
	platform.WriteJSON(w, http.StatusOK, map[string]any{
		"edition":  edition.Name(),
		"features": edition.Features(),
	})
}

// licenceInfo is the data sources' licences and, in the free edition, the
// hub this install syncs from.
type licenceInfo struct {
	Notices []bundle.Notice `json:"notices"`
	Hub     *hubInfo        `json:"hub,omitempty"`
}

type hubInfo struct {
	URL       string     `json:"url"`
	Seq       int64      `json:"seq"`
	Generated *time.Time `json:"generated_at"`
	Applied   *time.Time `json:"applied_at"`
}

// licences serves the data licences (public: they must be shown wherever
// the data is).
func licences(p *platform.Platform) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		info, err := dataLicences(r.Context(), p)
		if err != nil {
			slog.Error("read data licences", "err", err)
			platform.WriteError(w, http.StatusInternalServerError, "could not read the data licences")
			return
		}
		if info.Notices == nil {
			info.Notices = []bundle.Notice{}
		}
		platform.WriteJSON(w, http.StatusOK, info)
	}
}

func healthz(p *platform.Platform) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := p.Store.Ping(ctx); err != nil {
			slog.Warn("health check failed", "err", err)
			platform.WriteJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable", "database": "unreachable"})
			return
		}
		platform.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok", "database": "ok"})
	}
}

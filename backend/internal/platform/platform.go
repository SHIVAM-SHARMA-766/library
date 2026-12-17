// Package platform holds the shared core that every product service (module)
// is built on: the datastore and logger. A module receives a *Platform and registers its HTTP routes against
// it, so services grow additively without the core becoming a bottleneck.
package platform

import (
	"log/slog"
	"net/http"

	"github.com/SHIVAM-SHARMA-766/library/backend/internal/db"
)

// Platform is the shared core handed to every module.
type Platform struct {
	Store *db.Store
	Log   *slog.Logger
}

// Module is one product service plugged into the platform. It registers its
// routes against the shared mux; the platform wires the rest.
type Module interface {
	Name() string
	Routes(mux *http.ServeMux)
}

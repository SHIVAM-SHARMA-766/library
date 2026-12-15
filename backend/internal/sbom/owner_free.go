package sbom

import (
	"net/http"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
)

// owner: an uploaded SBOM stands on its own.
func (s *Service) owner(http.ResponseWriter, *http.Request) (db.SBOMOwner, bool) {
	return db.SBOMOwner{}, true
}

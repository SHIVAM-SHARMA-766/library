package intel

import (
	"net/http"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
)

// csfList returns the NIST CSF 2.0 Core (functions, categories, subcategories)
// for the knowledge-base catalogue view.
func (s *Service) csfList(w http.ResponseWriter, r *http.Request) {
	items, err := s.Store.ListCSF(r.Context())
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

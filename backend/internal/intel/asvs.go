package intel

import (
	"net/http"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
)

// asvsList returns the full OWASP ASVS requirement catalogue (small), for the
// knowledge-base checklist view to group by chapter and filter by level.
func (s *Service) asvsList(w http.ResponseWriter, r *http.Request) {
	items, err := s.Store.ListASVS(r.Context())
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

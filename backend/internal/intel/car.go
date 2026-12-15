package intel

import (
	"net/http"
	"strings"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
)

// carList returns the MITRE CAR detection analytics with their ATT&CK coverage.
func (s *Service) carList(w http.ResponseWriter, r *http.Request) {
	items, err := s.Store.ListCAR(r.Context())
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

// techniqueCAR returns the CAR analytics that help detect an ATT&CK technique.
func (s *Service) techniqueCAR(w http.ResponseWriter, r *http.Request) {
	id := strings.ToUpper(strings.TrimSpace(r.PathValue("id")))
	items, err := s.Store.CARForTechnique(r.Context(), id)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

package intel

import (
	"net/http"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
)

// masvsList returns the OWASP MASVS controls for the knowledge-base view.
func (s *Service) masvsList(w http.ResponseWriter, r *http.Request) {
	items, err := s.Store.ListMASVS(r.Context())
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

// wstgList returns the OWASP WSTG checklist for the knowledge-base view.
func (s *Service) wstgList(w http.ResponseWriter, r *http.Request) {
	items, err := s.Store.ListWSTG(r.Context())
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

package intel

import (
	"net/http"
	"strings"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
)

// complianceControls returns the NIST 800-53 control catalogue with the ATT&CK
// techniques each control mitigates.
func (s *Service) complianceControls(w http.ResponseWriter, r *http.Request) {
	items, err := s.Store.ControlsCatalog(r.Context())
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

// techniqueControls returns the NIST 800-53 controls that mitigate one ATT&CK
// technique (and its sub-techniques).
func (s *Service) techniqueControls(w http.ResponseWriter, r *http.Request) {
	id := strings.ToUpper(strings.TrimSpace(r.PathValue("id")))
	items, err := s.Store.ControlsForTechnique(r.Context(), id)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

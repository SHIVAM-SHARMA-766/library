package intel

import (
	"net/http"
	"strings"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
)

// d3fendList returns the whole D3FEND defensive taxonomy (small), for the matrix
// view to group by tactic.
func (s *Service) d3fendList(w http.ResponseWriter, r *http.Request) {
	items, err := s.Store.ListD3fend(r.Context())
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

// d3fendDetail returns one defensive technique with its parent and children.
func (s *Service) d3fendDetail(w http.ResponseWriter, r *http.Request) {
	id := strings.ToUpper(strings.TrimSpace(r.PathValue("id")))
	tech, parent, children, err := s.Store.GetD3fend(r.Context(), id)
	if err != nil {
		platform.WriteError(w, http.StatusNotFound, "defensive technique not found")
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"technique": tech, "parent": parent, "children": children})
}

// d3fendForTechnique returns the D3FEND defensive techniques that counter an
// ATT&CK technique.
func (s *Service) d3fendForTechnique(w http.ResponseWriter, r *http.Request) {
	id := strings.ToUpper(strings.TrimSpace(r.PathValue("id")))
	items, err := s.Store.D3fendForTechnique(r.Context(), id)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

// attackForD3fend returns the ATT&CK techniques countered by a D3FEND technique.
func (s *Service) attackForD3fend(w http.ResponseWriter, r *http.Request) {
	id := strings.ToUpper(strings.TrimSpace(r.PathValue("id")))
	items, err := s.Store.TechniquesForD3fend(r.Context(), id)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

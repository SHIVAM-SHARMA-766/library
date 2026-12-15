package intel

import (
	"net/http"
	"strings"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
)

// kbStats returns item counts for the knowledge-base resources (hub badges).
func (s *Service) kbStats(w http.ResponseWriter, r *http.Request) {
	stats, err := s.Store.KBStatsCounts(r.Context())
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, stats)
}

// kbSearch searches across the knowledge-base resources.
func (s *Service) kbSearch(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(q) < 2 {
		platform.WriteJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		return
	}
	hits, err := s.Store.KBSearch(r.Context(), q)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": hits})
}

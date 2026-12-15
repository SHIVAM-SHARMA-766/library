package intel

import (
	"net/http"
	"strings"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
)

// opencreList returns the OpenCRE topics with their standard links, for the
// knowledge-base cross-reference browse.
func (s *Service) opencreList(w http.ResponseWriter, r *http.Request) {
	items, err := s.Store.ListOpenCRE(r.Context())
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

// cweStandards returns the OpenCRE topics (and their standard coverage) that
// reference a weakness, for the CWE detail page's "related standards" section.
func (s *Service) cweStandards(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	num := strings.TrimPrefix(strings.ToUpper(id), "CWE-")
	items, err := s.Store.RelatedStandardsForCWE(r.Context(), num)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

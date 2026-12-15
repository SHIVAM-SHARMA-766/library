package intel

import (
	"net/http"
	"strings"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
)

// advisories lists GitHub Security Advisories (the supply-chain feed), filtered
// by severity/ecosystem/query, newest first, with pagination + total.
func (s *Service) advisories(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := platform.BoundedInt(r, "limit", 50, 1, 200)
	offset := platform.BoundedInt(r, "offset", 0, 0, 1_000_000)
	items, total, err := s.Store.ListAdvisories(r.Context(), db.AdvisoryFilter{
		Severity:  strings.ToLower(q.Get("severity")),
		Ecosystem: q.Get("ecosystem"),
		Query:     q.Get("q"),
		Limit:     limit,
		Offset:    offset,
	})
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": items, "total": total, "limit": limit, "offset": offset})
}

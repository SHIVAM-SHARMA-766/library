package intel

import (
	"net/http"
	"strings"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
)

// capecList lists CAPEC attack patterns (id, name, abstraction, severity, link
// counts) for the CAPEC explorer. Optional ?q filters by id or name; ?limit caps.
func (s *Service) capecList(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	limit := platform.BoundedInt(r, "limit", 300, 1, 2000)
	items, err := s.Store.ListCAPEC(r.Context(), q, limit)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

// capecDetail returns one attack pattern with its full detail (prerequisites,
// execution flow, indicators, mitigations, related CWEs and ATT&CK techniques).
func (s *Service) capecDetail(w http.ResponseWriter, r *http.Request) {
	id := normCAPEC(r.PathValue("id"))
	c, err := s.Store.GetCAPEC(r.Context(), id)
	if err != nil {
		platform.WriteError(w, http.StatusNotFound, "attack pattern not found")
		return
	}
	platform.WriteJSON(w, http.StatusOK, c)
}

// cweCapec returns the attack patterns that exploit a given weakness, for the
// CWE detail page's "related attack patterns" section.
func (s *Service) cweCapec(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !strings.HasPrefix(id, "CWE-") {
		id = "CWE-" + id
	}
	items, err := s.Store.CAPECForCWEs(r.Context(), []string{id}, 24)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

// techniqueCapec returns the attack patterns mapped to an ATT&CK technique (or
// any of its sub-techniques), for the technique detail page.
func (s *Service) techniqueCapec(w http.ResponseWriter, r *http.Request) {
	id := strings.ToUpper(strings.TrimSpace(r.PathValue("id")))
	items, err := s.Store.CAPECForAttackTechnique(r.Context(), id, 50)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

// normCAPEC accepts "1", "CAPEC-1" or "capec-1" and returns "CAPEC-1".
func normCAPEC(id string) string {
	id = strings.ToUpper(strings.TrimSpace(id))
	if !strings.HasPrefix(id, "CAPEC-") {
		id = "CAPEC-" + id
	}
	return id
}

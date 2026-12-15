package intel

import (
	"context"
	"net/http"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
)

// ATT&CK knowledge-base endpoints. Every one takes ?domain=enterprise|ics|mobile
// (default enterprise) and serves that matrix's rows.

// attackDomain reads ?domain=; on an unknown value it writes a 400 and returns
// ok=false.
func attackDomain(w http.ResponseWriter, r *http.Request) (string, bool) {
	d := r.URL.Query().Get("domain")
	if d == "" {
		return db.DomainEnterprise, true
	}
	if !db.ValidAttackDomain(d) {
		platform.WriteError(w, http.StatusBadRequest, "unknown ATT&CK domain")
		return "", false
	}
	return d, true
}

// attackMatrix returns one domain's tactics + techniques.
func (s *Service) attackMatrix(w http.ResponseWriter, r *http.Request) {
	d, ok := attackDomain(w, r)
	if !ok {
		return
	}
	tactics, techniques, err := s.Store.AttackMatrix(r.Context(), d)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"tactics": tactics, "techniques": techniques})
}

// attackTechnique returns one technique with its sub-techniques and mapped CVEs.
func (s *Service) attackTechnique(w http.ResponseWriter, r *http.Request) {
	d, ok := attackDomain(w, r)
	if !ok {
		return
	}
	detail, err := s.Store.GetAttackTechnique(r.Context(), d, r.PathValue("id"))
	if err != nil {
		platform.WriteError(w, http.StatusNotFound, "technique not found")
		return
	}
	platform.WriteJSON(w, http.StatusOK, detail)
}

func (s *Service) attackTechniques(w http.ResponseWriter, r *http.Request) {
	listAttack(w, r, s.Store.ListAttackTechniques)
}
func (s *Service) attackGroups(w http.ResponseWriter, r *http.Request) {
	listAttack(w, r, s.Store.ListAttackGroups)
}
func (s *Service) attackSoftwareList(w http.ResponseWriter, r *http.Request) {
	listAttack(w, r, s.Store.ListAttackSoftware)
}
func (s *Service) attackMitigations(w http.ResponseWriter, r *http.Request) {
	listAttack(w, r, s.Store.ListAttackMitigations)
}
func (s *Service) attackCampaigns(w http.ResponseWriter, r *http.Request) {
	listAttack(w, r, s.Store.ListAttackCampaigns)
}
func (s *Service) attackDataSources(w http.ResponseWriter, r *http.Request) {
	listAttack(w, r, s.Store.ListAttackDataSources)
}

func listAttack[T any](w http.ResponseWriter, r *http.Request, fn func(context.Context, string) ([]T, error)) {
	d, ok := attackDomain(w, r)
	if !ok {
		return
	}
	items, err := fn(r.Context(), d)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func getAttack[T any](w http.ResponseWriter, r *http.Request, fn func(context.Context, string, string) (*T, error), notFound string) {
	d, ok := attackDomain(w, r)
	if !ok {
		return
	}
	v, err := fn(r.Context(), d, r.PathValue("id"))
	if err != nil {
		platform.WriteError(w, http.StatusNotFound, notFound)
		return
	}
	platform.WriteJSON(w, http.StatusOK, v)
}

func (s *Service) attackGroup(w http.ResponseWriter, r *http.Request) {
	getAttack(w, r, s.Store.GetAttackGroup, "group not found")
}
func (s *Service) attackSoftware(w http.ResponseWriter, r *http.Request) {
	getAttack(w, r, s.Store.GetAttackSoftware, "software not found")
}
func (s *Service) attackMitigation(w http.ResponseWriter, r *http.Request) {
	getAttack(w, r, s.Store.GetAttackMitigation, "mitigation not found")
}
func (s *Service) attackCampaign(w http.ResponseWriter, r *http.Request) {
	getAttack(w, r, s.Store.GetAttackCampaign, "campaign not found")
}

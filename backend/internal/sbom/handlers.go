package sbom

import (
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
)

// maxUpload bounds the SBOM upload body.
const maxUpload = 24 << 20

// upload ingests a CycloneDX SBOM (the request body), scans its components
// against OSV, and stores the result. ?name names it; the edition's owner
// parameters attach it (owner_*.go).
func (s *Service) upload(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxUpload))
	if err != nil {
		platform.WriteError(w, http.StatusBadRequest, "could not read body")
		return
	}
	comps, err := parseCycloneDX(body)
	if err != nil {
		platform.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" {
		name = "SBOM"
	}
	owner, ok := s.owner(w, r)
	if !ok {
		return
	}

	scanned, err := scanOSV(r.Context(), s.http, comps)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	id, err := s.Store.CreateSBOM(r.Context(), owner, name, "cyclonedx", scanned)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	detail, err := s.Store.GetSBOM(r.Context(), id)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusCreated, detail)
}

func (s *Service) list(w http.ResponseWriter, r *http.Request) {
	items, err := s.Store.ListSBOMs(r.Context())
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) get(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		platform.WriteError(w, http.StatusBadRequest, "bad id")
		return
	}
	d, err := s.Store.GetSBOM(r.Context(), id)
	if err != nil {
		platform.WriteError(w, http.StatusNotFound, "sbom not found")
		return
	}
	platform.WriteJSON(w, http.StatusOK, d)
}

func (s *Service) remove(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		platform.WriteError(w, http.StatusBadRequest, "bad id")
		return
	}
	n, err := s.Store.DeleteSBOM(r.Context(), id)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"deleted": n})
}

package db

import (
	"context"
	"encoding/json"
)

// AttackTactic / AttackTechnique mirror the ingested ATT&CK matrix.
type AttackTactic struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Shortname   string `json:"shortname"`
	Description string `json:"description,omitempty"`
	URL         string `json:"url,omitempty"`
	Order       int    `json:"order"`
}

type AttackTechnique struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Tactics     []string        `json:"tactics"`
	IsSub       bool            `json:"is_sub"`
	Parent      string          `json:"parent,omitempty"`
	URL         string          `json:"url,omitempty"`
	Detection   string          `json:"detection,omitempty"`
	Platforms   []string        `json:"platforms,omitempty"`
	Mitigations json.RawMessage `json:"mitigations,omitempty"`
	Groups      []string        `json:"groups,omitempty"`
	Software    []string        `json:"software,omitempty"`
	DataSources []string        `json:"data_sources,omitempty"`
}

// AttackMatrix returns all tactics (ordered) and techniques for the matrix view.
func (s *Store) AttackMatrix(ctx context.Context, domain string) ([]AttackTactic, []AttackTechnique, error) {
	trows, err := s.pool.Query(ctx, `SELECT id, name, shortname, description, url, ord FROM attack_tactic WHERE domain = $1 ORDER BY ord, id`, domain)
	if err != nil {
		return nil, nil, err
	}
	tactics := []AttackTactic{}
	for trows.Next() {
		var t AttackTactic
		if err := trows.Scan(&t.ID, &t.Name, &t.Shortname, &t.Description, &t.URL, &t.Order); err != nil {
			trows.Close()
			return nil, nil, err
		}
		tactics = append(tactics, t)
	}
	trows.Close()
	if err := trows.Err(); err != nil {
		return nil, nil, err
	}

	// Lightweight: the matrix/heatmap only needs id/name/tactics/is_sub/parent —
	// not the (large) descriptions, which the per-technique detail endpoint
	// serves. This keeps the matrix payload small.
	qrows, err := s.pool.Query(ctx, `SELECT id, name, tactics, is_sub, parent FROM attack_technique WHERE domain = $1 ORDER BY id`, domain)
	if err != nil {
		return nil, nil, err
	}
	defer qrows.Close()
	techniques := []AttackTechnique{}
	for qrows.Next() {
		var t AttackTechnique
		if err := qrows.Scan(&t.ID, &t.Name, &t.Tactics, &t.IsSub, &t.Parent); err != nil {
			return nil, nil, err
		}
		techniques = append(techniques, t)
	}
	return tactics, techniques, qrows.Err()
}

// AttackTechniqueDetail is one technique plus the sub-techniques and tracked
// CVEs associated with it.
type AttackTechniqueDetail struct {
	Technique AttackTechnique   `json:"technique"`
	SubTechs  []AttackTechnique `json:"sub_techniques"`
	CVEs      []string          `json:"cves"`
}

// GetAttackTechnique returns a technique with its sub-techniques and the tracked
// CVEs mapped to it (via attack_mapping).
func (s *Store) GetAttackTechnique(ctx context.Context, domain, id string) (*AttackTechniqueDetail, error) {
	var t AttackTechnique
	err := s.pool.QueryRow(ctx, `SELECT id, name, description, tactics, is_sub, parent, url, detection, platforms, mitigations, groups, software, data_sources FROM attack_technique WHERE domain = $1 AND id = $2`, domain, id).
		Scan(&t.ID, &t.Name, &t.Description, &t.Tactics, &t.IsSub, &t.Parent, &t.URL, &t.Detection, &t.Platforms, &t.Mitigations, &t.Groups, &t.Software, &t.DataSources)
	if err != nil {
		return nil, err
	}
	out := &AttackTechniqueDetail{Technique: t, SubTechs: []AttackTechnique{}, CVEs: []string{}}

	subs, err := s.pool.Query(ctx, `SELECT id, name, description, tactics, is_sub, parent, url FROM attack_technique WHERE domain = $1 AND parent = $2 ORDER BY id`, domain, id)
	if err == nil {
		for subs.Next() {
			var st AttackTechnique
			if subs.Scan(&st.ID, &st.Name, &st.Description, &st.Tactics, &st.IsSub, &st.Parent, &st.URL) == nil {
				out.SubTechs = append(out.SubTechs, st)
			}
		}
		subs.Close()
	}

	// CVEs mapped to this technique (match the technique and, for a base
	// technique, its sub-techniques' "T1059.x" ids too). The CVE mappings are
	// Enterprise technique ids only.
	if domain != DomainEnterprise {
		return out, nil
	}
	cves, err := s.pool.Query(ctx, `
		SELECT DISTINCT cve_id FROM attack_mapping
		WHERE technique_id = $1 OR technique_id LIKE $1 || '.%'
		ORDER BY cve_id DESC LIMIT 200`, id)
	if err == nil {
		for cves.Next() {
			var c string
			if cves.Scan(&c) == nil {
				out.CVEs = append(out.CVEs, c)
			}
		}
		cves.Close()
	}
	return out, nil
}

package db

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
)

// CVELibrary is everything in the knowledge base a CVE connects to: its CWEs,
// the CAPEC patterns that exploit them, the ATT&CK techniques reached directly
// (CTID's KEV mapping) or through CAPEC, and what answers those techniques —
// D3FEND countermeasures, CAR analytics and NIST 800-53 controls — plus the
// OpenCRE topics that cover the CWEs.
type CVELibrary struct {
	Mappings   []AttackOut    `json:"mappings"` // CTID's narrative per technique
	CWEs       []LibCWE       `json:"cwes"`
	CAPEC      []LibCAPEC     `json:"capec"`
	Techniques []LibTechnique `json:"techniques"`
	D3fend     []LibLink      `json:"d3fend"`
	CAR        []LibLink      `json:"car"`
	Controls   []LibLink      `json:"controls"`
	Standards  []OpenCRETopic `json:"standards"`
}

type LibCWE struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Abstraction string `json:"abstraction,omitempty"`
	CVECount    int    `json:"cve_count"`
}

type LibCAPEC struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Abstraction   *string  `json:"abstraction"`
	Severity      *string  `json:"severity"`
	Likelihood    *string  `json:"likelihood"`
	Description   *string  `json:"description"`
	ExecutionFlow []string `json:"execution_flow"`
	Prerequisites []string `json:"prerequisites"`
	Indicators    []string `json:"indicators"`
	Mitigations   []string `json:"mitigations"`
	ViaCWE        []string `json:"via_cwe"`
	Techniques    []string `json:"techniques"`
}

type LibTechnique struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Tactics      []string `json:"tactics"`
	Direct       bool     `json:"direct"`        // mapped to this CVE by CTID
	MappingTypes []string `json:"mapping_types"` // CTID mapping types when direct
	ViaCAPEC     []string `json:"via_capec"`
}

// LibLink is an entry reached through the CVE's techniques; Count is how many
// of those techniques it covers.
type LibLink struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Group string `json:"group,omitempty"` // D3FEND tactic / 800-53 family
	Count int    `json:"count"`
}

func (s *Store) CVELibrary(ctx context.Context, cveID string, cweIDs []string) (*CVELibrary, error) {
	out := &CVELibrary{CWEs: []LibCWE{}, CAPEC: []LibCAPEC{}, Techniques: []LibTechnique{}, D3fend: []LibLink{}, CAR: []LibLink{}, Controls: []LibLink{}, Standards: []OpenCRETopic{}}
	if cweIDs == nil {
		cweIDs = []string{}
	}

	rows, err := s.pool.Query(ctx, `
		SELECT c.id, c.name, COALESCE(c.detail->>'abstraction', ''), COALESCE(cc.n, 0)
		FROM cwe c LEFT JOIN cwe_count cc ON cc.cwe_id = c.id
		WHERE c.id = ANY($1) ORDER BY array_position($1, c.id)`, cweIDs)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var w LibCWE
		if err := rows.Scan(&w.ID, &w.Name, &w.Abstraction, &w.CVECount); err != nil {
			rows.Close()
			return nil, err
		}
		out.CWEs = append(out.CWEs, w)
	}
	rows.Close()

	// Attack patterns: the same relevance ranking as the ATT&CK view, so
	// patterns reached only through a very generic CWE (CWE-20) drop out.
	patterns, err := s.CAPECForCWEs(ctx, cweIDs, 15)
	if err != nil {
		return nil, err
	}
	inCVE := map[string]bool{}
	for _, w := range cweIDs {
		inCVE[w] = true
	}
	for _, p := range patterns {
		lp := LibCAPEC{ID: p.ID, Name: p.Name, Abstraction: p.Abstraction, Severity: p.Severity, Likelihood: p.Likelihood, Description: p.Description,
			ExecutionFlow: nonNil(p.ExecutionFlow), Prerequisites: nonNil(p.Prerequisites), Indicators: nonNil(p.Indicators), Mitigations: nonNil(p.Mitigations),
			ViaCWE: []string{}, Techniques: []string{}}
		for _, w := range p.CWEs {
			if inCVE[w] {
				lp.ViaCWE = append(lp.ViaCWE, w)
			}
		}
		var atk []struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(p.Attack, &atk)
		for _, a := range atk {
			lp.Techniques = append(lp.Techniques, a.ID)
		}
		out.CAPEC = append(out.CAPEC, lp)
	}
	if out.Mappings, err = s.AttackMappings(ctx, cveID); err != nil {
		return nil, err
	}
	if out.Mappings == nil {
		out.Mappings = []AttackOut{}
	}

	// Techniques: CTID's direct mapping first, then those reached via CAPEC.
	techs := map[string]*LibTechnique{}
	get := func(id string) *LibTechnique {
		if t, ok := techs[id]; ok {
			return t
		}
		t := &LibTechnique{ID: id, Tactics: []string{}, MappingTypes: []string{}, ViaCAPEC: []string{}}
		techs[id] = t
		return t
	}
	rows, err = s.pool.Query(ctx, `SELECT technique_id, mapping_type, technique_name FROM attack_mapping WHERE cve_id = $1`, cveID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, mt, name string
		if err := rows.Scan(&id, &mt, &name); err != nil {
			rows.Close()
			return nil, err
		}
		t := get(id)
		t.Direct, t.Name = true, name
		t.MappingTypes = append(t.MappingTypes, mt)
	}
	rows.Close()
	for _, p := range out.CAPEC {
		for _, id := range p.Techniques {
			t := get(id)
			t.ViaCAPEC = append(t.ViaCAPEC, p.ID)
		}
	}
	ids := make([]string, 0, len(techs))
	for id := range techs {
		ids = append(ids, id)
	}
	if len(ids) > 0 {
		rows, err = s.pool.Query(ctx, `SELECT id, name, tactics FROM attack_technique WHERE domain = 'enterprise' AND id = ANY($1)`, ids)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id, name string
			var tactics []string
			if err := rows.Scan(&id, &name, &tactics); err != nil {
				rows.Close()
				return nil, err
			}
			t := techs[id]
			t.Name, t.Tactics = name, tactics
		}
		rows.Close()
	}
	for _, t := range techs {
		if t.Name == "" {
			t.Name = t.ID
		}
		out.Techniques = append(out.Techniques, *t)
	}
	sort.Slice(out.Techniques, func(i, j int) bool {
		a, b := out.Techniques[i], out.Techniques[j]
		if a.Direct != b.Direct {
			return a.Direct
		}
		if len(a.ViaCAPEC) != len(b.ViaCAPEC) {
			return len(a.ViaCAPEC) > len(b.ViaCAPEC)
		}
		return a.ID < b.ID
	})

	if len(ids) > 0 {
		// D3FEND, CAR and 800-53 map to base techniques as well as subs.
		withBase := append([]string{}, ids...)
		for _, id := range ids {
			if i := strings.IndexByte(id, '.'); i > 0 {
				withBase = append(withBase, id[:i])
			}
		}
		links := func(q string) ([]LibLink, error) {
			rows, err := s.pool.Query(ctx, q, withBase)
			if err != nil {
				return nil, err
			}
			defer rows.Close()
			res := []LibLink{}
			for rows.Next() {
				var l LibLink
				if err := rows.Scan(&l.ID, &l.Name, &l.Group, &l.Count); err != nil {
					return nil, err
				}
				res = append(res, l)
			}
			return res, rows.Err()
		}
		if out.D3fend, err = links(`
			SELECT ad.d3fend_id, MAX(COALESCE(d.name, ad.d3fend_name)), COALESCE(MAX(d.tactic), ''), count(DISTINCT ad.technique_id)
			FROM attack_d3fend ad LEFT JOIN d3fend_technique d ON d.id = ad.d3fend_id
			WHERE ad.technique_id = ANY($1) GROUP BY ad.d3fend_id ORDER BY 4 DESC, 1 LIMIT 60`); err != nil {
			return nil, err
		}
		if out.Controls, err = links(`
			SELECT control_id, MAX(control_name), MAX(family), count(DISTINCT technique_id)
			FROM attack_control WHERE technique_id = ANY($1) GROUP BY control_id ORDER BY 4 DESC, 1`); err != nil {
			return nil, err
		}
		if out.CAR, err = links(`
			SELECT id, title, '', (SELECT count(*) FROM jsonb_array_elements(techniques) t WHERE t->>'id' = ANY($1))::int AS n
			FROM car_analytic
			WHERE EXISTS (SELECT 1 FROM jsonb_array_elements(techniques) t WHERE t->>'id' = ANY($1))
			ORDER BY n DESC, id`); err != nil {
			return nil, err
		}
	}

	seen := map[string]bool{}
	for _, w := range out.CWEs {
		topics, err := s.RelatedStandardsForCWE(ctx, strings.TrimPrefix(w.ID, "CWE-"))
		if err != nil {
			return nil, err
		}
		for _, t := range topics {
			if !seen[t.ID] {
				seen[t.ID] = true
				out.Standards = append(out.Standards, t)
			}
		}
	}
	return out, nil
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

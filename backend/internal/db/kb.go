package db

import (
	"context"
	"strings"
)

// KBStats holds the item counts for each knowledge-base resource.
type KBStats struct {
	CWE      int `json:"cwe"`
	CAPEC    int `json:"capec"`
	Attack   int `json:"attack"`
	ASVS     int `json:"asvs"`
	D3fend   int `json:"d3fend"`
	Controls int `json:"controls"`
	CSF      int `json:"csf"`
	CAR      int `json:"car"`
	OpenCRE  int `json:"opencre"`
}

// KBStatsCounts returns the item counts for the knowledge-base resources.
func (s *Store) KBStatsCounts(ctx context.Context) (KBStats, error) {
	var k KBStats
	err := s.pool.QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM cwe),
			(SELECT count(*) FROM capec),
			(SELECT count(*) FROM attack_technique WHERE domain = 'enterprise'),
			(SELECT count(*) FROM asvs_requirement),
			(SELECT count(*) FROM d3fend_technique WHERE NOT is_branch),
			(SELECT count(DISTINCT control_id) FROM attack_control),
			(SELECT count(*) FROM csf_element WHERE kind = 'subcategory'),
			(SELECT count(*) FROM car_analytic),
			(SELECT count(*) FROM opencre_topic)`).
		Scan(&k.CWE, &k.CAPEC, &k.Attack, &k.ASVS, &k.D3fend, &k.Controls, &k.CSF, &k.CAR, &k.OpenCRE)
	return k, err
}

// KBHit is one knowledge-base search result.
type KBHit struct {
	Kind  string `json:"kind"`
	ID    string `json:"id"`
	Title string `json:"title"`
}

// KBSearch searches id/name across the knowledge-base resources, a few hits each.
func (s *Store) KBSearch(ctx context.Context, query string) ([]KBHit, error) {
	q := strings.TrimSpace(query)
	if q == "" {
		return []KBHit{}, nil
	}
	like := "%" + strings.ToLower(q) + "%"
	rows, err := s.pool.Query(ctx, `
		(SELECT 'cwe' kind, id, name title FROM cwe WHERE lower(id) LIKE $1 OR lower(name) LIKE $1 ORDER BY id LIMIT 6)
		UNION ALL (SELECT 'capec', id, name FROM capec WHERE lower(id) LIKE $1 OR lower(name) LIKE $1 ORDER BY id LIMIT 6)
		UNION ALL (SELECT 'attack', id, name FROM attack_technique WHERE domain = 'enterprise' AND (lower(id) LIKE $1 OR lower(name) LIKE $1) ORDER BY id LIMIT 6)
		UNION ALL (SELECT 'asvs', req_id, description FROM asvs_requirement WHERE lower(req_id) LIKE $1 OR lower(description) LIKE $1 ORDER BY ord LIMIT 6)
		UNION ALL (SELECT 'd3fend', id, name FROM d3fend_technique WHERE lower(id) LIKE $1 OR lower(name) LIKE $1 ORDER BY id LIMIT 6)
		UNION ALL (SELECT 'csf', id, title FROM csf_element WHERE kind = 'subcategory' AND (lower(id) LIKE $1 OR lower(body) LIKE $1) ORDER BY ord LIMIT 6)
		UNION ALL (SELECT 'car', id, title FROM car_analytic WHERE lower(id) LIKE $1 OR lower(title) LIKE $1 ORDER BY id LIMIT 6)
		UNION ALL (SELECT 'control', control_id, max(control_name) FROM attack_control WHERE lower(control_id) LIKE $1 OR lower(control_name) LIKE $1 GROUP BY control_id ORDER BY control_id LIMIT 6)`, like)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []KBHit{}
	for rows.Next() {
		var h KBHit
		if err := rows.Scan(&h.Kind, &h.ID, &h.Title); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

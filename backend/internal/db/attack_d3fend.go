package db

import "context"

// AttackD3fendRow is one ATT&CK→D3FEND mapping for ingestion.
type AttackD3fendRow struct {
	TechniqueID string
	D3fendID    string
	D3fendName  string
}

// EnterpriseTopTechniqueIDs returns the top-level (non-sub) Enterprise ATT&CK
// technique ids — the set crawled for D3FEND mappings.
func (s *Store) EnterpriseTopTechniqueIDs(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT id FROM attack_technique WHERE domain = 'enterprise' AND NOT is_sub ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ReplaceAttackD3fend makes the attack_d3fend table equal to rows.
func (s *Store) ReplaceAttackD3fend(ctx context.Context, rows []AttackD3fendRow) (inserted, updated, deleted int, err error) {
	data := make([][]any, len(rows))
	for i, r := range rows {
		data[i] = []any{r.TechniqueID, r.D3fendID, r.D3fendName}
	}
	return s.replaceSnapshot(ctx, snapshot{
		table:   "attack_d3fend",
		columns: []string{"technique_id", "d3fend_id", "d3fend_name"},
		key:     []string{"technique_id", "d3fend_id"},
		rows:    data,
	})
}

// D3fendForTechnique returns the D3FEND defensive techniques that counter an
// ATT&CK technique (falling back to the parent technique for a sub-technique,
// since mappings are crawled at the top level).
func (s *Store) D3fendForTechnique(ctx context.Context, techID string) ([]Ref, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT d3fend_id, d3fend_name FROM attack_d3fend
		WHERE technique_id = $1 OR technique_id = split_part($1, '.', 1)
		ORDER BY d3fend_id`, techID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Ref{}
	for rows.Next() {
		var r Ref
		if err := rows.Scan(&r.ID, &r.Name); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// TechniquesForD3fend returns the ATT&CK techniques countered by a D3FEND
// technique, with their names.
func (s *Store) TechniquesForD3fend(ctx context.Context, d3fendID string) ([]Ref, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT ad.technique_id, COALESCE(t.name, '')
		FROM attack_d3fend ad LEFT JOIN attack_technique t ON t.domain = 'enterprise' AND t.id = ad.technique_id
		WHERE ad.d3fend_id = $1
		ORDER BY ad.technique_id`, d3fendID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Ref{}
	for rows.Next() {
		var r Ref
		if err := rows.Scan(&r.ID, &r.Name); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

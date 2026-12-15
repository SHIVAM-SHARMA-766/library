package db

import "context"

// D3fendTechnique is one node of the D3FEND defensive taxonomy.
type D3fendTechnique struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Tactic     string `json:"tactic"`
	Parent     string `json:"parent,omitempty"`
	IsBranch   bool   `json:"is_branch"`
	Definition string `json:"definition,omitempty"`
}

// D3fendRow is a D3FEND technique for ingestion.
type D3fendRow struct {
	ID         string
	Name       string
	Tactic     string
	Parent     string
	IsBranch   bool
	Definition string
}

// ReplaceD3fend makes the d3fend_technique table equal to rows.
func (s *Store) ReplaceD3fend(ctx context.Context, rows []D3fendRow) (inserted, updated, deleted int, err error) {
	data := make([][]any, len(rows))
	for i, r := range rows {
		data[i] = []any{r.ID, r.Name, r.Tactic, r.Parent, r.IsBranch, r.Definition}
	}
	return s.replaceSnapshot(ctx, snapshot{
		table:   "d3fend_technique",
		columns: []string{"id", "name", "tactic", "parent", "is_branch", "definition"},
		key:     []string{"id"},
		rows:    data,
	})
}

// D3fendListItem is a taxonomy node plus how many ATT&CK techniques it counters.
type D3fendListItem struct {
	D3fendTechnique
	AttackCount int `json:"attack_count"`
}

// ListD3fend returns every D3FEND technique, ordered by tactic then name — the
// whole taxonomy, small enough to serve in one call for the matrix view.
func (s *Store) ListD3fend(ctx context.Context) ([]D3fendListItem, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT d.id, d.name, d.tactic, d.parent, d.is_branch, d.definition, COALESCE(m.n, 0)
		FROM d3fend_technique d
		LEFT JOIN (SELECT d3fend_id, count(DISTINCT technique_id) AS n FROM attack_d3fend GROUP BY d3fend_id) m ON m.d3fend_id = d.id
		ORDER BY d.tactic, d.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []D3fendListItem{}
	for rows.Next() {
		var t D3fendListItem
		if err := rows.Scan(&t.ID, &t.Name, &t.Tactic, &t.Parent, &t.IsBranch, &t.Definition, &t.AttackCount); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// GetD3fend returns one technique with its parent (if any) and direct children.
func (s *Store) GetD3fend(ctx context.Context, id string) (tech *D3fendTechnique, parent *D3fendTechnique, children []D3fendTechnique, err error) {
	var t D3fendTechnique
	err = s.pool.QueryRow(ctx, `
		SELECT id, name, tactic, parent, is_branch, definition
		FROM d3fend_technique WHERE id = $1`, id).
		Scan(&t.ID, &t.Name, &t.Tactic, &t.Parent, &t.IsBranch, &t.Definition)
	if err != nil {
		return nil, nil, nil, err
	}
	if t.Parent != "" {
		var p D3fendTechnique
		if e := s.pool.QueryRow(ctx, `SELECT id, name, tactic, parent, is_branch, definition FROM d3fend_technique WHERE id = $1`, t.Parent).
			Scan(&p.ID, &p.Name, &p.Tactic, &p.Parent, &p.IsBranch, &p.Definition); e == nil {
			parent = &p
		}
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, name, tactic, parent, is_branch, definition
		FROM d3fend_technique WHERE parent = $1 ORDER BY name`, id)
	if err != nil {
		return nil, nil, nil, err
	}
	defer rows.Close()
	children = []D3fendTechnique{}
	for rows.Next() {
		var c D3fendTechnique
		if err := rows.Scan(&c.ID, &c.Name, &c.Tactic, &c.Parent, &c.IsBranch, &c.Definition); err != nil {
			return nil, nil, nil, err
		}
		children = append(children, c)
	}
	return &t, parent, children, rows.Err()
}

package db

import "context"

// CSFElement is one NIST CSF 2.0 Core element.
type CSFElement struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Parent string `json:"parent,omitempty"`
	Func   string `json:"func"`
	Title  string `json:"title"`
	Body   string `json:"body,omitempty"`
}

// CSFRow is the ingestion shape.
type CSFRow struct {
	ID     string
	Kind   string
	Parent string
	Func   string
	Title  string
	Body   string
	Order  int
}

// ReplaceCSF makes the csf_element table equal to rows.
func (s *Store) ReplaceCSF(ctx context.Context, rows []CSFRow) (inserted, updated, deleted int, err error) {
	data := make([][]any, len(rows))
	for i, r := range rows {
		data[i] = []any{r.ID, r.Kind, r.Parent, r.Func, r.Title, r.Body, r.Order}
	}
	return s.replaceSnapshot(ctx, snapshot{
		table:   "csf_element",
		columns: []string{"id", "kind", "parent", "func", "title", "body", "ord"},
		key:     []string{"id"},
		rows:    data,
	})
}

// ListCSF returns the whole CSF Core in document order.
func (s *Store) ListCSF(ctx context.Context) ([]CSFElement, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, kind, parent, func, title, body FROM csf_element ORDER BY ord`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CSFElement{}
	for rows.Next() {
		var e CSFElement
		if err := rows.Scan(&e.ID, &e.Kind, &e.Parent, &e.Func, &e.Title, &e.Body); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

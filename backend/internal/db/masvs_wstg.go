package db

import (
	"context"
	"encoding/json"
)

// MASVSControl is one OWASP MASVS control.
type MASVSControl struct {
	ID          string `json:"id"`
	GroupID     string `json:"group_id"`
	GroupTitle  string `json:"group_title"`
	Statement   string `json:"statement"`
	Description string `json:"description,omitempty"`
}

// MASVSRow is the ingestion shape.
type MASVSRow struct {
	ID          string
	GroupID     string
	GroupTitle  string
	Statement   string
	Description string
	Order       int
}

// ReplaceMASVS makes the masvs_control table equal to rows.
func (s *Store) ReplaceMASVS(ctx context.Context, rows []MASVSRow) (inserted, updated, deleted int, err error) {
	data := make([][]any, len(rows))
	for i, r := range rows {
		data[i] = []any{r.ID, r.GroupID, r.GroupTitle, r.Statement, r.Description, r.Order}
	}
	return s.replaceSnapshot(ctx, snapshot{
		table:   "masvs_control",
		columns: []string{"id", "group_id", "group_title", "statement", "description", "ord"},
		key:     []string{"id"},
		rows:    data,
	})
}

// ListMASVS returns all MASVS controls in document order.
func (s *Store) ListMASVS(ctx context.Context) ([]MASVSControl, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, group_id, group_title, statement, description FROM masvs_control ORDER BY ord`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MASVSControl{}
	for rows.Next() {
		var m MASVSControl
		if err := rows.Scan(&m.ID, &m.GroupID, &m.GroupTitle, &m.Statement, &m.Description); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// WSTGTest is one OWASP WSTG checklist test.
type WSTGTest struct {
	ID         string          `json:"id"`
	Category   string          `json:"category"`
	CategoryID string          `json:"category_id"`
	Name       string          `json:"name"`
	Reference  string          `json:"reference,omitempty"`
	Objectives json.RawMessage `json:"objectives"`
}

// WSTGRow is the ingestion shape.
type WSTGRow struct {
	ID         string
	Category   string
	CategoryID string
	Name       string
	Reference  string
	Objectives []byte // JSON array
	Order      int
}

// ReplaceWSTG makes the wstg_test table equal to rows.
func (s *Store) ReplaceWSTG(ctx context.Context, rows []WSTGRow) (inserted, updated, deleted int, err error) {
	data := make([][]any, len(rows))
	for i, r := range rows {
		obj := r.Objectives
		if len(obj) == 0 || string(obj) == "null" {
			obj = []byte("[]")
		}
		data[i] = []any{r.ID, r.Category, r.CategoryID, r.Name, r.Reference, obj, r.Order}
	}
	return s.replaceSnapshot(ctx, snapshot{
		table:   "wstg_test",
		columns: []string{"id", "category", "category_id", "name", "reference", "objectives", "ord"},
		key:     []string{"id"},
		rows:    data,
	})
}

// ListWSTG returns all WSTG tests in document order.
func (s *Store) ListWSTG(ctx context.Context) ([]WSTGTest, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, category, category_id, name, reference, objectives FROM wstg_test ORDER BY ord`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []WSTGTest{}
	for rows.Next() {
		var t WSTGTest
		if err := rows.Scan(&t.ID, &t.Category, &t.CategoryID, &t.Name, &t.Reference, &t.Objectives); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

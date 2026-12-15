package db

import (
	"context"
	"encoding/json"
)

// CARAnalytic is one CAR detection analytic.
type CARAnalytic struct {
	ID         string          `json:"id"`
	Title      string          `json:"title"`
	Fields     json.RawMessage `json:"fields"`
	Techniques json.RawMessage `json:"techniques"`
}

// CARRow is the ingestion shape.
type CARRow struct {
	ID         string
	Title      string
	Fields     []byte // JSON
	Techniques []byte // JSON
	Order      int
}

// ReplaceCAR makes the car_analytic table equal to rows.
func (s *Store) ReplaceCAR(ctx context.Context, rows []CARRow) (inserted, updated, deleted int, err error) {
	data := make([][]any, len(rows))
	for i, r := range rows {
		f, tq := r.Fields, r.Techniques
		if len(f) == 0 || string(f) == "null" {
			f = []byte("[]")
		}
		if len(tq) == 0 || string(tq) == "null" {
			tq = []byte("[]")
		}
		data[i] = []any{r.ID, r.Title, f, tq, r.Order}
	}
	return s.replaceSnapshot(ctx, snapshot{
		table:   "car_analytic",
		columns: []string{"id", "title", "fields", "techniques", "ord"},
		key:     []string{"id"},
		rows:    data,
	})
}

// ListCAR returns every analytic in id order.
func (s *Store) ListCAR(ctx context.Context) ([]CARAnalytic, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, title, fields, techniques FROM car_analytic ORDER BY ord, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CARAnalytic{}
	for rows.Next() {
		var a CARAnalytic
		if err := rows.Scan(&a.ID, &a.Title, &a.Fields, &a.Techniques); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// CARForTechnique returns the analytics that help detect an ATT&CK technique (or
// any of its sub-techniques).
func (s *Store) CARForTechnique(ctx context.Context, techID string) ([]Ref, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, title FROM car_analytic c
		WHERE EXISTS (
			SELECT 1 FROM jsonb_array_elements(
				CASE WHEN jsonb_typeof(c.techniques) = 'array' THEN c.techniques ELSE '[]'::jsonb END
			) t
			WHERE t->>'id' = $1 OR t->>'id' LIKE $1 || '.%'
		)
		ORDER BY id`, techID)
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

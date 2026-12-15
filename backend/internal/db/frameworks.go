package db

import (
	"context"
	"encoding/json"
	"fmt"
)

// FrameworkControlRow is one framework entry for ingestion.
type FrameworkControlRow struct {
	Framework, ID, Parent, Kind, Title, Statement, Guidance string
	Practice, Related                                       []string
	Refs, Attrs                                             json.RawMessage
	Order                                                   int
}

// ReplaceFramework makes one framework's rows equal to rows, in one transaction.
func (s *Store) ReplaceFramework(ctx context.Context, framework string, rows []FrameworkControlRow) (int, error) {
	if len(rows) == 0 {
		return 0, fmt.Errorf("refusing to replace framework %q with no rows", framework)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `DELETE FROM framework_control WHERE framework = $1`, framework); err != nil {
		return 0, err
	}
	for _, r := range rows {
		refs, attrs := r.Refs, r.Attrs
		if len(refs) == 0 || string(refs) == "null" {
			refs = json.RawMessage("[]")
		}
		if len(attrs) == 0 || string(attrs) == "null" {
			attrs = json.RawMessage("{}")
		}
		if _, err := tx.Exec(ctx, `INSERT INTO framework_control (framework,id,parent,kind,title,statement,guidance,practice,related,refs,attrs,ord)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) ON CONFLICT DO NOTHING`,
			framework, r.ID, r.Parent, r.Kind, r.Title, r.Statement, r.Guidance, arr(r.Practice), arr(r.Related), refs, attrs, r.Order); err != nil {
			return 0, err
		}
	}
	return len(rows), tx.Commit(ctx)
}

// FrameworkKindCounts returns, per framework, how many entries of each kind
// (family, control, enhancement…) it has.
func (s *Store) FrameworkKindCounts(ctx context.Context) (map[string]map[string]int, error) {
	rows, err := s.pool.Query(ctx, `SELECT framework, kind, count(*) FROM framework_control GROUP BY framework, kind`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[string]int{}
	for rows.Next() {
		var fw, kind string
		var n int
		if err := rows.Scan(&fw, &kind, &n); err != nil {
			return nil, err
		}
		if out[fw] == nil {
			out[fw] = map[string]int{}
		}
		out[fw][kind] = n
	}
	return out, rows.Err()
}

// FrameworkControl is a framework entry as served.
type FrameworkControl struct {
	ID        string          `json:"id"`
	Parent    string          `json:"parent,omitempty"`
	Kind      string          `json:"kind"`
	Title     string          `json:"title"`
	Statement string          `json:"statement,omitempty"`
	Guidance  string          `json:"guidance,omitempty"`
	Practice  []string        `json:"practice,omitempty"`
	Related   []string        `json:"related,omitempty"`
	Refs      json.RawMessage `json:"refs,omitempty"`
	Attrs     json.RawMessage `json:"attrs,omitempty"`
	// List rows only.
	Children int `json:"children"`
	Attack   int `json:"attack_count"`
}

// ListFrameworkControls returns every entry of a framework in document order,
// with statements clipped and child / ATT&CK counts.
func (s *Store) ListFrameworkControls(ctx context.Context, framework string) ([]FrameworkControl, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT f.id, f.parent, f.kind, f.title, left(f.statement, 320), f.refs, f.attrs,
		       (SELECT count(*) FROM framework_control k WHERE k.framework = f.framework AND k.parent = f.id),
		       CASE WHEN f.framework = 'nist-800-53' THEN (SELECT count(*) FROM attack_control a WHERE a.control_id = f.id) ELSE 0 END
		FROM framework_control f WHERE f.framework = $1 ORDER BY f.ord`, framework)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FrameworkControl{}
	for rows.Next() {
		var c FrameworkControl
		if err := rows.Scan(&c.ID, &c.Parent, &c.Kind, &c.Title, &c.Statement, &c.Refs, &c.Attrs, &c.Children, &c.Attack); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// FrameworkRef names an entry in another framework that points at this one.
type FrameworkRef struct {
	Framework string `json:"framework"`
	ID        string `json:"id"`
	Title     string `json:"title"`
}

// FrameworkControlDetail is one entry with its family, children, the entries
// elsewhere that reference it, and (for 800-53) the ATT&CK techniques it
// mitigates.
type FrameworkControlDetail struct {
	Control    FrameworkControl   `json:"control"`
	Ancestors  []FrameworkControl `json:"ancestors"`
	Children   []FrameworkControl `json:"children"`
	ReferredBy []FrameworkRef     `json:"referred_by"`
	Techniques []Ref              `json:"techniques"`
}

func (s *Store) GetFrameworkControl(ctx context.Context, framework, id string) (*FrameworkControlDetail, error) {
	get := func(fid string) (FrameworkControl, error) {
		var c FrameworkControl
		err := s.pool.QueryRow(ctx, `SELECT id, parent, kind, title, statement, guidance, practice, related, refs, attrs
			FROM framework_control WHERE framework = $1 AND id = $2`, framework, fid).
			Scan(&c.ID, &c.Parent, &c.Kind, &c.Title, &c.Statement, &c.Guidance, &c.Practice, &c.Related, &c.Refs, &c.Attrs)
		return c, err
	}
	c, err := get(id)
	if err != nil {
		return nil, err
	}
	out := &FrameworkControlDetail{Control: c, Ancestors: []FrameworkControl{}, Children: []FrameworkControl{}, ReferredBy: []FrameworkRef{}, Techniques: []Ref{}}
	for p, guard := c.Parent, 0; p != "" && guard < 5; guard++ {
		a, err := get(p)
		if err != nil {
			break
		}
		out.Ancestors = append([]FrameworkControl{a}, out.Ancestors...)
		p = a.Parent
	}

	rows, err := s.pool.Query(ctx, `SELECT id, kind, title, left(statement, 320), attrs FROM framework_control
		WHERE framework = $1 AND parent = $2 ORDER BY ord`, framework, id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var k FrameworkControl
		if err := rows.Scan(&k.ID, &k.Kind, &k.Title, &k.Statement, &k.Attrs); err != nil {
			rows.Close()
			return nil, err
		}
		out.Children = append(out.Children, k)
	}
	rows.Close()

	// Entries in other frameworks whose refs point here.
	rows, err = s.pool.Query(ctx, `SELECT f.framework, f.id, f.title FROM framework_control f,
		jsonb_array_elements(f.refs) r WHERE r->>'framework' = $1 AND r->'ids' ? $2 ORDER BY f.framework, f.ord`, framework, id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var r FrameworkRef
		if err := rows.Scan(&r.Framework, &r.ID, &r.Title); err != nil {
			rows.Close()
			return nil, err
		}
		out.ReferredBy = append(out.ReferredBy, r)
	}
	rows.Close()

	if framework == "nist-800-53" {
		rows, err = s.pool.Query(ctx, `SELECT technique_id, technique_name FROM attack_control WHERE control_id = $1 ORDER BY technique_id`, id)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var r Ref
			if err := rows.Scan(&r.ID, &r.Name); err != nil {
				rows.Close()
				return nil, err
			}
			out.Techniques = append(out.Techniques, r)
		}
		rows.Close()
	}
	return out, nil
}

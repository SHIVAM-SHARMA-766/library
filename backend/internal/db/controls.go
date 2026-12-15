package db

import "context"

// ControlRow is an ATT&CK→control mapping for ingestion.
type ControlRow struct {
	ControlID     string
	ControlName   string
	Family        string
	TechniqueID   string
	TechniqueName string
}

// Ref is a lightweight id+name reference.
type Ref struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// ControlEntry is one NIST 800-53 control with the ATT&CK techniques it mitigates.
type ControlEntry struct {
	ControlID   string `json:"control_id"`
	ControlName string `json:"control_name"`
	Family      string `json:"family"`
	Techniques  []Ref  `json:"techniques"`
}

// ReplaceAttackControls makes the attack_control table equal to rows.
func (s *Store) ReplaceAttackControls(ctx context.Context, rows []ControlRow) (inserted, updated, deleted int, err error) {
	data := make([][]any, len(rows))
	for i, r := range rows {
		data[i] = []any{r.ControlID, r.ControlName, r.Family, r.TechniqueID, r.TechniqueName}
	}
	return s.replaceSnapshot(ctx, snapshot{
		table:   "attack_control",
		columns: []string{"control_id", "control_name", "family", "technique_id", "technique_name"},
		key:     []string{"control_id", "technique_id"},
		rows:    data,
	})
}

// ControlsCatalog returns every control with the techniques it mitigates,
// ordered by family then control id.
func (s *Store) ControlsCatalog(ctx context.Context) ([]ControlEntry, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT control_id, control_name, family, technique_id, technique_name
		FROM attack_control
		ORDER BY family, control_id, technique_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ControlEntry{}
	for rows.Next() {
		var cid, cname, fam, tid, tname string
		if err := rows.Scan(&cid, &cname, &fam, &tid, &tname); err != nil {
			return nil, err
		}
		last := len(out) - 1
		if last < 0 || out[last].ControlID != cid {
			out = append(out, ControlEntry{ControlID: cid, ControlName: cname, Family: fam, Techniques: []Ref{}})
			last++
		}
		out[last].Techniques = append(out[last].Techniques, Ref{ID: tid, Name: tname})
	}
	return out, rows.Err()
}

// ControlsForTechnique returns the controls that mitigate a technique (matching
// the technique and any of its sub-techniques), as id+name refs.
func (s *Store) ControlsForTechnique(ctx context.Context, techID string) ([]Ref, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT control_id, control_name FROM attack_control
		WHERE technique_id = $1 OR technique_id LIKE $1 || '.%'
		ORDER BY control_id`, techID)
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

// ControlsForTechniques returns the distinct controls mitigating any technique in
// the set (used to roll a CVE's mapped techniques up to its controls).
func (s *Store) ControlsForTechniques(ctx context.Context, techIDs []string) ([]Ref, error) {
	if len(techIDs) == 0 {
		return []Ref{}, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT control_id, control_name FROM attack_control
		WHERE technique_id = ANY($1)
		ORDER BY control_id`, techIDs)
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

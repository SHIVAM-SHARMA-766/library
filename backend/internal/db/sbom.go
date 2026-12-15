package db

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// SBOMComponentIn is a component to store with its resolved OSV vulnerabilities.
type SBOMComponentIn struct {
	Name      string
	Version   string
	Ecosystem string
	Purl      string
	VulnIDs   []string
}

// SBOMSummary is one stored SBOM in the list view. SBOMOwner is what the
// edition attaches an SBOM to (sbom_*.go).
type SBOMSummary struct {
	ID              int64  `json:"id"`
	Name            string `json:"name"`
	CreatedAt       string `json:"created_at"`
	ComponentCount  int    `json:"component_count"`
	VulnerableCount int    `json:"vulnerable_count"`
	VulnCount       int    `json:"vuln_count"`
	SBOMOwner
}

// SBOMComponent is a component in the detail view.
type SBOMComponent struct {
	Name      string   `json:"name"`
	Version   string   `json:"version"`
	Ecosystem string   `json:"ecosystem,omitempty"`
	Purl      string   `json:"purl,omitempty"`
	VulnIDs   []string `json:"vuln_ids"`
}

// SBOMDetail is one SBOM with its components.
type SBOMDetail struct {
	SBOMSummary
	Components []SBOMComponent `json:"components"`
}

// CreateSBOM stores an SBOM and its components in one transaction, computing the
// component / vulnerable-component / total-vuln counts.
func (s *Store) CreateSBOM(ctx context.Context, owner SBOMOwner, name, format string, comps []SBOMComponentIn) (int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)

	vulnerable, vulns := 0, 0
	for _, c := range comps {
		if len(c.VulnIDs) > 0 {
			vulnerable++
			vulns += len(c.VulnIDs)
		}
	}
	var id int64
	cols, args := owner.insert()
	args = append([]any{name, format, len(comps), vulnerable, vulns}, args...)
	marks := make([]string, len(args))
	for i := range marks {
		marks[i] = fmt.Sprintf("$%d", i+1)
	}
	err = tx.QueryRow(ctx, `INSERT INTO sbom (name, format, component_count, vulnerable_count, vuln_count`+cols+`)
		VALUES (`+strings.Join(marks, ", ")+`) RETURNING id`, args...).Scan(&id)
	if err != nil {
		return 0, err
	}
	for _, c := range comps {
		vids := c.VulnIDs
		if vids == nil {
			vids = []string{}
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO sbom_component (sbom_id, name, version, ecosystem, purl, vuln_ids)
			VALUES ($1, $2, $3, $4, $5, $6)`,
			id, c.Name, c.Version, c.Ecosystem, c.Purl, vids); err != nil {
			return 0, err
		}
	}
	return id, tx.Commit(ctx)
}

// ListSBOMs returns stored SBOMs, newest first.
func (s *Store) ListSBOMs(ctx context.Context) ([]SBOMSummary, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT b.id, b.name, b.created_at, b.component_count, b.vulnerable_count, b.vuln_count`+sbomOwnerCols+`
		FROM sbom b`+sbomOwnerJoin+`
		ORDER BY b.created_at DESC, b.id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SBOMSummary{}
	for rows.Next() {
		var b SBOMSummary
		var created time.Time
		if err := rows.Scan(append([]any{&b.ID, &b.Name, &created, &b.ComponentCount, &b.VulnerableCount, &b.VulnCount}, b.SBOMOwner.targets()...)...); err != nil {
			return nil, err
		}
		b.CreatedAt = created.UTC().Format(time.RFC3339)
		out = append(out, b)
	}
	return out, rows.Err()
}

// GetSBOM returns one SBOM with its components (vulnerable ones first).
func (s *Store) GetSBOM(ctx context.Context, id int64) (*SBOMDetail, error) {
	var d SBOMDetail
	var created time.Time
	err := s.pool.QueryRow(ctx, `
		SELECT b.id, b.name, b.created_at, b.component_count, b.vulnerable_count, b.vuln_count`+sbomOwnerCols+`
		FROM sbom b`+sbomOwnerJoin+`
		WHERE b.id = $1`, id).
		Scan(append([]any{&d.ID, &d.Name, &created, &d.ComponentCount, &d.VulnerableCount, &d.VulnCount}, d.SBOMOwner.targets()...)...)
	if err != nil {
		return nil, err
	}
	d.CreatedAt = created.UTC().Format(time.RFC3339)
	rows, err := s.pool.Query(ctx, `
		SELECT name, version, ecosystem, purl, vuln_ids
		FROM sbom_component WHERE sbom_id = $1
		ORDER BY (array_length(vuln_ids, 1) IS NULL), name`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	d.Components = []SBOMComponent{}
	for rows.Next() {
		var c SBOMComponent
		if err := rows.Scan(&c.Name, &c.Version, &c.Ecosystem, &c.Purl, &c.VulnIDs); err != nil {
			return nil, err
		}
		d.Components = append(d.Components, c)
	}
	return &d, rows.Err()
}

// DeleteSBOM removes an SBOM and its components.
func (s *Store) DeleteSBOM(ctx context.Context, id int64) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM sbom WHERE id = $1`, id)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

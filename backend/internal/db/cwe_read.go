package db

import (
	"context"
	"encoding/json"
	"strings"
)

// CWEItem is a weakness in the CWE explorer: id, name, description, and how many
// tracked CVEs are classified with it.
type CWEItem struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	CVECount    int      `json:"cve_count"`
	Abstraction string   `json:"abstraction,omitempty"`
	Status      string   `json:"status,omitempty"`
	Likelihood  string   `json:"likelihood,omitempty"`
	Scopes      []string `json:"scopes"`
	CAPECCount  int      `json:"capec_count"`
}

// ListCWEs returns weaknesses matching an optional query (id or name substring),
// ordered by how many tracked CVEs reference each (most-used first), capped.
func (s *Store) ListCWEs(ctx context.Context, query string, limit int) ([]CWEItem, error) {
	if limit <= 0 || limit > 2000 {
		limit = 300
	}
	args := []any{limit}
	where := ""
	if q := strings.TrimSpace(query); q != "" {
		args = append(args, "%"+strings.ToLower(q)+"%")
		where = "WHERE lower(c.id) LIKE $2 OR lower(c.name) LIKE $2"
	}
	rows, err := s.pool.Query(ctx, `
		SELECT c.id, c.name, left(c.description, 300), COALESCE(cc.n, 0) AS cve_count,
		       COALESCE(c.detail->>'abstraction', ''), COALESCE(c.detail->>'status', ''), COALESCE(c.detail->>'likelihood', ''),
		       ARRAY(SELECT DISTINCT jsonb_array_elements_text(con->'scopes')
		             FROM jsonb_array_elements(CASE WHEN jsonb_typeof(c.detail->'consequences') = 'array' THEN c.detail->'consequences' ELSE '[]' END) con
		             WHERE jsonb_typeof(con->'scopes') = 'array'),
		       COALESCE(pc.n, 0)
		FROM cwe c LEFT JOIN cwe_count cc ON cc.cwe_id = c.id
		LEFT JOIN (SELECT w AS cwe_id, count(*) AS n FROM capec, unnest(cwes) w GROUP BY w) pc ON pc.cwe_id = c.id
		`+where+`
		ORDER BY cve_count DESC, c.id
		LIMIT $1`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CWEItem{}
	for rows.Next() {
		var c CWEItem
		if err := rows.Scan(&c.ID, &c.Name, &c.Description, &c.CVECount, &c.Abstraction, &c.Status, &c.Likelihood, &c.Scopes, &c.CAPECCount); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CWEDetail is one weakness with its full parsed detail + matching-CVE count.
type CWEDetail struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Detail      json.RawMessage `json:"detail"`
	CVECount    int             `json:"cve_count"`
}

// GetCWE returns one weakness with its full detail JSON and matching-CVE count.
func (s *Store) GetCWE(ctx context.Context, id string) (*CWEDetail, error) {
	var c CWEDetail
	err := s.pool.QueryRow(ctx, `
		SELECT c.id, c.name, c.description, c.detail, COALESCE(cc.n, 0) AS cve_count
		FROM cwe c LEFT JOIN cwe_count cc ON cc.cwe_id = c.id
		WHERE c.id = $1`, id).Scan(&c.ID, &c.Name, &c.Description, &c.Detail, &c.CVECount)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// GetCWEDiagram returns the stored illustration PNG for a weakness, or pgx.ErrNoRows.
func (s *Store) GetCWEDiagram(ctx context.Context, id string) (img []byte, contentType string, err error) {
	err = s.pool.QueryRow(ctx, `SELECT img, content_type FROM cwe_diagram WHERE cwe_id = $1`, id).Scan(&img, &contentType)
	return img, contentType, err
}

// ExistingCWEDiagramIDs returns the set of weaknesses whose diagram is already
// stored, so the syncer only downloads the ones it is missing.
func (s *Store) ExistingCWEDiagramIDs(ctx context.Context) (map[string]bool, error) {
	rows, err := s.pool.Query(ctx, `SELECT cwe_id FROM cwe_diagram`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// UpsertCWEDiagram stores (or replaces) one weakness's illustration PNG. It is a
// no-op if the weakness row does not exist (the FK would reject it), so callers
// may feed diagrams for ids that failed to ingest without erroring.
func (s *Store) UpsertCWEDiagram(ctx context.Context, cweID string, img []byte, contentType string) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO cwe_diagram (cwe_id, img, content_type)
		SELECT $1, $2, $3 WHERE EXISTS (SELECT 1 FROM cwe WHERE id = $1)
		ON CONFLICT (cwe_id) DO UPDATE SET img = EXCLUDED.img, content_type = EXCLUDED.content_type`,
		cweID, img, contentType)
	return err
}

// RefreshCWECounts recomputes the CWE → matching-CVE counts in one pass over the
// cve table (instead of a per-row subquery at read time).
func (s *Store) RefreshCWECounts(ctx context.Context) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `TRUNCATE cwe_count`); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO cwe_count (cwe_id, n)
		SELECT unnest(cwe_ids) AS cwe_id, count(*) FROM cve
		WHERE cwe_ids IS NOT NULL AND array_length(cwe_ids, 1) > 0
		GROUP BY 1`); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

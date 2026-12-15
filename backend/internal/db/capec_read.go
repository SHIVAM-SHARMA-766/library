package db

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"
)

// CAPECItem is one attack pattern in the CAPEC explorer list: enough to rank and
// preview it, with how many weaknesses and ATT&CK techniques it links to.
type CAPECItem struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Abstraction *string `json:"abstraction"`
	Likelihood  *string `json:"likelihood"`
	Severity    *string `json:"severity"`
	Description *string `json:"description"`
	CWECount    int     `json:"cwe_count"`
	AttackCount int     `json:"attack_count"`
}

// capecSelect is the full CAPECOut projection, in CAPECOut field order.
const capecSelect = `id, name, abstraction, likelihood, severity, description,
	prerequisites, execution_flow, indicators, mitigations, cwes, attack`

// severityRank orders CAPEC severities high → low, unknown last.
const severityRank = `array_position(ARRAY['Very High','High','Medium','Low','Very Low'], nullif(severity,''))`

// ListCAPEC returns attack patterns matching an optional id/name query, ordered
// by severity (most severe first), then by id.
func (s *Store) ListCAPEC(ctx context.Context, query string, limit int) ([]CAPECItem, error) {
	if limit <= 0 || limit > 2000 {
		limit = 300
	}
	args := []any{limit}
	where := ""
	if q := strings.TrimSpace(query); q != "" {
		args = append(args, "%"+strings.ToLower(q)+"%")
		where = "WHERE lower(id) LIKE $2 OR lower(name) LIKE $2"
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, name, abstraction, likelihood, severity, left(description, 300),
		       coalesce(array_length(cwes, 1), 0) AS cwe_count,
		       jsonb_array_length(attack) AS attack_count
		FROM capec
		`+where+`
		ORDER BY `+severityRank+` NULLS LAST, (substr(id, 7))::int
		LIMIT $1`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CAPECItem{}
	for rows.Next() {
		var c CAPECItem
		if err := rows.Scan(&c.ID, &c.Name, &c.Abstraction, &c.Likelihood, &c.Severity, &c.Description, &c.CWECount, &c.AttackCount); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetCAPEC returns one attack pattern with its full detail.
func (s *Store) GetCAPEC(ctx context.Context, id string) (*CAPECOut, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+capecSelect+` FROM capec WHERE id = $1`, id)
	if err != nil {
		return nil, err
	}
	c, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[CAPECOut])
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// CAPECForAttackTechnique returns the attack patterns mapped to an ATT&CK
// technique (or any of its sub-techniques), most severe first.
func (s *Store) CAPECForAttackTechnique(ctx context.Context, techID string, limit int) ([]CAPECOut, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `
		SELECT `+capecSelect+`
		FROM capec c
		WHERE EXISTS (
			SELECT 1 FROM jsonb_array_elements(c.attack) e
			WHERE e->>'id' = $1 OR e->>'id' LIKE $1 || '.%'
		)
		ORDER BY `+severityRank+` NULLS LAST, (substr(id, 7))::int
		LIMIT $2`, techID, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[CAPECOut])
}

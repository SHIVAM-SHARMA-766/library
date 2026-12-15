package db

import (
	"context"
	"strconv"
	"strings"
	"time"
)

// Advisory is a GitHub Security Advisory (GHSA) in the supply-chain feed.
type Advisory struct {
	GHSAID     string     `json:"ghsa_id"`
	CVEID      string     `json:"cve_id,omitempty"`
	Summary    string     `json:"summary"`
	Severity   string     `json:"severity"`
	Published  *time.Time `json:"published,omitempty"`
	URL        string     `json:"url,omitempty"`
	Ecosystems []string   `json:"ecosystems"`
	Packages   []string   `json:"packages"`
	CWEIDs     []string   `json:"cwe_ids"`
	SyncedAt   time.Time  `json:"synced_at"`
}

// UpsertAdvisories inserts or refreshes advisories (keyed by GHSA id). Returns
// how many were newly inserted and how many updated.
func (s *Store) UpsertAdvisories(ctx context.Context, advs []Advisory) (inserted, updated int, err error) {
	if len(advs) == 0 {
		return 0, 0, nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback(ctx)
	for _, a := range advs {
		if a.GHSAID == "" {
			continue
		}
		if a.Ecosystems == nil {
			a.Ecosystems = []string{}
		}
		if a.Packages == nil {
			a.Packages = []string{}
		}
		if a.CWEIDs == nil {
			a.CWEIDs = []string{}
		}
		var isNew bool
		err := tx.QueryRow(ctx, `
			INSERT INTO advisory (ghsa_id, cve_id, summary, severity, published, url, ecosystems, packages, cwe_ids, synced_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9, now())
			ON CONFLICT (ghsa_id) DO UPDATE SET
				cve_id=EXCLUDED.cve_id, summary=EXCLUDED.summary, severity=EXCLUDED.severity,
				published=EXCLUDED.published, url=EXCLUDED.url, ecosystems=EXCLUDED.ecosystems,
				packages=EXCLUDED.packages, cwe_ids=EXCLUDED.cwe_ids, synced_at=now()
			RETURNING (xmax = 0)`,
			a.GHSAID, a.CVEID, a.Summary, a.Severity, a.Published, a.URL, a.Ecosystems, a.Packages, a.CWEIDs).Scan(&isNew)
		if err != nil {
			return inserted, updated, err
		}
		if isNew {
			inserted++
		} else {
			updated++
		}
	}
	return inserted, updated, tx.Commit(ctx)
}

// AdvisoryFilter narrows an advisory listing.
type AdvisoryFilter struct {
	Severity  string
	Ecosystem string
	Query     string // substring of summary, ghsa id, cve id or package
	Limit     int
	Offset    int
}

// ListAdvisories returns advisories newest-published first, with the total count.
func (s *Store) ListAdvisories(ctx context.Context, f AdvisoryFilter) ([]Advisory, int, error) {
	where := []string{"1=1"}
	args := []any{}
	if f.Severity != "" {
		args = append(args, f.Severity)
		where = append(where, "severity = $"+strconv.Itoa(len(args)))
	}
	if f.Ecosystem != "" {
		args = append(args, f.Ecosystem)
		where = append(where, "$"+strconv.Itoa(len(args))+" = ANY(ecosystems)")
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		args = append(args, "%"+strings.ToLower(q)+"%")
		n := strconv.Itoa(len(args))
		where = append(where, "(lower(summary) LIKE $"+n+" OR lower(ghsa_id) LIKE $"+n+" OR lower(cve_id) LIKE $"+n+" OR EXISTS (SELECT 1 FROM unnest(packages) p WHERE lower(p) LIKE $"+n+"))")
	}
	cond := strings.Join(where, " AND ")

	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM advisory WHERE `+cond, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	limit := f.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	args = append(args, limit, f.Offset)
	rows, err := s.pool.Query(ctx, `
		SELECT ghsa_id, cve_id, summary, severity, published, url, ecosystems, packages, cwe_ids, synced_at
		FROM advisory WHERE `+cond+`
		ORDER BY published DESC NULLS LAST, ghsa_id
		LIMIT $`+strconv.Itoa(len(args)-1)+` OFFSET $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Advisory{}
	for rows.Next() {
		var a Advisory
		if err := rows.Scan(&a.GHSAID, &a.CVEID, &a.Summary, &a.Severity, &a.Published, &a.URL, &a.Ecosystems, &a.Packages, &a.CWEIDs, &a.SyncedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, a)
	}
	return out, total, rows.Err()
}

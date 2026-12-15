package db

import (
	"context"
	"encoding/json"
	"fmt"
)

// ATT&CK knowledge-base entities beyond tactics/techniques.
type AttackGroup struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	URL         string   `json:"url,omitempty"`
	Aliases     []string `json:"aliases"`
	Techniques  []string `json:"techniques"`
	Software    []string `json:"software"`
}
type AttackSoftware struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Type        string   `json:"type"`
	Description string   `json:"description,omitempty"`
	URL         string   `json:"url,omitempty"`
	Aliases     []string `json:"aliases"`
	Platforms   []string `json:"platforms"`
	Techniques  []string `json:"techniques"`
	Groups      []string `json:"groups"`
}
type AttackMitigation struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	URL         string   `json:"url,omitempty"`
	Techniques  []string `json:"techniques"`
}
type AttackCampaign struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	URL         string   `json:"url,omitempty"`
	Aliases     []string `json:"aliases"`
	FirstSeen   string   `json:"first_seen,omitempty"`
	LastSeen    string   `json:"last_seen,omitempty"`
	Techniques  []string `json:"techniques"`
	Groups      []string `json:"groups"`
	Software    []string `json:"software"`
}
type AttackDataSource struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	URL         string   `json:"url,omitempty"`
	Platforms   []string `json:"platforms"`
}

// AttackKB is a full knowledge-base snapshot to replace in one transaction.
type AttackKB struct {
	Tactics     []AttackTactic
	Techniques  []AttackTechnique
	Groups      []AttackGroup
	Software    []AttackSoftware
	Mitigations []AttackMitigation
	Campaigns   []AttackCampaign
	DataSources []AttackDataSource
}

func arr(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// ATT&CK matrix domains. Every KB table is keyed by (domain, id).
const (
	DomainEnterprise = "enterprise"
	DomainICS        = "ics"
	DomainMobile     = "mobile"
)

// ValidAttackDomain reports whether d names an ingested ATT&CK matrix.
func ValidAttackDomain(d string) bool {
	return d == DomainEnterprise || d == DomainICS || d == DomainMobile
}

// ReplaceAttackKB makes one domain's ATT&CK rows equal to the snapshot. Returns
// the tactic + technique counts (for the sync run record).
func (s *Store) ReplaceAttackKB(ctx context.Context, domain string, kb AttackKB) (int, int, error) {
	if len(kb.Tactics) == 0 || len(kb.Techniques) == 0 {
		return 0, 0, fmt.Errorf("refusing to replace attack domain %q: %d tactics, %d techniques", domain, len(kb.Tactics), len(kb.Techniques))
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback(ctx)
	for _, t := range []string{"attack_tactic", "attack_technique", "attack_group", "attack_software", "attack_mitigation", "attack_campaign", "attack_datasource"} {
		if _, err := tx.Exec(ctx, `DELETE FROM `+t+` WHERE domain = $1`, domain); err != nil {
			return 0, 0, err
		}
	}
	for _, t := range kb.Tactics {
		if _, err := tx.Exec(ctx, `INSERT INTO attack_tactic (domain,id,name,shortname,description,url,ord) VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`,
			domain, t.ID, t.Name, t.Shortname, t.Description, t.URL, t.Order); err != nil {
			return 0, 0, err
		}
	}
	for _, t := range kb.Techniques {
		mits := t.Mitigations
		if len(mits) == 0 || string(mits) == "null" {
			mits = json.RawMessage("[]")
		}
		if _, err := tx.Exec(ctx, `INSERT INTO attack_technique (domain,id,name,description,tactics,is_sub,parent,url,detection,platforms,mitigations,groups,software,data_sources)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) ON CONFLICT DO NOTHING`,
			domain, t.ID, t.Name, t.Description, arr(t.Tactics), t.IsSub, t.Parent, t.URL, t.Detection, arr(t.Platforms), mits, arr(t.Groups), arr(t.Software), arr(t.DataSources)); err != nil {
			return 0, 0, err
		}
	}
	for _, g := range kb.Groups {
		if _, err := tx.Exec(ctx, `INSERT INTO attack_group (domain,id,name,description,url,aliases,techniques,software) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`,
			domain, g.ID, g.Name, g.Description, g.URL, arr(g.Aliases), arr(g.Techniques), arr(g.Software)); err != nil {
			return 0, 0, err
		}
	}
	for _, sw := range kb.Software {
		if _, err := tx.Exec(ctx, `INSERT INTO attack_software (domain,id,name,type,description,url,aliases,platforms,techniques,groups) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT DO NOTHING`,
			domain, sw.ID, sw.Name, sw.Type, sw.Description, sw.URL, arr(sw.Aliases), arr(sw.Platforms), arr(sw.Techniques), arr(sw.Groups)); err != nil {
			return 0, 0, err
		}
	}
	for _, m := range kb.Mitigations {
		if _, err := tx.Exec(ctx, `INSERT INTO attack_mitigation (domain,id,name,description,url,techniques) VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`,
			domain, m.ID, m.Name, m.Description, m.URL, arr(m.Techniques)); err != nil {
			return 0, 0, err
		}
	}
	for _, c := range kb.Campaigns {
		if _, err := tx.Exec(ctx, `INSERT INTO attack_campaign (domain,id,name,description,url,aliases,first_seen,last_seen,techniques,groups,software) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT DO NOTHING`,
			domain, c.ID, c.Name, c.Description, c.URL, arr(c.Aliases), c.FirstSeen, c.LastSeen, arr(c.Techniques), arr(c.Groups), arr(c.Software)); err != nil {
			return 0, 0, err
		}
	}
	for _, d := range kb.DataSources {
		if _, err := tx.Exec(ctx, `INSERT INTO attack_datasource (domain,id,name,description,url,platforms) VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`,
			domain, d.ID, d.Name, d.Description, d.URL, arr(d.Platforms)); err != nil {
			return 0, 0, err
		}
	}
	return len(kb.Tactics), len(kb.Techniques), tx.Commit(ctx)
}

// --- list / get reads ---------------------------------------------------------

// AttackEntityRow is a list-view row: {id,name} plus the summary columns a
// table needs. Summary is the description's head only; details stay on the
// per-entity endpoints.
type AttackEntityRow struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Summary    string   `json:"summary,omitempty"`
	Type       string   `json:"type,omitempty"`
	Aliases    []string `json:"aliases,omitempty"`
	Platforms  []string `json:"platforms,omitempty"`
	Groups     []string `json:"groups,omitempty"`
	Software   []string `json:"software,omitempty"`
	FirstSeen  string   `json:"first_seen,omitempty"`
	LastSeen   string   `json:"last_seen,omitempty"`
	Techniques int      `json:"technique_count"`
}

// Every list query selects the same column shape so one scanner serves all.
const entityRowCols = `id, name, left(description, 400), %s AS type, %s AS aliases, %s AS platforms,
	%s AS groups, %s AS software, %s AS first_seen, %s AS last_seen, cardinality(techniques)`

func (s *Store) listRows(ctx context.Context, q, domain string) ([]AttackEntityRow, error) {
	rows, err := s.pool.Query(ctx, q, domain)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AttackEntityRow{}
	for rows.Next() {
		var r AttackEntityRow
		if err := rows.Scan(&r.ID, &r.Name, &r.Summary, &r.Type, &r.Aliases, &r.Platforms,
			&r.Groups, &r.Software, &r.FirstSeen, &r.LastSeen, &r.Techniques); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func entityRowQuery(table, order string, typ, aliases, platforms, groups, software, first, last string) string {
	return fmt.Sprintf(`SELECT `+entityRowCols+` FROM `+table+` WHERE domain = $1 ORDER BY `+order,
		typ, aliases, platforms, groups, software, first, last)
}

const noText, noArr = `''`, `'{}'::text[]`

func (s *Store) ListAttackGroups(ctx context.Context, domain string) ([]AttackEntityRow, error) {
	return s.listRows(ctx, entityRowQuery("attack_group", "name", noText, "aliases", noArr, noArr, "software", noText, noText), domain)
}
func (s *Store) ListAttackSoftware(ctx context.Context, domain string) ([]AttackEntityRow, error) {
	return s.listRows(ctx, entityRowQuery("attack_software", "name", "type", "aliases", "platforms", "groups", noArr, noText, noText), domain)
}
func (s *Store) ListAttackMitigations(ctx context.Context, domain string) ([]AttackEntityRow, error) {
	return s.listRows(ctx, entityRowQuery("attack_mitigation", "id", noText, noArr, noArr, noArr, noArr, noText, noText), domain)
}
func (s *Store) ListAttackCampaigns(ctx context.Context, domain string) ([]AttackEntityRow, error) {
	return s.listRows(ctx, entityRowQuery("attack_campaign", "name", noText, "aliases", noArr, "groups", "software", "first_seen", "last_seen"), domain)
}

// AttackTechniqueRow is a techniques-table row: relationships as ids, plus the
// description head.
type AttackTechniqueRow struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Summary     string   `json:"summary,omitempty"`
	Tactics     []string `json:"tactics"`
	IsSub       bool     `json:"is_sub"`
	Parent      string   `json:"parent,omitempty"`
	Platforms   []string `json:"platforms"`
	DataSources []string `json:"data_sources"`
	Mitigations []string `json:"mitigations"`
	Groups      int      `json:"group_count"`
	Software    int      `json:"software_count"`
}

func (s *Store) ListAttackTechniques(ctx context.Context, domain string) ([]AttackTechniqueRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, name, left(description, 180), tactics, is_sub, parent, platforms, data_sources,
		ARRAY(SELECT m->>'id' FROM jsonb_array_elements(CASE WHEN jsonb_typeof(mitigations) = 'array' THEN mitigations ELSE '[]' END) m),
		cardinality(groups), cardinality(software)
		FROM attack_technique WHERE domain = $1 ORDER BY id`, domain)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AttackTechniqueRow{}
	for rows.Next() {
		var r AttackTechniqueRow
		if err := rows.Scan(&r.ID, &r.Name, &r.Summary, &r.Tactics, &r.IsSub, &r.Parent, &r.Platforms, &r.DataSources,
			&r.Mitigations, &r.Groups, &r.Software); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
func (s *Store) ListAttackDataSources(ctx context.Context, domain string) ([]AttackDataSource, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, name, description, url, platforms FROM attack_datasource WHERE domain = $1 ORDER BY name`, domain)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AttackDataSource{}
	for rows.Next() {
		var d AttackDataSource
		if err := rows.Scan(&d.ID, &d.Name, &d.Description, &d.URL, &d.Platforms); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) GetAttackGroup(ctx context.Context, domain, id string) (*AttackGroup, error) {
	var g AttackGroup
	err := s.pool.QueryRow(ctx, `SELECT id,name,description,url,aliases,techniques,software FROM attack_group WHERE domain=$1 AND id=$2`, domain, id).
		Scan(&g.ID, &g.Name, &g.Description, &g.URL, &g.Aliases, &g.Techniques, &g.Software)
	if err != nil {
		return nil, err
	}
	return &g, nil
}
func (s *Store) GetAttackSoftware(ctx context.Context, domain, id string) (*AttackSoftware, error) {
	var sw AttackSoftware
	err := s.pool.QueryRow(ctx, `SELECT id,name,type,description,url,aliases,platforms,techniques,groups FROM attack_software WHERE domain=$1 AND id=$2`, domain, id).
		Scan(&sw.ID, &sw.Name, &sw.Type, &sw.Description, &sw.URL, &sw.Aliases, &sw.Platforms, &sw.Techniques, &sw.Groups)
	if err != nil {
		return nil, err
	}
	return &sw, nil
}
func (s *Store) GetAttackMitigation(ctx context.Context, domain, id string) (*AttackMitigation, error) {
	var m AttackMitigation
	err := s.pool.QueryRow(ctx, `SELECT id,name,description,url,techniques FROM attack_mitigation WHERE domain=$1 AND id=$2`, domain, id).
		Scan(&m.ID, &m.Name, &m.Description, &m.URL, &m.Techniques)
	if err != nil {
		return nil, err
	}
	return &m, nil
}
func (s *Store) GetAttackCampaign(ctx context.Context, domain, id string) (*AttackCampaign, error) {
	var c AttackCampaign
	err := s.pool.QueryRow(ctx, `SELECT id,name,description,url,aliases,first_seen,last_seen,techniques,groups,software FROM attack_campaign WHERE domain=$1 AND id=$2`, domain, id).
		Scan(&c.ID, &c.Name, &c.Description, &c.URL, &c.Aliases, &c.FirstSeen, &c.LastSeen, &c.Techniques, &c.Groups, &c.Software)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

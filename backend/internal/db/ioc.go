package db

import (
	"context"
	"encoding/json"
	"errors"

	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// IOC is one threat-intelligence indicator of compromise.
type IOC struct {
	ID         int64          `json:"id"`
	Type       string         `json:"type"`
	Value      string         `json:"value"`
	Source     string         `json:"source"`
	ThreatType string         `json:"threat_type,omitempty"`
	Malware    string         `json:"malware,omitempty"`
	Confidence int            `json:"confidence"`
	Reference  string         `json:"reference,omitempty"`
	FirstSeen  *time.Time     `json:"first_seen,omitempty"`
	LastSeen   *time.Time     `json:"last_seen,omitempty"`
	SyncedAt   time.Time      `json:"synced_at"`
	Detail     map[string]any `json:"detail,omitempty"`
}

// UpsertIOCs inserts or refreshes indicators (deduped on type+value+source).
// Returns how many rows were newly inserted and how many updated.
func (s *Store) UpsertIOCs(ctx context.Context, iocs []IOC) (inserted, updated int, err error) {
	if len(iocs) == 0 {
		return 0, 0, nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback(ctx)
	for _, i := range iocs {
		if i.Type == "" || i.Value == "" || i.Source == "" {
			continue
		}
		var isNew bool
		err := tx.QueryRow(ctx, `
			INSERT INTO ioc (type, value, source, threat_type, malware, confidence, reference, first_seen, last_seen, detail, synced_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10, now())
			ON CONFLICT (type, value, source) DO UPDATE SET
				threat_type = EXCLUDED.threat_type,
				malware     = EXCLUDED.malware,
				confidence  = EXCLUDED.confidence,
				reference   = EXCLUDED.reference,
				last_seen   = COALESCE(EXCLUDED.last_seen, ioc.last_seen),
				detail      = CASE WHEN EXCLUDED.detail = '{}' THEN ioc.detail ELSE EXCLUDED.detail END,
				synced_at   = now()
			RETURNING (xmax = 0)`,
			i.Type, i.Value, i.Source, i.ThreatType, i.Malware, i.Confidence, i.Reference, i.FirstSeen, i.LastSeen, detailJSON(i.Detail)).Scan(&isNew)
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

// IOCFilter narrows an IOC listing.
type IOCFilter struct {
	Type       string // ip | domain | url | hash
	Source     string
	Query      string // substring of value or malware
	Malware    string // exact malware family
	ThreatType string // exact threat type
	Facet      string // a key of iocFacetExpr (or "tag")
	FacetValue string
	Limit      int
	Offset     int
}

// ListIOCs returns indicators newest-seen first, with the total match count.
func (s *Store) ListIOCs(ctx context.Context, f IOCFilter) ([]IOC, int, error) {
	where := []string{"1=1"}
	args := []any{}
	add := func(cond string, v any) { args = append(args, v); where = append(where, cond) }
	if f.Type != "" {
		add("type = $"+strconv.Itoa(len(args)+1), f.Type)
	}
	if f.Source != "" {
		add("source = $"+strconv.Itoa(len(args)+1), f.Source)
	}
	if f.Malware != "" {
		add("malware = $"+strconv.Itoa(len(args)+1), f.Malware)
	}
	if f.ThreatType != "" {
		add("threat_type = $"+strconv.Itoa(len(args)+1), f.ThreatType)
	}
	if f.Facet != "" && f.FacetValue != "" {
		if f.Facet == "tag" {
			add("EXISTS (SELECT 1 FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(detail->'tags') = 'array' THEN detail->'tags' ELSE '[]' END) t WHERE t = $"+strconv.Itoa(len(args)+1)+")", f.FacetValue)
		} else if expr, ok := iocFacetExpr[f.Facet]; ok {
			add(expr+" = $"+strconv.Itoa(len(args)+1), f.FacetValue)
		}
	}
	if f.Query != "" {
		args = append(args, "%"+strings.ToLower(f.Query)+"%")
		where = append(where, "(lower(value) LIKE $"+strconv.Itoa(len(args))+" OR lower(malware) LIKE $"+strconv.Itoa(len(args))+")")
	}
	cond := strings.Join(where, " AND ")

	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM ioc WHERE `+cond, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	args = append(args, limit, f.Offset)
	rows, err := s.pool.Query(ctx, `
		SELECT id, type, value, source, threat_type, malware, confidence, reference, first_seen, last_seen, synced_at, detail
		FROM ioc WHERE `+cond+` ORDER BY COALESCE(last_seen, first_seen) DESC NULLS LAST, id DESC
		LIMIT $`+strconv.Itoa(len(args)-1)+` OFFSET $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []IOC{}
	for rows.Next() {
		var i IOC
		var detail []byte
		if err := rows.Scan(&i.ID, &i.Type, &i.Value, &i.Source, &i.ThreatType, &i.Malware, &i.Confidence, &i.Reference, &i.FirstSeen, &i.LastSeen, &i.SyncedAt, &detail); err != nil {
			return nil, 0, err
		}
		_ = json.Unmarshal(detail, &i.Detail)
		out = append(out, i)
	}
	return out, total, rows.Err()
}

// IOCStats returns total counts plus a breakdown by type and by source.
func (s *Store) IOCStats(ctx context.Context) (total int, byType, bySource map[string]int, err error) {
	byType, bySource = map[string]int{}, map[string]int{}
	rows, err := s.pool.Query(ctx, `SELECT type, source, count(*) FROM ioc GROUP BY type, source`)
	if err != nil {
		return 0, nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var t, src string
		var n int
		if err := rows.Scan(&t, &src, &n); err != nil {
			return 0, nil, nil, err
		}
		byType[t] += n
		bySource[src] += n
		total += n
	}
	return total, byType, bySource, rows.Err()
}

// MatchIOC returns any indicators whose value exactly matches (to check an
// address or domain against known-malicious indicators).
func (s *Store) MatchIOC(ctx context.Context, value string) ([]IOC, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, type, value, source, threat_type, malware, confidence, reference, first_seen, last_seen, synced_at
		FROM ioc WHERE value = $1 ORDER BY last_seen DESC NULLS LAST`, value)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IOC{}
	for rows.Next() {
		var i IOC
		if err := rows.Scan(&i.ID, &i.Type, &i.Value, &i.Source, &i.ThreatType, &i.Malware, &i.Confidence, &i.Reference, &i.FirstSeen, &i.LastSeen, &i.SyncedAt); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// IOCInsights is the threat-intel overview: which malware families and threat
// types the indicators belong to, how many arrived per day, and how fresh and
// confident the feed is.
type IOCInsights struct {
	Malware        []IOCFamily  `json:"malware"`
	ThreatTypes    []NamedCount `json:"threat_types"`
	Daily          []NamedCount `json:"daily"` // name = YYYY-MM-DD, by first_seen, last 30 days
	New24h         int          `json:"new_24h"`
	New7d          int          `json:"new_7d"`
	HighConfidence int          `json:"high_confidence"` // confidence >= 75
	LastSynced     *time.Time   `json:"last_synced"`
}

type NamedCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// IOCFamily is a malware family with its indicator count split by type.
type IOCFamily struct {
	Name   string         `json:"name"`
	Count  int            `json:"count"`
	ByType map[string]int `json:"by_type"`
}

func (s *Store) IOCInsights(ctx context.Context) (*IOCInsights, error) {
	out := &IOCInsights{Malware: []IOCFamily{}, ThreatTypes: []NamedCount{}, Daily: []NamedCount{}}
	rows, err := s.pool.Query(ctx, `
		SELECT malware, type, count(*) FROM ioc
		WHERE malware <> '' AND malware IN (
			SELECT malware FROM ioc WHERE malware <> '' GROUP BY malware ORDER BY count(*) DESC LIMIT 12)
		GROUP BY 1, 2`)
	if err != nil {
		return nil, err
	}
	fam := map[string]*IOCFamily{}
	order := []string{}
	for rows.Next() {
		var m, t string
		var n int
		if err := rows.Scan(&m, &t, &n); err != nil {
			rows.Close()
			return nil, err
		}
		f, ok := fam[m]
		if !ok {
			f = &IOCFamily{Name: m, ByType: map[string]int{}}
			fam[m] = f
			order = append(order, m)
		}
		f.ByType[t] += n
		f.Count += n
	}
	rows.Close()
	for _, m := range order {
		out.Malware = append(out.Malware, *fam[m])
	}
	sort.Slice(out.Malware, func(i, j int) bool { return out.Malware[i].Count > out.Malware[j].Count })

	named := func(q string) ([]NamedCount, error) {
		rows, err := s.pool.Query(ctx, q)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		res := []NamedCount{}
		for rows.Next() {
			var c NamedCount
			if err := rows.Scan(&c.Name, &c.Count); err != nil {
				return nil, err
			}
			res = append(res, c)
		}
		return res, rows.Err()
	}
	if out.ThreatTypes, err = named(`SELECT threat_type, count(*) FROM ioc WHERE threat_type <> '' GROUP BY 1 ORDER BY 2 DESC LIMIT 8`); err != nil {
		return nil, err
	}
	if out.Daily, err = named(`
		SELECT to_char(d, 'YYYY-MM-DD'), COALESCE(n, 0)::int
		FROM generate_series(current_date - 29, current_date, interval '1 day') d
		LEFT JOIN (SELECT first_seen::date AS day, count(*) AS n FROM ioc WHERE first_seen >= current_date - 29 GROUP BY 1) c ON c.day = d::date
		ORDER BY d`); err != nil {
		return nil, err
	}
	err = s.pool.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE first_seen > now() - interval '24 hours'),
		       count(*) FILTER (WHERE first_seen > now() - interval '7 days'),
		       count(*) FILTER (WHERE confidence >= 75),
		       max(synced_at)
		FROM ioc`).Scan(&out.New24h, &out.New7d, &out.HighConfidence, &out.LastSynced)
	return out, err
}

func detailJSON(m map[string]any) []byte {
	if len(m) == 0 {
		return []byte("{}")
	}
	b, err := json.Marshal(m)
	if err != nil {
		return []byte("{}")
	}
	return b
}

// IOCDetail is one indicator with what it connects to: the same value from
// other feeds and other indicators of the same malware (IOCExtra adds the
// edition's links, ioc_*.go).
type IOCDetail struct {
	IOC
	OtherSources []IOC `json:"other_sources"`
	SameMalware  []IOC `json:"same_malware"`
	MalwareTotal int   `json:"malware_total"`
	IOCExtra
}

const iocCols = `id, type, value, source, threat_type, malware, confidence, reference, first_seen, last_seen, synced_at`

func (s *Store) iocRows(ctx context.Context, q string, args ...any) ([]IOC, error) {
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IOC{}
	for rows.Next() {
		var i IOC
		if err := rows.Scan(&i.ID, &i.Type, &i.Value, &i.Source, &i.ThreatType, &i.Malware, &i.Confidence, &i.Reference, &i.FirstSeen, &i.LastSeen, &i.SyncedAt); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// GetIOC returns one indicator with its connections, or nil when absent.
func (s *Store) GetIOC(ctx context.Context, id int64) (*IOCDetail, error) {
	var d IOCDetail
	var detail []byte
	err := s.pool.QueryRow(ctx, `SELECT `+iocCols+`, detail FROM ioc WHERE id = $1`, id).Scan(
		&d.ID, &d.Type, &d.Value, &d.Source, &d.ThreatType, &d.Malware, &d.Confidence, &d.Reference, &d.FirstSeen, &d.LastSeen, &d.SyncedAt, &detail)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(detail, &d.Detail)
	if d.OtherSources, err = s.iocRows(ctx, `SELECT `+iocCols+` FROM ioc WHERE value = $1 AND id <> $2`, d.Value, d.ID); err != nil {
		return nil, err
	}
	d.SameMalware = []IOC{}
	if d.Malware != "" && !strings.HasPrefix(d.Malware, "Unknown") {
		if d.SameMalware, err = s.iocRows(ctx, `SELECT `+iocCols+` FROM ioc WHERE malware = $1 AND id <> $2
			ORDER BY COALESCE(last_seen, first_seen) DESC NULLS LAST LIMIT 12`, d.Malware, d.ID); err != nil {
			return nil, err
		}
		if err = s.pool.QueryRow(ctx, `SELECT count(*) FROM ioc WHERE malware = $1`, d.Malware).Scan(&d.MalwareTotal); err != nil {
			return nil, err
		}
	}
	if err := s.iocExtra(ctx, &d); err != nil {
		return nil, err
	}
	return &d, nil
}

// iocFacetExpr is the SQL for each facet a type page breaks indicators down
// by; the keys are the only facet names the list filter accepts.
var iocFacetExpr = map[string]string{
	"port":       `detail->>'port'`,
	"country":    `COALESCE(detail->>'country', detail->>'origin_country')`,
	"asn":        `detail->>'as_name'`,
	"tld":        `lower(substring(value from '\.([A-Za-z0-9-]+)$'))`,
	"host":       `lower(split_part(split_part(split_part(value, '://', 2), '/', 1), ':', 1))`,
	"url_status": `detail->>'url_status'`,
	"file_type":  `detail->>'file_type'`,
	"algo":       `CASE length(value) WHEN 32 THEN 'MD5' WHEN 40 THEN 'SHA-1' WHEN 64 THEN 'SHA-256' ELSE 'Other' END`,
}

var iocTypeFacets = map[string][][2]string{
	"ip":     {{"port", "Ports"}, {"country", "Countries"}, {"asn", "Networks (ASN)"}, {"tag", "Tags"}},
	"domain": {{"tld", "Top-level domains"}, {"tag", "Tags"}},
	"url":    {{"host", "Hosts"}, {"url_status", "Status"}, {"tag", "Tags"}},
	"hash":   {{"file_type", "File types"}, {"algo", "Hash algorithm"}, {"country", "Submitted from"}, {"tag", "Tags"}},
}

// IOCFacets is the overview of one indicator type (or all, when typ is "").
type IOCFacets struct {
	Total          int             `json:"total"`
	New24h         int             `json:"new_24h"`
	New7d          int             `json:"new_7d"`
	HighConfidence int             `json:"high_confidence"`
	LastSynced     *time.Time      `json:"last_synced"`
	Daily          []NamedCount    `json:"daily"`
	Malware        []NamedCount    `json:"malware"`
	ThreatTypes    []NamedCount    `json:"threat_types"`
	Sources        []NamedCount    `json:"sources"`
	Groups         []IOCFacetGroup `json:"groups"`
	Types          []IOCTypeSum    `json:"types,omitempty"` // overview only
}

type IOCFacetGroup struct {
	Key   string       `json:"key"`
	Label string       `json:"label"`
	Items []NamedCount `json:"items"`
}

type IOCTypeSum struct {
	Type    string       `json:"type"`
	Count   int          `json:"count"`
	New7d   int          `json:"new_7d"`
	Malware []NamedCount `json:"malware"`
}

func (s *Store) IOCFacets(ctx context.Context, typ string) (*IOCFacets, error) {
	out := &IOCFacets{Groups: []IOCFacetGroup{}}
	where, args := "TRUE", []any{}
	if typ != "" {
		where, args = "type = $1", []any{typ}
	}
	named := func(q string, a ...any) ([]NamedCount, error) {
		rows, err := s.pool.Query(ctx, q, a...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		res := []NamedCount{}
		for rows.Next() {
			var c NamedCount
			if err := rows.Scan(&c.Name, &c.Count); err != nil {
				return nil, err
			}
			res = append(res, c)
		}
		return res, rows.Err()
	}
	err := s.pool.QueryRow(ctx, `
		SELECT count(*), count(*) FILTER (WHERE first_seen > now() - interval '24 hours'),
		       count(*) FILTER (WHERE first_seen > now() - interval '7 days'),
		       count(*) FILTER (WHERE confidence >= 75), max(synced_at)
		FROM ioc WHERE `+where, args...).Scan(&out.Total, &out.New24h, &out.New7d, &out.HighConfidence, &out.LastSynced)
	if err != nil {
		return nil, err
	}
	if out.Daily, err = named(`
		SELECT to_char(d, 'YYYY-MM-DD'), COALESCE(n, 0)::int
		FROM generate_series(current_date - 29, current_date, interval '1 day') d
		LEFT JOIN (SELECT first_seen::date AS day, count(*) AS n FROM ioc WHERE `+where+` AND first_seen >= current_date - 29 GROUP BY 1) c ON c.day = d::date
		ORDER BY d`, args...); err != nil {
		return nil, err
	}
	if out.Malware, err = named(`SELECT malware, count(*) FROM ioc WHERE `+where+` AND malware <> '' GROUP BY 1 ORDER BY 2 DESC LIMIT 12`, args...); err != nil {
		return nil, err
	}
	if out.ThreatTypes, err = named(`SELECT threat_type, count(*) FROM ioc WHERE `+where+` AND threat_type <> '' GROUP BY 1 ORDER BY 2 DESC LIMIT 8`, args...); err != nil {
		return nil, err
	}
	if out.Sources, err = named(`SELECT source, count(*) FROM ioc WHERE `+where+` GROUP BY 1 ORDER BY 2 DESC`, args...); err != nil {
		return nil, err
	}
	for _, f := range iocTypeFacets[typ] {
		var items []NamedCount
		if f[0] == "tag" {
			items, err = named(`SELECT t, count(*) FROM ioc, jsonb_array_elements_text(CASE WHEN jsonb_typeof(detail->'tags') = 'array' THEN detail->'tags' ELSE '[]' END) t
				WHERE `+where+` GROUP BY 1 ORDER BY 2 DESC LIMIT 12`, args...)
		} else {
			expr := iocFacetExpr[f[0]]
			items, err = named(`SELECT `+expr+`, count(*) FROM ioc WHERE `+where+` AND `+expr+` IS NOT NULL AND `+expr+` <> '' GROUP BY 1 ORDER BY 2 DESC LIMIT 10`, args...)
		}
		if err != nil {
			return nil, err
		}
		out.Groups = append(out.Groups, IOCFacetGroup{Key: f[0], Label: f[1], Items: items})
	}
	if typ == "" {
		rows, err := named(`SELECT type, count(*) FROM ioc GROUP BY 1`)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			t := IOCTypeSum{Type: r.Name, Count: r.Count}
			if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM ioc WHERE type = $1 AND first_seen > now() - interval '7 days'`, r.Name).Scan(&t.New7d); err != nil {
				return nil, err
			}
			if t.Malware, err = named(`SELECT malware, count(*) FROM ioc WHERE type = $1 AND malware <> '' AND malware NOT LIKE 'Unknown%' GROUP BY 1 ORDER BY 2 DESC LIMIT 3`, r.Name); err != nil {
				return nil, err
			}
			out.Types = append(out.Types, t)
		}
	}
	return out, nil
}

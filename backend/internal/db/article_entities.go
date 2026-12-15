package db

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// --- dictionary for entity extraction ---------------------------------------

type DictName struct {
	ID      string
	Name    string
	Aliases []string
	Type    string // IOC family: the indicator type most of its IOCs have
}

// EntityDictionary is the raw material for feeds.Dictionary: ATT&CK groups
// and software, threat-intel malware families, CVE vendors and technique
// names.
type EntityDictionary struct {
	Groups, Software, Families, Vendors []DictName
	Techniques                          map[string]string
}

func (s *Store) EntityDictionary(ctx context.Context) (*EntityDictionary, error) {
	d := &EntityDictionary{Techniques: map[string]string{}}
	scan := func(q string) ([]DictName, error) {
		rows, err := s.pool.Query(ctx, q)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []DictName
		for rows.Next() {
			var n DictName
			if err := rows.Scan(&n.ID, &n.Name, &n.Aliases, &n.Type); err != nil {
				return nil, err
			}
			out = append(out, n)
		}
		return out, rows.Err()
	}
	var err error
	if d.Groups, err = scan(`SELECT DISTINCT ON (id) id, name, aliases, '' FROM attack_group ORDER BY id, domain`); err != nil {
		return nil, err
	}
	if d.Software, err = scan(`SELECT DISTINCT ON (id) id, name, aliases, '' FROM attack_software ORDER BY id, domain`); err != nil {
		return nil, err
	}
	if d.Families, err = scan(`
		SELECT '', malware, '{}'::text[], mode() WITHIN GROUP (ORDER BY type)
		FROM ioc WHERE malware <> '' AND malware NOT LIKE 'Unknown%' GROUP BY malware HAVING count(*) >= 3`); err != nil {
		return nil, err
	}
	// Vendors with a real CVE footprint; the label without legal suffixes.
	if d.Vendors, err = scan(`
		SELECT vendor, regexp_replace(label, '[,]?\s+(Inc\.?|Corporation|Corp\.?|Ltd\.?|LLC|GmbH|AG|Co\.?|S\.A\.|Limited|Technologies|Software)$', '', 'i'), '{}'::text[], ''
		FROM vendor_stats WHERE cves >= 150 AND label <> ''`); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT id, name FROM attack_technique WHERE domain = 'enterprise'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		d.Techniques[id] = name
	}
	return d, rows.Err()
}

// --- tagging -------------------------------------------------------------------

type TagRow struct {
	ID                   int64
	Title, Summary, Body string
}

// ArticlesToTag returns articles tagged by an older extractor version.
func (s *Store) ArticlesToTag(ctx context.Context, version, limit int) ([]TagRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, title, COALESCE(summary, ''), COALESCE(body, '') FROM feed_article WHERE tag_version < $1 ORDER BY id DESC LIMIT $2`, version, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[TagRow])
}

// SetArticleEntities stores the entities for many articles at once.
func (s *Store) SetArticleEntities(ctx context.Context, ids []int64, entities [][]byte, version int) error {
	batch := &pgx.Batch{}
	for i, id := range ids {
		batch.Queue(`UPDATE feed_article SET entities = $2, tag_version = $3 WHERE id = $1`, id, entities[i], version)
	}
	return s.pool.SendBatch(ctx, batch).Close()
}

// --- facets ----------------------------------------------------------------------

type FacetCount struct {
	ID    string `json:"id,omitempty"`
	Name  string `json:"name"`
	Type  string `json:"type,omitempty"`
	Count int    `json:"count"`
}

type ArticleFacets struct {
	Total    int          `json:"total"`
	WithCVEs int          `json:"with_cves"`
	WithIOCs int          `json:"with_iocs"`
	WithKEV  int          `json:"with_kev"`
	Topics   []FacetCount `json:"topics"`
	Actors   []FacetCount `json:"actors"`
	Malware  []FacetCount `json:"malware"`
	Vendors  []FacetCount `json:"vendors"`
	Feeds    []FacetCount `json:"feeds"`
}

// ArticleFacets counts what the articles of the given feeds (since a time)
// mention: topics, actors, malware, vendors, and per-feed counts.
func (s *Store) ArticleFacets(ctx context.Context, feeds []string, since time.Time) (*ArticleFacets, error) {
	out := &ArticleFacets{}
	where := `feed = ANY($1) AND ` + articleDate + ` >= $2`
	err := s.pool.QueryRow(ctx, `
		SELECT count(*),
		       count(*) FILTER (WHERE cardinality(cve_ids) > 0),
		       count(*) FILTER (WHERE entities ? 'ips' OR entities ? 'domains' OR entities ? 'urls' OR entities ? 'hashes'),
		       count(*) FILTER (WHERE EXISTS (SELECT 1 FROM kev WHERE kev.cve_id = ANY(feed_article.cve_ids)))
		FROM feed_article WHERE `+where, feeds, since).Scan(&out.Total, &out.WithCVEs, &out.WithIOCs, &out.WithKEV)
	if err != nil {
		return nil, err
	}
	counts := func(q string) ([]FacetCount, error) {
		rows, err := s.pool.Query(ctx, q, feeds, since)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		res := []FacetCount{}
		for rows.Next() {
			var c FacetCount
			if err := rows.Scan(&c.ID, &c.Name, &c.Type, &c.Count); err != nil {
				return nil, err
			}
			res = append(res, c)
		}
		return res, rows.Err()
	}
	arr := func(k string) string {
		return `jsonb_array_elements(CASE WHEN jsonb_typeof(entities->'` + k + `') = 'array' THEN entities->'` + k + `' ELSE '[]' END)`
	}
	if out.Topics, err = counts(`SELECT '', t #>> '{}', '', count(*) FROM feed_article, ` + arr("topics") + ` t WHERE ` + where + ` GROUP BY 2 ORDER BY 4 DESC`); err != nil {
		return nil, err
	}
	if out.Actors, err = counts(`SELECT a->>'id', max(a->>'name'), '', count(*) FROM feed_article, ` + arr("actors") + ` a WHERE ` + where + ` GROUP BY 1 ORDER BY 4 DESC LIMIT 12`); err != nil {
		return nil, err
	}
	if out.Malware, err = counts(`SELECT COALESCE(max(m->>'id'), ''), m->>'name', COALESCE(max(m->>'type'), ''), count(*) FROM feed_article, ` + arr("malware") + ` m WHERE ` + where + ` GROUP BY 2 ORDER BY 4 DESC LIMIT 12`); err != nil {
		return nil, err
	}
	if out.Vendors, err = counts(`SELECT v->>'id', max(v->>'name'), '', count(*) FROM feed_article, ` + arr("vendors") + ` v WHERE ` + where + ` GROUP BY 1 ORDER BY 4 DESC LIMIT 15`); err != nil {
		return nil, err
	}
	if out.Feeds, err = counts(`SELECT feed, feed, '', count(*) FROM feed_article WHERE ` + where + ` GROUP BY 1 ORDER BY 4 DESC`); err != nil {
		return nil, err
	}
	return out, nil
}

// --- article detail ------------------------------------------------------------

type ArticleCVE struct {
	ID       string   `json:"id"`
	Title    *string  `json:"title"`
	Severity string   `json:"severity"`
	Score    *float64 `json:"score"`
	KEV      bool     `json:"kev"`
}

type ArticleProduct struct {
	Vendor       string `json:"vendor"`
	VendorLabel  string `json:"vendor_label"`
	Product      string `json:"product"`
	ProductLabel string `json:"product_label"`
	CVEs         int    `json:"cves"`
}

type ArticleIOC struct {
	ID      int64  `json:"id"`
	Type    string `json:"type"`
	Value   string `json:"value"`
	Malware string `json:"malware"`
}

type ArticleRef struct {
	ID        int64     `json:"id"`
	Feed      string    `json:"feed"`
	Title     string    `json:"title"`
	Published time.Time `json:"published"`
	FeedName  string    `json:"feed_name"`
	FeedKind  string    `json:"feed_kind"`
}

type ArticleDetail struct {
	ID         int64            `json:"id"`
	Feed       string           `json:"feed"`
	URL        string           `json:"url"`
	Title      string           `json:"title"`
	Summary    *string          `json:"summary"`
	Excerpt    string           `json:"excerpt"` // readable preview paragraphs ("" until the page is read)
	Published  time.Time        `json:"published"`
	Bookmarked bool             `json:"bookmarked"`
	Entities   json.RawMessage  `json:"entities"`
	CVEs       []ArticleCVE     `json:"cves"`
	Products   []ArticleProduct `json:"products"`
	KnownIOCs  []ArticleIOC     `json:"known_iocs"`
	Related    []ArticleRef     `json:"related"`
	FeedName   string           `json:"feed_name"`
	FeedKind   string           `json:"feed_kind"`
	ArticleExtra
}

func (s *Store) GetArticle(ctx context.Context, id int64) (*ArticleDetail, error) {
	d := &ArticleDetail{CVEs: []ArticleCVE{}, Products: []ArticleProduct{}, KnownIOCs: []ArticleIOC{}, Related: []ArticleRef{}}
	var cveIDs []string
	var body string
	err := s.pool.QueryRow(ctx, `
		SELECT id, feed, url, title, summary, COALESCE(preview, ''), `+articleDate+`, bookmarked_at IS NOT NULL, entities, cve_ids
		FROM feed_article WHERE id = $1`, id).Scan(&d.ID, &d.Feed, &d.URL, &d.Title, &d.Summary, &body, &d.Published, &d.Bookmarked, &d.Entities, &cveIDs)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	d.Excerpt = body
	var ent struct {
		IPs, Domains, URLs, Hashes []string
		Actors                     []struct{ ID string }
	}
	_ = json.Unmarshal(d.Entities, &ent)

	if len(cveIDs) > 0 {
		rows, err := s.pool.Query(ctx, `
			SELECT id, title, severity, COALESCE(cvss_v4_score, cvss_v3_score, cvss_v2_score)::float8, EXISTS (SELECT 1 FROM kev WHERE kev.cve_id = cve.id)
			FROM cve WHERE id = ANY($1) ORDER BY array_position($1, id) LIMIT 60`, cveIDs)
		if err != nil {
			return nil, err
		}
		if d.CVEs, err = pgx.CollectRows(rows, pgx.RowToStructByPos[ArticleCVE]); err != nil {
			return nil, err
		}
		rows, err = s.pool.Query(ctx, `
			SELECT vendor, max(vendor_label), product, max(product_label), count(DISTINCT cve_id)::int
			FROM cve_affected WHERE cve_id = ANY($1) AND vendor <> '' AND product <> ''
			GROUP BY vendor, product ORDER BY 5 DESC, 1, 3 LIMIT 24`, cveIDs)
		if err != nil {
			return nil, err
		}
		if d.Products, err = pgx.CollectRows(rows, pgx.RowToStructByPos[ArticleProduct]); err != nil {
			return nil, err
		}
		if err := s.articleExtra(ctx, d, cveIDs); err != nil {
			return nil, err
		}
	}
	values := append(append(append(append([]string{}, ent.IPs...), ent.Domains...), ent.URLs...), ent.Hashes...)
	if len(values) > 0 {
		rows, err := s.pool.Query(ctx, `SELECT DISTINCT ON (value) id, type, value, malware FROM ioc WHERE value = ANY($1) ORDER BY value, id`, values)
		if err != nil {
			return nil, err
		}
		if d.KnownIOCs, err = pgx.CollectRows(rows, pgx.RowToStructByPos[ArticleIOC]); err != nil {
			return nil, err
		}
	}
	actorIDs := []string{}
	for _, a := range ent.Actors {
		actorIDs = append(actorIDs, a.ID)
	}
	if len(cveIDs) > 0 || len(actorIDs) > 0 {
		rows, err := s.pool.Query(ctx, `
			SELECT id, feed, title, `+articleDate+`, '', '' FROM feed_article
			WHERE id <> $1 AND (
				(cardinality($2::text[]) > 0 AND cve_ids && $2 AND cardinality(cve_ids) <= 15)
				OR EXISTS (SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(entities->'actors') = 'array' THEN entities->'actors' ELSE '[]' END) a WHERE a->>'id' = ANY($3)))
			ORDER BY `+articleDate+` DESC LIMIT 8`, d.ID, cveIDs, actorIDs)
		if err != nil {
			return nil, err
		}
		if d.Related, err = pgx.CollectRows(rows, pgx.RowToStructByPos[ArticleRef]); err != nil {
			return nil, err
		}
	}
	return d, nil
}

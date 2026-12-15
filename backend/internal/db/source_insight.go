package db

import (
	"context"
	"sync"
	"time"
)

// Source insight: what each sync source has actually put into Pahredar,
// beyond a row count. A few labelled facts (coverage, what arrived lately)
// and the newest records it brought, each linking to the page that shows
// it. Computed on demand and cached for a few minutes, since the sources
// views poll.

// SourceFact is one labelled number about a source's data.
type SourceFact struct {
	Label string `json:"label"`
	Value int64  `json:"value"`
}

// SourceSample is one recent record a source brought in.
type SourceSample struct {
	Title string     `json:"title"`
	Sub   string     `json:"sub,omitempty"`
	Link  string     `json:"link,omitempty"` // internal path, or an http URL
	At    *time.Time `json:"at,omitempty"`
}

type SourceInsight struct {
	Facts  []SourceFact   `json:"facts"`
	Latest []SourceSample `json:"latest"`
}

type insightQuery struct {
	facts  [][2]string // label, scalar count query
	latest string      // rows of (title, sub, link, at)
}

// sourceInsights are the facts shown for each sync source. An edition may
// add its own (source_insight_*.go).
var sourceInsights = map[string]insightQuery{
	"hub-sync": {
		facts: [][2]string{
			{"CVEs", `SELECT count(*) FROM cve`},
			{"known exploited", `SELECT count(*) FROM kev`},
			{"news articles", `SELECT count(*) FROM feed_article`},
		},
	},
}

var insightCache struct {
	sync.Mutex
	at         time.Time
	data       map[string]SourceInsight
	refreshing bool
}

const insightTTL = 5 * time.Minute

// SourceInsights returns every source's facts and newest records. The
// first call computes them; later calls get the cached set and, once it is
// older than the TTL, trigger a background refresh. A query that fails (a
// table not there yet) is skipped, not fatal.
func (s *Store) SourceInsights(ctx context.Context) map[string]SourceInsight {
	insightCache.Lock()
	data, at := insightCache.data, insightCache.at
	if data != nil {
		if time.Since(at) >= insightTTL && !insightCache.refreshing {
			insightCache.refreshing = true
			go func() {
				bg, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
				defer cancel()
				fresh := s.computeInsights(bg)
				insightCache.Lock()
				insightCache.data, insightCache.at, insightCache.refreshing = fresh, time.Now(), false
				insightCache.Unlock()
			}()
		}
		insightCache.Unlock()
		return data
	}
	defer insightCache.Unlock()
	data = s.computeInsights(ctx)
	insightCache.data, insightCache.at = data, time.Now()
	return data
}

func (s *Store) computeInsights(ctx context.Context) map[string]SourceInsight {
	out := make(map[string]SourceInsight, len(sourceInsights))
	for src, q := range sourceInsights {
		in := SourceInsight{Facts: []SourceFact{}, Latest: []SourceSample{}}
		for _, f := range q.facts {
			var n int64
			if err := s.pool.QueryRow(ctx, f[1]).Scan(&n); err == nil {
				in.Facts = append(in.Facts, SourceFact{Label: f[0], Value: n})
			}
		}
		if q.latest != "" {
			if rows, err := s.pool.Query(ctx, q.latest); err == nil {
				for rows.Next() {
					var title, sub, link *string
					var at *time.Time
					if rows.Scan(&title, &sub, &link, &at) != nil || title == nil {
						continue
					}
					in.Latest = append(in.Latest, SourceSample{Title: *title, Sub: deref(sub), Link: deref(link), At: at})
				}
				rows.Close()
			}
		}
		out[src] = in
	}
	return out
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

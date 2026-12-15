package intel

import (
	"context"
	"sync"
	"time"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
)

// sourceFacts caches the per-source record counts and insights shown on the
// Data sync page and the dashboard. They are full-table counts over large
// tables (hundreds of thousands of CVEs, EPSS rows) and take seconds, so the
// request path serves the cached copy and refreshes it in the background once
// it is older than sourceFactsTTL. Only the very first call waits.
const sourceFactsTTL = 5 * time.Minute

type sourceFacts struct {
	mu         sync.Mutex
	records    map[string]int64
	insights   map[string]db.SourceInsight
	at         time.Time
	refreshing bool
}

var facts sourceFacts

func (s *Service) sourceFacts(ctx context.Context) (map[string]int64, map[string]db.SourceInsight) {
	facts.mu.Lock()
	if facts.at.IsZero() {
		facts.mu.Unlock()
		r, i := s.Store.SourceRecords(ctx), s.Store.SourceInsights(ctx)
		facts.mu.Lock()
		facts.records, facts.insights, facts.at = r, i, time.Now()
		facts.mu.Unlock()
		return r, i
	}
	r, i := facts.records, facts.insights
	if time.Since(facts.at) > sourceFactsTTL && !facts.refreshing {
		facts.refreshing = true
		go func() {
			bg, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			nr, ni := s.Store.SourceRecords(bg), s.Store.SourceInsights(bg)
			facts.mu.Lock()
			facts.records, facts.insights, facts.at, facts.refreshing = nr, ni, time.Now(), false
			facts.mu.Unlock()
		}()
	}
	facts.mu.Unlock()
	return r, i
}

// WarmSourceFacts fills the cache at startup so the first page view is fast.
func (s *Service) WarmSourceFacts(ctx context.Context) { s.sourceFacts(ctx) }

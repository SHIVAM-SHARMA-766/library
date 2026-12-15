package intel

import (
	"context"
	"sync"
	"time"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
)

const (
	// dashboardTTL is how old the dashboard may be before a view starts a
	// refresh in the background. It matches the page's own refetch interval.
	dashboardTTL = 5 * time.Minute
	// dashboardMaxAge is how old it may be and still be served; past it (no
	// views for a while) the view waits for fresh numbers.
	dashboardMaxAge = 30 * time.Minute
	dashboardLoad   = 2 * time.Minute
)

// dashboardCache keeps the last dashboard. It is the first thing every
// visitor loads, and computing it reads much of the CVE data.
type dashboardCache struct {
	load func(context.Context) (*db.Dashboard, error)

	loading sync.Mutex // held while computing, so there is one at a time
	mu      sync.Mutex // guards the fields below
	last    *db.Dashboard
	at      time.Time
	busy    bool // a background refresh is running
}

func (c *dashboardCache) get(ctx context.Context) (*db.Dashboard, error) {
	c.mu.Lock()
	last, age := c.last, time.Since(c.at)
	if last != nil && age < dashboardMaxAge {
		if age > dashboardTTL && !c.busy {
			c.busy = true
			go func() {
				_, _ = c.refresh(context.Background(), 0) // keep the old one on failure
				c.mu.Lock()
				c.busy = false
				c.mu.Unlock()
			}()
		}
		c.mu.Unlock()
		return last, nil
	}
	c.mu.Unlock()
	return c.refresh(ctx, dashboardTTL)
}

// refresh computes the dashboard, unless one younger than maxAge arrived
// while waiting for its turn. A visitor who leaves does not cancel the work:
// the next one needs it too.
func (c *dashboardCache) refresh(ctx context.Context, maxAge time.Duration) (*db.Dashboard, error) {
	c.loading.Lock()
	defer c.loading.Unlock()
	c.mu.Lock()
	last, age := c.last, time.Since(c.at)
	c.mu.Unlock()
	if last != nil && age < maxAge {
		return last, nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dashboardLoad)
	defer cancel()
	d, err := c.load(ctx)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.last, c.at = d, time.Now()
	c.mu.Unlock()
	return d, nil
}

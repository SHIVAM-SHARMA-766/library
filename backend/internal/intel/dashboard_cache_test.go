package intel

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
)

func TestDashboardCache(t *testing.T) {
	var loads atomic.Int32
	var fail atomic.Bool
	c := &dashboardCache{load: func(context.Context) (*db.Dashboard, error) {
		n := loads.Add(1)
		time.Sleep(5 * time.Millisecond)
		if fail.Load() {
			return nil, errors.New("down")
		}
		return &db.Dashboard{KEVTotal: int(n)}, nil
	}}
	setAge := func(d time.Duration) { c.mu.Lock(); c.at = time.Now().Add(-d); c.mu.Unlock() }
	get := func() int {
		d, err := c.get(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return d.KEVTotal
	}

	// Many first views share one load.
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() { _, _ = c.get(context.Background()) })
	}
	wg.Wait()
	if loads.Load() != 1 || get() != 1 {
		t.Fatalf("loads = %d, want 1", loads.Load())
	}

	// Stale: served at once, refreshed behind it.
	setAge(dashboardTTL + time.Minute)
	if got := get(); got != 1 {
		t.Errorf("stale view = %d, want the cached 1", got)
	}
	for deadline := time.Now().Add(2 * time.Second); get() != 2; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("background refresh never landed")
		}
	}

	// Too old: the view waits for fresh numbers, and sees a failure.
	setAge(dashboardMaxAge + time.Minute)
	if got := get(); got != 3 {
		t.Errorf("expired view = %d, want fresh 3", got)
	}
	setAge(dashboardMaxAge + time.Minute)
	fail.Store(true)
	if _, err := c.get(context.Background()); err == nil {
		t.Error("expired view with a failing load: want an error")
	}
}

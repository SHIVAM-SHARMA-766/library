package syncer

import (
	"context"
	"time"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
)

// SourceStats is the derived vendor/product/CWE rollups.
const SourceStats = "stats"

// RefreshStats recomputes the vendor/product aggregates and CWE counts. It
// is scheduled like a source so it shares locking, run logging, and retries.
func RefreshStats(ctx context.Context, store *db.Store, runner *Runner) error {
	plan := func(ctx context.Context) (string, error) {
		_, found, err := store.SyncCursor(ctx, SourceStats)
		if err != nil {
			return "", err
		}
		if !found {
			return KindBootstrap, nil
		}
		return KindIncremental, nil
	}
	return runner.Run(ctx, SourceStats, plan, func(ctx context.Context, run *Run) error {
		if err := store.RefreshStats(ctx); err != nil {
			return err
		}
		if err := store.RefreshCWECounts(ctx); err != nil {
			return err
		}
		return store.SetSyncCursor(ctx, SourceStats, time.Now().UTC().Format(time.RFC3339))
	})
}

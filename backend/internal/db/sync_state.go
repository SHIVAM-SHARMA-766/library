package db

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// SyncCursor returns a source's stored cursor; found is false if the source
// has never completed a run.
func (s *Store) SyncCursor(ctx context.Context, source string) (cursor string, found bool, err error) {
	var c *string
	err = s.pool.QueryRow(ctx, `SELECT cursor FROM sync_state WHERE source = $1`, source).Scan(&c)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && c == nil) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return *c, true, nil
}

func (s *Store) SetSyncCursor(ctx context.Context, source, cursor string) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO sync_state (source, cursor) VALUES ($1, $2)
		ON CONFLICT (source) DO UPDATE SET cursor = EXCLUDED.cursor`, source, cursor)
	return err
}

func (s *Store) StartRun(ctx context.Context, source, kind string) (int64, error) {
	var id int64
	err := s.pool.QueryRow(ctx, `
		INSERT INTO sync_run (source, kind, status) VALUES ($1, $2, 'running') RETURNING id`,
		source, kind).Scan(&id)
	return id, err
}

// FinishRun records a run's outcome; on success it also stamps
// sync_state.last_success_at.
func (s *Store) FinishRun(ctx context.Context, id int64, source string, inserted, updated, deleted int, runErr error) error {
	status, errText := "success", (*string)(nil)
	if runErr != nil {
		status = "failed"
		msg := runErr.Error()
		errText = &msg
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `
		UPDATE sync_run SET status = $2, finished_at = now(), inserted = $3, updated = $4, deleted = $5, error = $6
		WHERE id = $1`, id, status, inserted, updated, deleted, errText); err != nil {
		return err
	}
	if runErr == nil {
		if _, err := tx.Exec(ctx, `
			INSERT INTO sync_state (source, last_success_at) VALUES ($1, now())
			ON CONFLICT (source) DO UPDATE SET last_success_at = now()`, source); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// FailStaleRuns marks a source's runs left 'running' by a process that died
// mid-run as failed. Call only while holding the source's sync lock, which
// guarantees no live run exists.
func (s *Store) FailStaleRuns(ctx context.Context, source string) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE sync_run SET status = 'failed', finished_at = now(), error = 'interrupted: process exited during run'
		WHERE source = $1 AND status = 'running'`, source)
	return tag.RowsAffected(), err
}

type SyncState struct {
	Source        string     `json:"source"`
	Cursor        *string    `json:"cursor"`
	LastSuccessAt *time.Time `json:"last_success_at"`
}

// LastGoodRuns returns when each source last succeeded, leaving out sources
// whose newest run failed or was cut off: those are due again at once.
func (s *Store) LastGoodRuns(ctx context.Context) (map[string]time.Time, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT s.source, s.last_success_at FROM sync_state s
		WHERE s.last_success_at IS NOT NULL AND NOT EXISTS (
			SELECT 1 FROM sync_run r
			WHERE r.source = s.source AND r.status <> 'success' AND r.started_at > s.last_success_at)`)
	if err != nil {
		return nil, err
	}
	out := map[string]time.Time{}
	var source string
	var at time.Time
	_, err = pgx.ForEachRow(rows, []any{&source, &at}, func() error {
		out[source] = at
		return nil
	})
	return out, err
}

type SyncRun struct {
	ID         int64      `json:"id"`
	Source     string     `json:"source"`
	Kind       string     `json:"kind"`
	Status     string     `json:"status"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at"`
	Inserted   int        `json:"inserted"`
	Updated    int        `json:"updated"`
	Deleted    int        `json:"deleted"`
	Error      *string    `json:"error"`
}

// retiredSources are no longer synced; their old runs stay in the database but are
// never shown.
const retiredSources = `('oci')`

func (s *Store) SyncStates(ctx context.Context) ([]SyncState, error) {
	rows, err := s.pool.Query(ctx, `SELECT source, cursor, last_success_at FROM sync_state WHERE source NOT IN `+retiredSources+` ORDER BY source`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[SyncState])
}

func (s *Store) RecentRuns(ctx context.Context, limit int) ([]SyncRun, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, source, kind, status, started_at, finished_at, inserted, updated, deleted, error
		FROM sync_run WHERE source NOT IN `+retiredSources+` ORDER BY started_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[SyncRun])
}

// SourceRuns returns the last n runs of every source, newest first.
func (s *Store) SourceRuns(ctx context.Context, n int) (map[string][]SyncRun, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, source, kind, status, started_at, finished_at, inserted, updated, deleted, error FROM (
			SELECT *, row_number() OVER (PARTITION BY source ORDER BY started_at DESC) AS rn FROM sync_run WHERE source NOT IN `+retiredSources+`
		) r WHERE rn <= $1 ORDER BY source, started_at DESC`, n)
	if err != nil {
		return nil, err
	}
	runs, err := pgx.CollectRows(rows, pgx.RowToStructByPos[SyncRun])
	if err != nil {
		return nil, err
	}
	out := map[string][]SyncRun{}
	for _, r := range runs {
		out[r.Source] = append(out[r.Source], r)
	}
	return out, nil
}

// sourceRecords is how to count what each source holds; sources without an
// entry report no count. An edition may add its own (sync_state_*.go).
var sourceRecords = map[string]string{
	"hub-sync": `SELECT count(*) FROM cve`,
	"stats":    `SELECT count(*) FROM vendor_stats`,
}

// SourceRecords counts the rows each source holds. A failing count (a table
// not created yet) is left out rather than failing the whole call.
func (s *Store) SourceRecords(ctx context.Context) map[string]int64 {
	out := map[string]int64{}
	for src, q := range sourceRecords {
		var n int64
		if err := s.pool.QueryRow(ctx, q).Scan(&n); err == nil {
			out[src] = n
		}
	}
	return out
}

// SyncSchedule is a stored schedule override for a source.
type SyncSchedule struct {
	Source          string
	IntervalSeconds *int
	Paused          bool
	UpdatedAt       time.Time
	UpdatedBy       string
}

func (s *Store) SyncSchedules(ctx context.Context) ([]SyncSchedule, error) {
	rows, err := s.pool.Query(ctx, `SELECT source, interval_seconds, paused, updated_at, updated_by FROM sync_schedule`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[SyncSchedule])
}

// SaveSyncSchedule stores (or, with no interval and not paused, removes) a
// source's schedule override.
func (s *Store) SaveSyncSchedule(ctx context.Context, source string, intervalSeconds *int, paused bool, by string) error {
	if intervalSeconds == nil && !paused {
		_, err := s.pool.Exec(ctx, `DELETE FROM sync_schedule WHERE source = $1`, source)
		return err
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO sync_schedule (source, interval_seconds, paused, updated_at, updated_by) VALUES ($1, $2, $3, now(), $4)
		ON CONFLICT (source) DO UPDATE SET interval_seconds = EXCLUDED.interval_seconds, paused = EXCLUDED.paused, updated_at = now(), updated_by = EXCLUDED.updated_by`,
		source, intervalSeconds, paused, by)
	return err
}

// ClearSyncCursor forgets a source's cursor so its next run is a full
// (bootstrap) run; last_success_at is kept.
func (s *Store) ClearSyncCursor(ctx context.Context, source string) error {
	_, err := s.pool.Exec(ctx, `UPDATE sync_state SET cursor = NULL WHERE source = $1`, source)
	return err
}

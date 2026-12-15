package main

import (
	"context"
	"net"
	"net/http"
	"path/filepath"
	"time"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/bundle"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/config"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/hubsync"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/syncer"
)

// hubSyncTasks are the free edition's sync tasks: everything comes from
// the hub, and the stats are derived locally from it.
func hubSyncTasks(cfg config.Config, store *db.Store) ([]syncer.Task, *syncer.Runner) {
	runner := syncer.NewRunner(store)
	return []syncer.Task{
		{Name: hubsync.Source, Interval: cfg.HubSync.Interval, Fn: func(ctx context.Context) error {
			return runHubSync(ctx, cfg, store, runner)
		}},
		{Name: syncer.SourceStats, Interval: cfg.Intervals.Stats, Fn: func(ctx context.Context) error {
			return syncer.RefreshStats(ctx, store, runner)
		}},
	}, runner
}

func newHubClient(cfg config.Config, store *db.Store) (*hubsync.Client, error) {
	key, err := bundle.ParsePublicKey(cfg.HubSync.PublicKey)
	if err != nil {
		return nil, err
	}
	return &hubsync.Client{
		Pool: store.Pool(),
		HTTP: &http.Client{Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
		}},
		URL:      cfg.HubSync.URL,
		Key:      key,
		CacheDir: filepath.Join(cfg.DataDir, "hub"),
		Retries:  5,
		Wait:     5 * time.Second,
	}, nil
}

// runHubSync is one hub sync, recorded as a "hub-sync" run on the Data sync
// page: bootstrap while the install has nothing yet, incremental after.
func runHubSync(ctx context.Context, cfg config.Config, store *db.Store, runner *syncer.Runner) error {
	client, err := newHubClient(cfg, store)
	if err != nil {
		return err
	}
	return runner.Run(ctx, hubsync.Source, func(ctx context.Context) (string, error) {
		st, err := client.State(ctx)
		if err != nil {
			return "", err
		}
		if st.Seq == 0 {
			return syncer.KindBootstrap, nil
		}
		return syncer.KindIncremental, nil
	}, func(ctx context.Context, run *syncer.Run) error {
		m, err := client.Fetch(ctx)
		if err != nil {
			return err
		}
		res, err := client.Sync(ctx, m)
		run.Inserted, run.Deleted = int(res.Upserted), int(res.Deleted)
		return err
	})
}

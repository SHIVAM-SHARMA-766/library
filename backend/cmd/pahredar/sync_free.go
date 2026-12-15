package main

import (
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/config"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/hubsync"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/syncer"
)

// statsInputs: new hub data makes the stats stale.
var statsInputs = []string{hubsync.Source}

// syncTasks: every dataset comes from the hub (hubsync.go).
func syncTasks(cfg config.Config, store *db.Store, _ bool) ([]syncer.Task, *syncer.Runner) {
	return hubSyncTasks(cfg, store)
}

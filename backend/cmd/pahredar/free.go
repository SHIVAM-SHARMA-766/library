// The edition hooks: no further commands, tasks or background work.

package main

import (
	"context"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/config"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/jobs"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/scanner"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/syncer"
)

const editionUsage = ""

func editionCommand(string) (func(context.Context, config.Config, []string) error, bool) {
	return nil, false
}

func editionTasks(config.Config, *db.Store, *syncer.Runner) []syncer.Task { return nil }

func startEditionLoops(context.Context, config.Config, *db.Store, *jobs.Queue) {}

func scannerExtra(config.Config) scanner.ExtraConfig { return scanner.ExtraConfig{} }

func editionLocalCommand([]string) (bool, error) { return false, nil }

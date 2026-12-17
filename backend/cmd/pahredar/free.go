// The edition hooks: no further commands, tasks or background work.

package main

import (
	"context"

	"github.com/SHIVAM-SHARMA-766/library/backend/internal/config"
	"github.com/SHIVAM-SHARMA-766/library/backend/internal/db"
	"github.com/SHIVAM-SHARMA-766/library/backend/internal/syncer"
)

const editionUsage = ""

func editionCommand(string) (func(context.Context, config.Config, []string) error, bool) {
	return nil, false
}

func editionTasks(config.Config, *db.Store, *syncer.Runner) []syncer.Task { return nil }

func editionLocalCommand([]string) (bool, error) { return false, nil }

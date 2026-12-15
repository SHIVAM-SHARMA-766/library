package auth

import (
	"context"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
)

func scopeFor(context.Context, *db.Store, platform.Principal) platform.Scope { return platform.Scope{} }

func scopeFields(platform.Principal) map[string]any { return nil }

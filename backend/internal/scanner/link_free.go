package scanner

import (
	"context"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/scan"
)

// Link is empty: a scan stands on its own.
type Link struct{}

func (s *Service) afterScan(context.Context, TaskPayload, int64, *scan.Report) {}

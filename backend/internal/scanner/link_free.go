package scanner

import (
	"context"
	"net/http"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/scan"
)

// Link is empty: a scan stands on its own.
type Link struct{}

func requestLink(*http.Request) Link { return Link{} }

// readable is nil: every account may open every scan.
func (s *Service) readable(*http.Request) ([]int64, error) { return nil, nil }

func (s *Service) mayReadJob(*http.Request, TaskPayload) bool { return true }

func (s *Service) afterScan(context.Context, TaskPayload, int64, *scan.Report) {}

package scanner

import (
	"net/http"
	"time"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/scan"
)

// ExtraConfig is empty.
type ExtraConfig struct{}

func (s *Service) configure(ExtraConfig) {}

// scanRequest has no options beyond the target.
type scanRequest struct{}

func (s *Service) options(http.ResponseWriter, *http.Request, scanRequest) (scan.Options, bool) {
	return scan.Options{}, true
}

func reusable(scan.Options) bool { return true }

func scanTimeout(scan.Options) time.Duration { return 45 * time.Second }

func (s *Service) extraConfig(map[string]any) {}

// isVisitor is always false: a local install has no visitors.
func isVisitor(*http.Request) bool { return false }

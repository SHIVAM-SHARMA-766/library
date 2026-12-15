package scan

import "context"

// Options: a scan has no further checks.
type Options struct{}

// ExtraProgress and ExtraReport are empty.
type (
	ExtraProgress struct{}
	ExtraReport   struct{}
)

func (r *ExtraReport) nilEmpty() {}

type extraChecks struct{}

func (sc *Scanner) extraPhases(Options) []Phase { return nil }

func (sc *Scanner) runExtra(context.Context, Options, extraRun) {}

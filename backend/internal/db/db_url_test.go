package db

import "testing"

func TestWithoutPoolParams(t *testing.T) {
	for in, want := range map[string]string{
		"postgres://u:p@h:5432/d?sslmode=disable&pool_max_conns=50": "postgres://u:p@h:5432/d?sslmode=disable",
		"postgres://u:p@h/d?pool_max_conns=5&pool_min_conns=1":      "postgres://u:p@h/d",
		"postgres://u:p@h/d": "postgres://u:p@h/d",
	} {
		if got := withoutPoolParams(in); got != want {
			t.Errorf("withoutPoolParams(%q) = %q, want %q", in, got, want)
		}
	}
}

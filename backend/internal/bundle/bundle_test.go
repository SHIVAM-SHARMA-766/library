package bundle

import (
	"fmt"
	"testing"
)

func seqs(rs []Release) []int64 {
	out := []int64{}
	for _, r := range rs {
		out = append(out, r.Seq)
	}
	return out
}

func TestPlan(t *testing.T) {
	m := &Manifest{Format: 1, Seq: 12, Snapshot: &Release{Seq: 9}, Deltas: []Release{{Seq: 6}, {Seq: 7}, {Seq: 8}, {Seq: 9}, {Seq: 10}, {Seq: 11}, {Seq: 12}}}
	cases := []struct {
		have     int64
		snapshot bool
		deltas   string
	}{
		{0, true, "[10 11 12]"},          // empty install: snapshot, then the deltas after it
		{3, true, "[10 11 12]"},          // too far behind the chain
		{5, false, "[6 7 8 9 10 11 12]"}, // the chain reaches back to 6
		{10, false, "[11 12]"},
		{12, false, "[]"},
	}
	for _, c := range cases {
		snap, deltas, err := m.Plan(c.have)
		if err != nil {
			t.Fatalf("have %d: %v", c.have, err)
		}
		if (snap != nil) != c.snapshot {
			t.Errorf("have %d: snapshot = %v, want %v", c.have, snap != nil, c.snapshot)
		}
		if got := fmt.Sprint(seqs(deltas)); got != c.deltas {
			t.Errorf("have %d: deltas = %s, want %s", c.have, got, c.deltas)
		}
	}

	gap := &Manifest{Format: 1, Seq: 4, Snapshot: &Release{Seq: 1}, Deltas: []Release{{Seq: 2}, {Seq: 4}}}
	if _, _, err := gap.Plan(1); err == nil {
		t.Error("a gap in the delta chain must fail")
	}
	first := &Manifest{Format: 1, Seq: 1, Snapshot: &Release{Seq: 1}}
	if snap, deltas, err := first.Plan(0); err != nil || snap == nil || len(deltas) != 0 {
		t.Errorf("first publish: snapshot only; got %v %v %v", snap, deltas, err)
	}
}

func TestSafePath(t *testing.T) {
	for p, want := range map[string]bool{
		"deltas/3/cve.csv.zst": true,
		"../etc/passwd":        false,
		"/abs":                 false,
		"a//b":                 false,
		"a/./b":                false,
		`a\b`:                  false,
		"":                     false,
	} {
		if SafePath(p) != want {
			t.Errorf("SafePath(%q) = %v", p, !want)
		}
	}
}

// Package bundle is the format the hub at pahredar.dev2ops.in publishes its
// data in, and that installs sync from.
//
// A hub directory holds:
//
//	manifest.json             what is published (Manifest)
//	manifest.json.sig         base64 ed25519 signature of manifest.json
//	snapshots/<seq>/<t>.csv.zst      every row of table t as of seq
//	deltas/<seq>/<t>.csv.zst         rows of t changed in seq
//	deltas/<seq>/<t>.keys.csv.zst    every key of t at seq (only when rows were deleted)
//
// Each file is zstd-compressed CSV with a header row. Publishing is a chain
// of sequence numbers: delta n holds the rows changed since delta n-1, and a
// snapshot at seq n is the whole state after delta n. A client at seq c
// applies every listed delta above c when the chain reaches back to c+1;
// otherwise it loads the snapshot and then the deltas above it.
package bundle

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Format is the bundle format version. A client refuses a manifest with a
// newer format.
const Format = 1

// File names inside a hub directory.
const (
	ManifestName  = "manifest.json"
	SignatureName = "manifest.json.sig"
)

// Kinds of table file.
const (
	KindRows = "rows" // rows to upsert (all rows, in a snapshot)
	KindKeys = "keys" // every key the table has; rows with other keys are deleted
)

// Manifest lists what the hub has published.
type Manifest struct {
	Format int `json:"format"`
	// Schema is the hub's migration version. Columns are named per file, so
	// a client on another schema version loads the columns both sides have.
	Schema    int64     `json:"schema"`
	Generated time.Time `json:"generated_at"`
	// Seq is the newest published sequence number.
	Seq      int64    `json:"seq"`
	Snapshot *Release `json:"snapshot,omitempty"`
	// Deltas are in ascending seq order, contiguous, newest last.
	Deltas []Release `json:"deltas"`
	// Notices are the data sources' licences and the attribution each one
	// asks for. A client must show them where it shows the data.
	Notices []Notice `json:"notices,omitempty"`
}

// Notice is one data source's licence and required attribution.
type Notice struct {
	Source  string   `json:"source"`
	Tables  []string `json:"tables"`
	License string   `json:"license"`
	URL     string   `json:"url"`
	Notice  string   `json:"notice,omitempty"`
}

// Release is one snapshot or delta.
type Release struct {
	Seq     int64     `json:"seq"`
	Created time.Time `json:"created_at"`
	Files   []File    `json:"files"`
}

// File is one table file of a release.
type File struct {
	Table   string   `json:"table"`
	Kind    string   `json:"kind"`
	Path    string   `json:"path"` // relative to the hub directory
	SHA256  string   `json:"sha256"`
	Size    int64    `json:"size"`
	Rows    int64    `json:"rows"`
	Columns []string `json:"columns"`
	Key     []string `json:"key"`
}

// Plan returns what a client at seq have must download to reach m.Seq: the
// snapshot (nil when the delta chain reaches back far enough) and the deltas
// to apply after it, in order. have is 0 for an empty install.
func (m *Manifest) Plan(have int64) (snapshot *Release, deltas []Release, err error) {
	if have >= m.Seq {
		return nil, nil, nil
	}
	from := have
	if have <= 0 || len(m.Deltas) == 0 || m.Deltas[0].Seq > have+1 {
		if m.Snapshot == nil {
			return nil, nil, errors.New("hub has no snapshot and its deltas do not reach this install's state")
		}
		snapshot, from = m.Snapshot, m.Snapshot.Seq
	}
	next := from + 1
	for _, d := range m.Deltas {
		if d.Seq <= from {
			continue
		}
		if d.Seq != next {
			return nil, nil, fmt.Errorf("hub delta chain has a gap: expected seq %d, found %d", next, d.Seq)
		}
		deltas = append(deltas, d)
		next++
	}
	if next-1 != m.Seq {
		return nil, nil, fmt.Errorf("hub deltas end at seq %d but the manifest is at %d", next-1, m.Seq)
	}
	return snapshot, deltas, nil
}

// Validate checks a manifest's shape before a client trusts its paths.
func (m *Manifest) Validate() error {
	if m.Format < 1 || m.Format > Format {
		return fmt.Errorf("unsupported bundle format %d (this build reads up to %d)", m.Format, Format)
	}
	rels := m.Deltas
	if m.Snapshot != nil {
		rels = append([]Release{*m.Snapshot}, rels...)
	}
	for _, r := range rels {
		for _, f := range r.Files {
			if !SafePath(f.Path) {
				return fmt.Errorf("unsafe file path %q", f.Path)
			}
			if f.Kind != KindRows && f.Kind != KindKeys {
				return fmt.Errorf("unknown file kind %q", f.Kind)
			}
			if len(f.SHA256) != 64 || len(f.Columns) == 0 || len(f.Key) == 0 {
				return fmt.Errorf("incomplete entry for %s", f.Path)
			}
		}
	}
	return nil
}

// SafePath reports whether p is a plain relative path under the hub
// directory (no "..", no absolute path, no backslashes).
func SafePath(p string) bool {
	if p == "" || strings.HasPrefix(p, "/") || strings.Contains(p, "\\") {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

// ParsePublicKey decodes a base64 ed25519 public key.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("not a base64 ed25519 public key")
	}
	return ed25519.PublicKey(b), nil
}

// Verify checks a base64 signature of a manifest's bytes.
func Verify(key ed25519.PublicKey, manifest, sig []byte) error {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || !ed25519.Verify(key, manifest, raw) {
		return errors.New("manifest signature does not verify")
	}
	return nil
}

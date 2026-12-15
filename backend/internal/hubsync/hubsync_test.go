package hubsync

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/bundle"
)

func fileEntry(path string, body []byte) bundle.File {
	sum := sha256.Sum256(body)
	return bundle.File{Table: "kev", Kind: bundle.KindRows, Path: path, SHA256: hex.EncodeToString(sum[:]),
		Size: int64(len(body)), Columns: []string{"cve_id"}, Key: []string{"cve_id"}}
}

// hubServer serves files; the first request for each path is cut off after
// cut bytes when cut > 0, to exercise resuming.
func hubServer(t *testing.T, files map[string][]byte, cut int) (*httptest.Server, *atomic.Int32) {
	var ranged atomic.Int32
	seen := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := files[strings.TrimPrefix(r.URL.Path, "/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Range") != "" {
			ranged.Add(1)
		}
		if cut > 0 && !seen[r.URL.Path] {
			seen[r.URL.Path] = true
			w.Header().Set("Content-Length", "999999")
			w.Write(body[:cut])
			return // the client sees an unexpected EOF
		}
		http.ServeContent(w, r, "", time.Time{}, strings.NewReader(string(body)))
	}))
	t.Cleanup(srv.Close)
	return srv, &ranged
}

// sign is the hub's signature format: base64 ed25519 and a newline.
func sign(key ed25519.PrivateKey, body []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, body)) + "\n")
}

func TestFetchVerifiesSignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	m := bundle.Manifest{Format: bundle.Format, Seq: 1, Snapshot: &bundle.Release{Seq: 1}}
	body, _ := json.Marshal(m)
	files := map[string][]byte{bundle.ManifestName: body, bundle.SignatureName: sign(priv, body)}
	srv, _ := hubServer(t, files, 0)
	c := &Client{URL: srv.URL, Key: pub}
	got, err := c.Fetch(context.Background())
	if err != nil || got.Seq != 1 {
		t.Fatalf("Fetch = %+v, %v", got, err)
	}

	files[bundle.ManifestName] = []byte(strings.Replace(string(body), `"seq":1`, `"seq":2`, 1))
	if _, err := c.Fetch(context.Background()); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("tampered manifest: err = %v, want a signature error", err)
	}

	other, _, _ := ed25519.GenerateKey(rand.Reader)
	files[bundle.ManifestName] = body
	if _, err := (&Client{URL: srv.URL, Key: other}).Fetch(context.Background()); err == nil {
		t.Fatal("manifest signed by another key was accepted")
	}
}

func TestDownloadResumesAndVerifies(t *testing.T) {
	body := []byte(strings.Repeat("CVE-2024-0001\n", 500))
	srv, ranged := hubServer(t, map[string][]byte{"snapshots/1/kev.csv.zst": body}, 100)
	c := &Client{URL: srv.URL, CacheDir: t.TempDir(), Retries: 2, Wait: time.Millisecond}
	f := fileEntry("snapshots/1/kev.csv.zst", body)
	path, err := c.download(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(path)
	if string(got) != string(body) {
		t.Fatal("downloaded file differs from the served one")
	}
	if ranged.Load() == 0 {
		t.Error("the retry did not resume with a Range request")
	}
	// A cached file that still matches is reused without a request.
	srv.Close()
	if _, err := c.download(context.Background(), f); err != nil {
		t.Fatalf("cached file not reused: %v", err)
	}
}

func TestDownloadRejectsWrongChecksum(t *testing.T) {
	body := []byte("served bytes")
	srv, _ := hubServer(t, map[string][]byte{"deltas/2/kev.csv.zst": body}, 0)
	dir := t.TempDir()
	c := &Client{URL: srv.URL, CacheDir: dir}
	f := fileEntry("deltas/2/kev.csv.zst", []byte("signed bytes"))
	f.Size = int64(len(body))
	if _, err := c.download(context.Background(), f); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("err = %v, want a checksum error", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "deltas/2/kev.csv.zst")); !os.IsNotExist(err) {
		t.Error("a file that failed its checksum was kept")
	}
}

func TestCheckRefusesUnknownTables(t *testing.T) {
	c := &Client{}
	ok := bundle.Release{Seq: 1, Files: []bundle.File{fileEntry("a", nil)}}
	if err := c.check(ok); err != nil {
		t.Fatalf("kev refused: %v", err)
	}
	bad := ok
	bad.Files = []bundle.File{{Table: "app_user", Columns: []string{"id"}, Key: []string{"id"}}}
	if err := c.check(bad); err == nil {
		t.Fatal("a release writing to app_user was accepted")
	}
	nokey := ok
	nokey.Files = []bundle.File{{Table: "kev", Columns: []string{"notes"}, Key: []string{"cve_id"}}}
	if err := c.check(nokey); err == nil {
		t.Fatal("a file without its key column was accepted")
	}
}

func TestNeed(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	url := "https://hub.example"
	m := &bundle.Manifest{Seq: 10, Generated: t0}
	cases := []struct {
		name  string
		st    State
		have  int64
		stale bool
	}{
		{"new install", State{}, 0, false},
		{"behind", State{URL: url, Seq: 7, Generated: ptr(t0.Add(-time.Hour))}, 7, false},
		{"other hub", State{URL: "https://old.example", Seq: 7}, 0, false},
		{"ahead of a rebuilt hub", State{URL: url, Seq: 40, Generated: ptr(t0.Add(-time.Hour))}, 0, false},
		{"older manifest", State{URL: url, Seq: 9, Generated: ptr(t0.Add(time.Hour))}, 9, true},
	}
	for _, tc := range cases {
		have, stale := Need(tc.st, url, m)
		if have != tc.have || stale != tc.stale {
			t.Errorf("%s: Need = %d, %v; want %d, %v", tc.name, have, stale, tc.have, tc.stale)
		}
	}
}

func ptr[T any](v T) *T { return &v }

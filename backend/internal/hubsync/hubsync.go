// Package hubsync keeps an install's data in step with the hub at
// pahredar.dev2ops.in, instead of syncing each upstream source itself. The
// format is internal/bundle.
//
// One sync:
//  1. downloads manifest.json and its signature and checks the signature
//     against the hub's public key, so nothing unsigned is ever applied;
//  2. asks the manifest what this install needs (a snapshot when it is new
//     or too far behind, then the deltas after it);
//  3. downloads each file into the cache directory, resuming partial files,
//     and checks its size and SHA-256 against the signed manifest;
//  4. applies each release in one transaction, which also records the
//     release's seq, so a failure leaves the install at its previous state.
//
// Releases only write to Tables. Within a release, every file is first
// loaded into a temporary table; then rows the hub no longer has are deleted
// (children before parents, so foreign keys hold), then the rows are
// upserted (parents first). Deleting first lets a row whose key changed
// replace its old row without tripping a unique constraint.
package hubsync

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/klauspost/compress/zstd"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/bundle"
)

// Source is the sync source name hub syncs run under.
const Source = "hub-sync"

// Tables are the only tables a hub release may write to, whatever its
// manifest lists.
var Tables = []string{
	"cve", "cve_affected", "kev", "epss", "epss_history", "exploit", "debian_status",
	"detection_rule", "cwe", "cwe_diagram", "cwe_count", "capec",
	"attack_mapping", "attack_tactic", "attack_technique", "attack_group", "attack_software",
	"attack_mitigation", "attack_campaign", "attack_datasource", "attack_control", "attack_d3fend",
	"d3fend_technique", "car_analytic", "asvs_requirement", "masvs_control", "wstg_test",
	"opencre_topic", "csf_element", "framework_control", "advisory", "ioc", "feed_article",
}

// maxManifest caps how much of a manifest or signature is read.
const maxManifest = 32 << 20

// Client syncs from one hub.
type Client struct {
	Pool     *pgxpool.Pool
	HTTP     *http.Client
	URL      string // the hub's base URL, without a trailing slash
	Key      ed25519.PublicKey
	CacheDir string // downloads land here until their release is applied
	Log      *slog.Logger
	// Retries is how many times a file download is retried (resuming) after
	// a failure; Wait is the pause before the first retry, doubled each time.
	Retries int
	Wait    time.Duration
}

// State is what this install has applied from the hub.
type State struct {
	URL       string          `json:"url"`
	Seq       int64           `json:"seq"`
	Schema    int64           `json:"schema"`
	Generated *time.Time      `json:"generated_at"`
	Applied   *time.Time      `json:"applied_at"`
	Notices   []bundle.Notice `json:"notices"`
}

// Result is what one sync did.
type Result struct {
	Seq      int64 // the seq the install is at afterwards
	Snapshot bool  // a snapshot was loaded
	Releases int   // releases applied
	Upserted int64
	Deleted  int64
}

func (c *Client) log() *slog.Logger {
	if c.Log != nil {
		return c.Log
	}
	return slog.Default()
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

// State reads this install's hub state; Seq is 0 when nothing was applied.
func (c *Client) State(ctx context.Context) (State, error) {
	var s State
	var notices []byte
	err := c.Pool.QueryRow(ctx, `SELECT url, seq, schema, generated_at, applied_at, notices FROM hub_state`).
		Scan(&s.URL, &s.Seq, &s.Schema, &s.Generated, &s.Applied, &notices)
	if errors.Is(err, pgx.ErrNoRows) {
		return State{URL: c.URL, Notices: []bundle.Notice{}}, nil
	}
	if err != nil {
		return State{}, err
	}
	if err := json.Unmarshal(notices, &s.Notices); err != nil {
		return State{}, err
	}
	return s, nil
}

// Fetch downloads the manifest, checks its signature and shape, and returns it.
func (c *Client) Fetch(ctx context.Context) (*bundle.Manifest, error) {
	body, err := c.get(ctx, bundle.ManifestName)
	if err != nil {
		return nil, err
	}
	sig, err := c.get(ctx, bundle.SignatureName)
	if err != nil {
		return nil, err
	}
	if err := bundle.Verify(c.Key, body, sig); err != nil {
		return nil, fmt.Errorf("%s: %w (is HUB_PUBLIC_KEY the hub's key?)", c.URL, err)
	}
	var m bundle.Manifest
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, fmt.Errorf("read manifest: %w", err)
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

func (c *Client) get(ctx context.Context, name string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.URL+"/"+name, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := c.http().Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch %s: %s", name, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxManifest+1))
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", name, err)
	}
	if len(b) > maxManifest {
		return nil, fmt.Errorf("fetch %s: larger than %d bytes", name, maxManifest)
	}
	return b, nil
}

// Need returns the seq this install should plan from for m: its own seq, or
// 0 (load the snapshot) when it has nothing, follows another hub, or is
// ahead of the hub (the hub was rebuilt). stale reports a manifest older
// than the one already applied (a cache serving an old copy): skip it.
func Need(st State, url string, m *bundle.Manifest) (have int64, stale bool) {
	if st.Seq == 0 || st.URL != url {
		return 0, false
	}
	if st.Generated != nil && m.Generated.Before(*st.Generated) {
		return st.Seq, true
	}
	if m.Seq < st.Seq {
		return 0, false
	}
	return st.Seq, false
}

// Sync brings this install up to the hub's manifest m.
func (c *Client) Sync(ctx context.Context, m *bundle.Manifest) (Result, error) {
	st, err := c.State(ctx)
	if err != nil {
		return Result{}, err
	}
	have, stale := Need(st, c.URL, m)
	if stale {
		c.log().Warn("hub manifest is older than the one applied; skipping", "hub", m.Generated, "applied", st.Generated)
		return Result{Seq: st.Seq}, nil
	}
	snap, deltas, err := m.Plan(have)
	if err != nil {
		return Result{}, err
	}
	res := Result{Seq: have}
	if snap == nil && len(deltas) == 0 {
		// Up to date; still take the manifest's notices.
		return res, c.saveState(ctx, c.Pool, m, have)
	}
	var plan []bundle.Release
	if snap != nil {
		plan = append(plan, *snap)
		res.Snapshot = true
	}
	plan = append(plan, deltas...)
	for i, r := range plan {
		full := i == 0 && snap != nil
		if err := c.check(r); err != nil {
			return res, err
		}
		paths := make([]string, len(r.Files))
		for j, f := range r.Files {
			if paths[j], err = c.download(ctx, f); err != nil {
				return res, err
			}
		}
		up, del, err := c.apply(ctx, m, r, full, paths)
		if err != nil {
			return res, fmt.Errorf("apply release %d: %w", r.Seq, err)
		}
		res.Seq, res.Releases = r.Seq, res.Releases+1
		res.Upserted += up
		res.Deleted += del
		c.log().Info("hub release applied", "seq", r.Seq, "snapshot", full, "upserted", up, "deleted", del)
		for _, p := range paths {
			os.Remove(p)
		}
	}
	return res, nil
}

// check refuses a release that names a table outside Tables or a file
// whose key is missing from its columns.
func (c *Client) check(r bundle.Release) error {
	for _, f := range r.Files {
		if !slices.Contains(Tables, f.Table) {
			return fmt.Errorf("release %d writes to table %q, which hub sync does not accept", r.Seq, f.Table)
		}
		for _, k := range f.Key {
			if !slices.Contains(f.Columns, k) {
				return fmt.Errorf("release %d: %s has key column %q but does not send it", r.Seq, f.Path, k)
			}
		}
	}
	return nil
}

// download fetches one file into the cache, resuming a partial download,
// and returns its path once its size and SHA-256 match the manifest.
func (c *Client) download(ctx context.Context, f bundle.File) (string, error) {
	dst := filepath.Join(c.CacheDir, filepath.FromSlash(f.Path))
	if matches(dst, f) == nil {
		return dst, nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return "", err
	}
	part := dst + ".part"
	wait := c.Wait
	var err error
	for attempt := 0; ; attempt++ {
		if err = c.fetchTo(ctx, f, part); err == nil {
			break
		}
		if ctx.Err() != nil || attempt >= c.Retries {
			return "", fmt.Errorf("download %s: %w", f.Path, err)
		}
		c.log().Warn("hub download interrupted; resuming", "file", f.Path, "attempt", attempt+1, "err", err)
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(wait):
		}
		wait *= 2
	}
	if err := matches(part, f); err != nil {
		os.Remove(part)
		return "", fmt.Errorf("download %s: %w", f.Path, err)
	}
	return dst, os.Rename(part, dst)
}

// fetchTo appends the rest of f to part (or starts it over).
func (c *Client) fetchTo(ctx context.Context, f bundle.File, part string) error {
	out, err := os.OpenFile(part, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	defer out.Close()
	have, err := out.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	if have > f.Size {
		have = 0
	}
	if have == f.Size {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.URL+"/"+f.Path, nil)
	if err != nil {
		return err
	}
	if have > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", have))
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusPartialContent && have > 0:
	case resp.StatusCode == http.StatusOK:
		have = 0
	default:
		return fmt.Errorf("%s", resp.Status)
	}
	if err := out.Truncate(have); err != nil {
		return err
	}
	if _, err := out.Seek(have, io.SeekStart); err != nil {
		return err
	}
	n, err := io.Copy(out, io.LimitReader(resp.Body, f.Size-have))
	if err != nil {
		return err
	}
	if have+n != f.Size {
		return fmt.Errorf("got %d of %d bytes", have+n, f.Size)
	}
	return nil
}

// matches checks a downloaded file against its manifest entry.
func matches(path string, f bundle.File) error {
	in, err := os.Open(path)
	if err != nil {
		return err
	}
	defer in.Close()
	h := sha256.New()
	n, err := io.Copy(h, in)
	if err != nil {
		return err
	}
	if n != f.Size {
		return fmt.Errorf("size %d, manifest says %d", n, f.Size)
	}
	if hex.EncodeToString(h.Sum(nil)) != f.SHA256 {
		return errors.New("checksum does not match the signed manifest")
	}
	return nil
}

type loaded struct {
	file   bundle.File
	tmp    string
	common []string // columns both the file and this install's table have
}

// apply loads one release in a single transaction and records its seq.
// full means a snapshot: rows missing from it are deleted.
func (c *Client) apply(ctx context.Context, m *bundle.Manifest, r bundle.Release, full bool, paths []string) (upserted, deleted int64, err error) {
	tx, err := c.Pool.Begin(ctx)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	var files []loaded
	for i, f := range r.Files {
		l, err := load(ctx, tx, f, fmt.Sprintf("hub_in_%d", i), paths[i])
		if err != nil {
			return 0, 0, err
		}
		files = append(files, l)
	}
	// Deletes, children before parents. A snapshot's rows and a delta's key
	// list both hold every key the hub has.
	for i := len(files) - 1; i >= 0; i-- {
		l := files[i]
		if l.file.Kind != bundle.KindKeys && !full {
			continue
		}
		match := make([]string, len(l.file.Key))
		for j, k := range l.file.Key {
			q := pgx.Identifier{k}.Sanitize()
			match[j] = "s." + q + " = t." + q
		}
		tag, err := tx.Exec(ctx, fmt.Sprintf("DELETE FROM %s t WHERE NOT EXISTS (SELECT 1 FROM %s s WHERE %s)",
			pgx.Identifier{l.file.Table}.Sanitize(), l.tmp, strings.Join(match, " AND ")))
		if err != nil {
			return 0, 0, fmt.Errorf("delete from %s: %w", l.file.Table, err)
		}
		deleted += tag.RowsAffected()
	}
	// Upserts, parents first.
	for _, l := range files {
		if l.file.Kind != bundle.KindRows {
			continue
		}
		cols := quoteAll(l.common)
		keys := quoteAll(l.file.Key)
		var set []string
		for _, col := range l.common {
			if !slices.Contains(l.file.Key, col) {
				q := pgx.Identifier{col}.Sanitize()
				set = append(set, q+" = EXCLUDED."+q)
			}
		}
		conflict := "DO NOTHING"
		if len(set) > 0 {
			conflict = "DO UPDATE SET " + strings.Join(set, ", ")
		}
		tag, err := tx.Exec(ctx, fmt.Sprintf("INSERT INTO %s (%s) OVERRIDING SYSTEM VALUE SELECT %s FROM %s ON CONFLICT (%s) %s",
			pgx.Identifier{l.file.Table}.Sanitize(), cols, cols, l.tmp, keys, conflict))
		if err != nil {
			return 0, 0, fmt.Errorf("upsert into %s: %w", l.file.Table, err)
		}
		upserted += tag.RowsAffected()
	}
	if err := c.saveState(ctx, tx, m, r.Seq); err != nil {
		return 0, 0, err
	}
	return upserted, deleted, tx.Commit(ctx)
}

// load copies one file into a temporary table with the file's columns:
// those this install has keep its types, the rest (a newer hub schema) are
// text and ignored.
func load(ctx context.Context, tx pgx.Tx, f bundle.File, tmp, path string) (loaded, error) {
	l := loaded{file: f, tmp: tmp}
	rows, err := tx.Query(ctx, `
		SELECT attname FROM pg_attribute
		WHERE attrelid = to_regclass('public.' || $1) AND attnum > 0 AND NOT attisdropped AND attgenerated = ''`, f.Table)
	if err != nil {
		return l, err
	}
	local, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return l, err
	}
	if len(local) == 0 {
		return l, fmt.Errorf("table %s does not exist here; is this install's schema older than the hub's?", f.Table)
	}
	var extra []string
	for _, col := range f.Columns {
		if slices.Contains(local, col) {
			l.common = append(l.common, col)
		} else {
			extra = append(extra, col)
		}
	}
	for _, k := range f.Key {
		if !slices.Contains(l.common, k) {
			return l, fmt.Errorf("table %s has no key column %q here", f.Table, k)
		}
	}
	if _, err := tx.Exec(ctx, fmt.Sprintf("CREATE TEMP TABLE %s ON COMMIT DROP AS SELECT %s FROM %s WITH NO DATA",
		tmp, quoteAll(l.common), pgx.Identifier{f.Table}.Sanitize())); err != nil {
		return l, fmt.Errorf("stage %s: %w", f.Table, err)
	}
	for _, col := range extra {
		if _, err := tx.Exec(ctx, fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s text", tmp, pgx.Identifier{col}.Sanitize())); err != nil {
			return l, err
		}
	}
	in, err := os.Open(path)
	if err != nil {
		return l, err
	}
	defer in.Close()
	zr, err := zstd.NewReader(in, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(64<<20))
	if err != nil {
		return l, err
	}
	defer zr.Close()
	if _, err := tx.Conn().PgConn().CopyFrom(ctx, zr,
		fmt.Sprintf("COPY %s (%s) FROM STDIN WITH (FORMAT csv, HEADER true)", tmp, quoteAll(f.Columns))); err != nil {
		return l, fmt.Errorf("load %s: %w", f.Path, err)
	}
	if _, err := tx.Exec(ctx, "ANALYZE "+tmp); err != nil {
		return l, err
	}
	return l, nil
}

// dbExec is a pool or a transaction.
type dbExec interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

func (c *Client) saveState(ctx context.Context, db dbExec, m *bundle.Manifest, seq int64) error {
	notices := m.Notices
	if notices == nil {
		notices = []bundle.Notice{}
	}
	nj, err := json.Marshal(notices)
	if err != nil {
		return err
	}
	_, err = db.Exec(ctx, `
		INSERT INTO hub_state (id, url, seq, schema, generated_at, applied_at, notices)
		VALUES (true, $1, $2, $3, $4, now(), $5)
		ON CONFLICT (id) DO UPDATE SET url = EXCLUDED.url, seq = EXCLUDED.seq, schema = EXCLUDED.schema,
			generated_at = EXCLUDED.generated_at, applied_at = EXCLUDED.applied_at, notices = EXCLUDED.notices`,
		c.URL, seq, m.Schema, m.Generated, nj)
	return err
}

func quoteAll(cols []string) string {
	q := make([]string, len(cols))
	for i, c := range cols {
		q[i] = pgx.Identifier{c}.Sanitize()
	}
	return strings.Join(q, ", ")
}

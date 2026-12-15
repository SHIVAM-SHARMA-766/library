// Package db owns the Postgres connection pool and schema migrations.
package db

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"log/slog"
	neturl "net/url"
	"strings"
	"testing/fstest"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" database/sql driver for goose
	"github.com/pressly/goose/v3"
)

// The core migrations. An edition may add its own (editionMigrations);
// version numbers are one series across both, so a version is in exactly
// one of them.
//
//go:embed migrations/*.sql
var coreMigrations embed.FS

// editionMigrations are the edition's extra migrations, if any.
var editionMigrations fs.FS

// migrationsFS is every migration this edition runs, in one flat directory.
func migrationsFS() (fs.FS, error) {
	core, err := fs.Sub(coreMigrations, "migrations")
	if err != nil {
		return nil, err
	}
	merged := fstest.MapFS{}
	versions := map[string]string{}
	for _, src := range []fs.FS{core, editionMigrations} {
		if src == nil {
			continue
		}
		names, err := fs.Glob(src, "*.sql")
		if err != nil {
			return nil, err
		}
		for _, name := range names {
			v, _, _ := strings.Cut(name, "_")
			if prev, ok := versions[v]; ok {
				return nil, fmt.Errorf("migrations %s and %s share version %s", prev, name, v)
			}
			versions[v] = name
			b, err := fs.ReadFile(src, name)
			if err != nil {
				return nil, err
			}
			merged[name] = &fstest.MapFile{Data: b, Mode: 0o444}
		}
	}
	return merged, nil
}

// minPoolConns is the pool size used unless DATABASE_URL sets
// pool_max_conns. Each running sync job holds one connection for its
// advisory lock for its whole duration, and the scheduler fires every source
// at once on startup; with ~35 sources now, 32 left no connection for health
// checks, reaping or request handling, so they all timed out. Keep headroom
// well above the source count (Postgres defaults to max_connections=100).
const minPoolConns = 64

// Open creates a connection pool and verifies the database is reachable.
func Open(ctx context.Context, url string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("parse DATABASE_URL: %w", err)
	}
	if !strings.Contains(url, "pool_max_conns") && cfg.MaxConns < minPoolConns {
		cfg.MaxConns = minPoolConns
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("create pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}
	return pool, nil
}

// Migrate applies all pending migrations embedded in the binary.
func Migrate(ctx context.Context, url string) error {
	sqlDB, err := sql.Open("pgx", withoutPoolParams(url))
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer sqlDB.Close()

	fsys, err := migrationsFS()
	if err != nil {
		return err
	}
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, fsys)
	if err != nil {
		return fmt.Errorf("create migration provider: %w", err)
	}
	results, err := provider.Up(ctx)
	if err != nil {
		return fmt.Errorf("apply migrations: %w", err)
	}
	for _, r := range results {
		slog.Info("applied migration", "version", r.Source.Version, "file", r.Source.Path, "duration", r.Duration)
	}
	return nil
}

// withoutPoolParams drops pgxpool's own settings (pool_max_conns and the
// like) from a database URL. The migration connection is a plain pgx
// connection, which would send them to the server as unknown parameters
// and fail to connect.
func withoutPoolParams(raw string) string {
	u, err := neturl.Parse(raw)
	if err != nil || u.RawQuery == "" {
		return raw
	}
	q := u.Query()
	for k := range q {
		if strings.HasPrefix(k, "pool_") {
			q.Del(k)
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

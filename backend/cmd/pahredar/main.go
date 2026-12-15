// Command pahredar runs the Pahredar backend: HTTP API, sync scheduler, and
// maintenance subcommands.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/api"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/auth"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/config"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/jobs"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/scanner"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/fetch"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/reports"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/syncer"
)

const usage = `usage: pahredar <command>

commands:
  serve                           apply migrations, run the HTTP API and the sync scheduler
  migrate                         apply pending migrations and exit
  sync <source>                   run one sync source in the foreground and exit (names as on the Data sync page)
  healthcheck                     exit 0 if the local API reports healthy (for container health checks)
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage+editionUsage)
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Commands that need no configuration (no database), like key generation.
	if handled, err := editionLocalCommand(os.Args[1:]); handled {
		if err != nil {
			slog.Error("fatal", "command", os.Args[1], "err", err)
			os.Exit(1)
		}
		return
	}

	var err error
	switch os.Args[1] {
	case "serve":
		err = withConfig(ctx, serve)
	case "migrate":
		err = withConfig(ctx, func(ctx context.Context, cfg config.Config) error {
			return db.Migrate(ctx, cfg.DatabaseURL)
		})
	case "sync":
		err = withConfig(ctx, func(ctx context.Context, cfg config.Config) error {
			return syncOnce(ctx, cfg, os.Args[2:])
		})
	case "healthcheck":
		err = healthcheck()
	default:
		fn, ok := editionCommand(os.Args[1])
		if !ok {
			fmt.Fprint(os.Stderr, usage+editionUsage)
			os.Exit(2)
		}
		err = withConfig(ctx, func(ctx context.Context, cfg config.Config) error {
			return fn(ctx, cfg, os.Args[2:])
		})
	}
	if err != nil {
		slog.Error("fatal", "command", os.Args[1], "err", err)
		os.Exit(1)
	}
}

func withConfig(ctx context.Context, fn func(context.Context, config.Config) error) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: cfg.LogLevel})))
	return fn(ctx, cfg)
}

// openStore applies migrations and returns a store; the caller closes it.
func openStore(ctx context.Context, cfg config.Config) (*db.Store, func(), error) {
	if err := db.Migrate(ctx, cfg.DatabaseURL); err != nil {
		return nil, nil, err
	}
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, nil, err
	}
	return db.NewStore(pool), pool.Close, nil
}

func syncOnce(ctx context.Context, cfg config.Config, args []string) error {
	if len(args) == 0 {
		return errors.New("missing source; see usage")
	}
	fs := flag.NewFlagSet("sync "+args[0], flag.ContinueOnError)
	bootstrap := fs.Bool("bootstrap", false, "re-import everything, for sources that keep a cursor")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	store, closeStore, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer closeStore()
	tasks, _ := syncTasks(cfg, store, *bootstrap)
	var names []string
	for _, t := range tasks {
		if t.Name == args[0] {
			return t.Fn(ctx)
		}
		names = append(names, t.Name)
	}
	return fmt.Errorf("unknown source %q; available: %s", args[0], strings.Join(names, ", "))
}

func serve(ctx context.Context, cfg config.Config) error {
	store, closeStore, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer closeStore()

	// Seed the first admin from ADMIN_EMAIL/ADMIN_PASSWORD when no users exist.
	if err := bootstrapAdmin(ctx, store, cfg); err != nil {
		return err
	}

	// Durable task queue + worker pool (survives restarts; see docs P2).
	queue := jobs.New(store, slog.Default())
	jobsCtx, stopJobs := context.WithCancel(ctx)
	jobsDone := make(chan struct{})
	go func() { defer close(jobsDone); queue.Work(jobsCtx, 2) }()

	// The edition's background work.
	startEditionLoops(jobsCtx, cfg, store, queue)

	syncCtx, stopSync := context.WithCancel(ctx)
	syncDone := make(chan struct{})
	var sched *syncer.Scheduler
	if cfg.SyncEnabled {
		tasks, runner := syncTasks(cfg, store, false)
		sched = syncer.NewScheduler(tasks...)
		// Carry on from the previous process: only sources that are due run now.
		if last, err := store.LastGoodRuns(ctx); err != nil {
			slog.Warn("load last sync times; every source will run now", "err", err)
		} else {
			for source, at := range last {
				sched.SetLastRun(source, at)
			}
		}
		// Apply admins' stored schedule overrides (interval, pause).
		if stored, err := store.SyncSchedules(ctx); err != nil {
			slog.Warn("load sync schedules", "err", err)
		} else {
			for _, sc := range stored {
				iv := time.Duration(0)
				if sc.IntervalSeconds != nil {
					iv = time.Duration(*sc.IntervalSeconds) * time.Second
				}
				if err := sched.SetSchedule(sc.Source, syncer.Schedule{Interval: iv, Paused: sc.Paused}); err != nil {
					slog.Warn("stale sync schedule", "source", sc.Source, "err", err)
				}
			}
		}
		runner.OnChange(func(source string) {
			if slices.Contains(statsInputs, source) {
				sched.Queue(syncer.SourceStats)
			}
		})
		go func() {
			defer close(syncDone)
			sched.Run(syncCtx)
		}()
	} else {
		slog.Info("sync scheduler disabled")
		close(syncDone)
	}

	plat := &platform.Platform{Store: store, Log: slog.Default(), Jobs: queue}
	srv := &http.Server{
		Addr: cfg.HTTPAddr,
		Handler: api.New(plat, sched, reports.New(fetch.NewClient(), reports.Keys{
			NVD: cfg.NVDAPIKey, GitHub: cfg.GitHubToken, OTX: cfg.OTXKey, AbuseCH: cfg.AbuseCHKey,
			BlueskyHandle: cfg.BlueskyHandle, BlueskyPassword: cfg.BlueskyAppPassword,
		}), scanner.Config{AllowPrivate: cfg.ScanAllowPrivate, ExtraConfig: scannerExtra(cfg)}, auth.Options{
			CookieSecure: cfg.AuthCookieSecure,
			SessionTTL:   cfg.AuthSessionTTL,
			APIKeys:      cfg.APIKeys,
		}),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		slog.Info("http server listening", "addr", cfg.HTTPAddr)
		errCh <- srv.ListenAndServe()
	}()

	var serveErr error
	select {
	case serveErr = <-errCh:
	case <-ctx.Done():
	}

	slog.Info("shutting down")
	stopSync()
	stopJobs()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if serveErr == nil {
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return err
		}
		if err := <-errCh; !errors.Is(err, http.ErrServerClosed) {
			serveErr = err
		}
	}
	select {
	case <-syncDone:
	case <-shutdownCtx.Done():
		slog.Warn("sync did not stop within the shutdown timeout")
	}
	select {
	case <-jobsDone:
	case <-shutdownCtx.Done():
		slog.Warn("job queue did not stop within the shutdown timeout")
	}
	return serveErr
}

// bootstrapAdmin seeds the first admin from ADMIN_EMAIL/ADMIN_PASSWORD when the
// user table is empty, so a fresh install has a way in. With users already
// present it is a no-op; with no env set it only warns.
func bootstrapAdmin(ctx context.Context, store *db.Store, cfg config.Config) error {
	n, err := store.CountUsers(ctx)
	if err != nil {
		return fmt.Errorf("count users: %w", err)
	}
	if n > 0 {
		return nil
	}
	if cfg.AdminEmail == "" || cfg.AdminPassword == "" {
		slog.Warn("no accounts exist; set ADMIN_EMAIL and ADMIN_PASSWORD to seed the first admin (automation can still use API_KEY)")
		return nil
	}
	hash, err := auth.HashPassword(cfg.AdminPassword)
	if err != nil {
		return fmt.Errorf("hash admin password: %w", err)
	}
	u, err := store.CreateUser(ctx, cfg.AdminEmail, hash, string(platform.RoleAdmin))
	if err != nil {
		return fmt.Errorf("create first admin: %w", err)
	}
	slog.Info("seeded first admin account", "user_id", u.ID, "email", u.Email)
	return nil
}

func healthcheck() error {
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://127.0.0.1:8080/healthz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz returned %d", resp.StatusCode)
	}
	return nil
}

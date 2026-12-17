// Package config loads runtime configuration from environment variables.
// Every variable is documented in the repository's .env.example.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	DatabaseURL string
	HTTPAddr    string
	LogLevel    slog.Level
	// Keys for the on-demand CVE reports (NVD change history, GitHub, OTX,
	// abuse.ch, Bluesky). A report whose key is missing is reported as
	// disabled.
	NVDAPIKey          string
	GitHubToken        string
	OTXKey             string
	AbuseCHKey         string
	BlueskyHandle      string
	BlueskyAppPassword string
	// APIKeys are automation credentials: a matching key is an admin principal
	// (Authorization: Bearer / X-API-Key). Human access is by account; empty
	// disables key auth.
	APIKeys []string
	// LocalControl makes a browser on this machine the admin, with no login.
	// Off by default: a server must ask for a login.
	LocalControl bool
	// Auth: the first admin is seeded from these when no users exist.
	AdminEmail    string
	AdminPassword string
	// AuthCookieSecure sets the Secure flag on the session cookie (enable behind
	// HTTPS). AuthSessionTTL is the session + cookie lifetime.
	AuthCookieSecure bool
	AuthSessionTTL   time.Duration
	// DataDir holds temporary download files.
	DataDir     string
	SyncEnabled bool
	Intervals   Intervals

	// Hub sync: where this install pulls its data from, the key the hub
	// signs its manifest with, and how often to check.
	HubSync struct {
		URL       string        // HUB_URL
		PublicKey string        // HUB_PUBLIC_KEY (base64 ed25519)
		Interval  time.Duration // HUB_SYNC_INTERVAL
	}

	// Extra is the edition's own settings (config_*.go).
	Extra
}

// The official hub and the public key its manifest verifies against. Installs sync from here
// unless HUB_URL and HUB_PUBLIC_KEY say otherwise.
const (
	DefaultHubURL       = "https://library.dev2ops.in/hub"
	DefaultHubPublicKey = "g/4dX6cGQBaSgk2zsJnzuEPyYp/sMhPLi44MWBkVFE4="
)

// Intervals is how often each sync task runs.
type Intervals struct {
	// Stats is a fallback; stats also refresh after syncs that changed data.
	Stats time.Duration
	SourceIntervals
}

// durationVar is one duration setting.
type durationVar struct {
	key      string
	dst      *time.Duration
	fallback time.Duration
}

func Load() (Config, error) {
	cfg := Config{
		DatabaseURL:        os.Getenv("DATABASE_URL"),
		HTTPAddr:           getenv("HTTP_ADDR", ":8080"),
		NVDAPIKey:          os.Getenv("NVD_API_KEY"),
		GitHubToken:        os.Getenv("GITHUB_TOKEN"),
		OTXKey:             os.Getenv("OTX_API_KEY"),
		AbuseCHKey:         os.Getenv("ABUSECH_AUTH_KEY"),
		BlueskyHandle:      strings.TrimPrefix(os.Getenv("BLUESKY_HANDLE"), "@"),
		BlueskyAppPassword: os.Getenv("BLUESKY_APP_PASSWORD"),
		APIKeys:            splitCommaNonEmpty(getenv("API_KEY", "")),
		AdminEmail:         getenv("ADMIN_EMAIL", ""),
		AdminPassword:      getenv("ADMIN_PASSWORD", ""),
		DataDir:            getenv("DATA_DIR", os.TempDir()),
	}
	if cfg.DatabaseURL == "" {
		return Config{}, errors.New("DATABASE_URL is required")
	}
	if err := cfg.LogLevel.UnmarshalText([]byte(strings.ToUpper(getenv("LOG_LEVEL", "info")))); err != nil {
		return Config{}, errors.New("LOG_LEVEL must be one of debug, info, warn, error")
	}
	cfg.HubSync.URL = strings.TrimRight(getenv("HUB_URL", DefaultHubURL), "/")
	cfg.HubSync.PublicKey = getenv("HUB_PUBLIC_KEY", DefaultHubPublicKey)
	var err error
	if cfg.SyncEnabled, err = strconv.ParseBool(getenv("SYNC_ENABLED", "true")); err != nil {
		return Config{}, errors.New("SYNC_ENABLED must be true or false")
	}
	if cfg.LocalControl, err = strconv.ParseBool(getenv("LOCAL_CONTROL", "false")); err != nil {
		return Config{}, errors.New("LOCAL_CONTROL must be true or false")
	}
	if cfg.AuthCookieSecure, err = strconv.ParseBool(getenv("AUTH_COOKIE_SECURE", "false")); err != nil {
		return Config{}, errors.New("AUTH_COOKIE_SECURE must be true or false")
	}
	// Served over HTTPS means served to others, perhaps through a proxy that
	// hides where requests come from: then everyone signs in.
	if cfg.AuthCookieSecure {
		cfg.LocalControl = false
	}
	durations := []durationVar{
		{"STATS_REFRESH_INTERVAL", &cfg.Intervals.Stats, 6 * time.Hour},
		{"AUTH_SESSION_TTL", &cfg.AuthSessionTTL, 168 * time.Hour},
		{"HUB_SYNC_INTERVAL", &cfg.HubSync.Interval, time.Hour},
	}
	extra, err := loadExtra(&cfg)
	if err != nil {
		return Config{}, err
	}
	for _, d := range append(durations, extra...) {
		if *d.dst, err = duration(d.key, d.fallback); err != nil {
			return Config{}, err
		}
	}
	if err := checkExtra(&cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// splitCommaNonEmpty splits a comma-separated list, trimming and dropping blanks.
func splitCommaNonEmpty(v string) []string {
	out := []string{}
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func duration(key string, fallback time.Duration) (time.Duration, error) {
	v := os.Getenv(key)
	if v == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < time.Minute {
		return 0, fmt.Errorf("%s must be a duration of at least 1m, like 1h or 90m", key)
	}
	return d, nil
}

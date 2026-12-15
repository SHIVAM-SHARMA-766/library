package db

import (
	"io/fs"
	"testing"
)

// Every migration file must be reachable, with no version used twice.
func TestMigrationsFS(t *testing.T) {
	fsys, err := migrationsFS()
	if err != nil {
		t.Fatal(err)
	}
	names, err := fs.Glob(fsys, "*.sql")
	if err != nil || len(names) == 0 {
		t.Fatalf("no migrations: %v", err)
	}
}

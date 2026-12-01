// Package pgtest creates isolated per-test PostgreSQL schemas so parallel tests run
// against real PostgreSQL without collisions and leave nothing behind on cleanup.
package pgtest

import (
	"context"
	"os"
	"strings"
	"testing"

	"carthago/backend/internal/store"
)

// BaseURL returns the PostgreSQL base connection URL for tests, preferring
// CARTHAGO_TEST_DATABASE_URL, then CARTHAGO_DATABASE_URL, then DefaultDevDatabaseURL.
func BaseURL() string {
	if u := strings.TrimSpace(os.Getenv("CARTHAGO_TEST_DATABASE_URL")); u != "" {
		return u
	}
	if u := strings.TrimSpace(os.Getenv("CARTHAGO_DATABASE_URL")); u != "" {
		return u
	}
	return store.DefaultDevDatabaseURL
}

// Schema creates an isolated PostgreSQL schema and registers t.Cleanup to drop it.
// Returns a connection URL pinned to that schema via search_path.
func Schema(t testing.TB) string {
	t.Helper()
	dsn, _, drop, err := store.CreateTempSchema(context.Background(), BaseURL(), "t_")
	if err != nil {
		t.Fatalf("pgtest: create temp schema: %v", err)
	}
	t.Cleanup(func() {
		if err := drop(); err != nil {
			t.Errorf("pgtest: drop temp schema: %v", err)
		}
	})
	return dsn
}

// Open creates an isolated schema, opens a migrated *store.Postgres (including River
// migrations), and registers t.Cleanup to close the pool and drop the schema.
func Open(t testing.TB, opts ...store.PostgresOption) *store.Postgres {
	t.Helper()
	dsn := Schema(t)
	allOpts := append([]store.PostgresOption{store.WithMaxConns(6)}, opts...)
	st, err := store.OpenPostgres(context.Background(), dsn, allOpts...)
	if err != nil {
		t.Fatalf("pgtest: open postgres: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

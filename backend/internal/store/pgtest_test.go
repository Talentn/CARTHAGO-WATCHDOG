package store

import (
	"context"
	"os"
	"strings"
	"testing"
)

func testBaseDSN() string {
	if u := strings.TrimSpace(os.Getenv("CARTHAGO_TEST_DATABASE_URL")); u != "" {
		return u
	}
	if u := strings.TrimSpace(os.Getenv("CARTHAGO_DATABASE_URL")); u != "" {
		return u
	}
	return DefaultDevDatabaseURL
}

func newTestSchema(t testing.TB) string {
	t.Helper()
	dsn, _, drop, err := CreateTempSchema(context.Background(), testBaseDSN(), "t_")
	if err != nil {
		t.Fatalf("create temp schema: %v", err)
	}
	t.Cleanup(func() {
		if err := drop(); err != nil {
			t.Errorf("drop temp schema: %v", err)
		}
	})
	return dsn
}

func openTestPostgres(t testing.TB, opts ...PostgresOption) *Postgres {
	t.Helper()
	dsn := newTestSchema(t)
	allOpts := append([]PostgresOption{WithMaxConns(6)}, opts...)
	st, err := OpenPostgres(context.Background(), dsn, allOpts...)
	if err != nil {
		t.Fatalf("open test postgres: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

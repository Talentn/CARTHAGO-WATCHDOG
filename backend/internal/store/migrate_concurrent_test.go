package store

import (
	"context"
	"sync"
	"testing"

	"carthago/backend/migrations"
)

// Several gateways or CLI invocations started at the same moment on a fresh PostgreSQL
// schema serialize cleanly on the schema advisory lock and leave a consistent database.
func TestOpenPostgresAtTheSameMomentLeavesAnOpenableDatabase(t *testing.T) {
	ctx := context.Background()
	const openers = 6
	for round := 0; round < 3; round++ {
		dsn := newTestSchema(t)
		errs := make([]error, openers)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < openers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				s, err := OpenPostgres(ctx, dsn)
				if err == nil {
					err = s.Close()
				}
				errs[i] = err
			}(i)
		}
		close(start)
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Errorf("round %d, opener %d: %v", round, i, err)
			}
		}

		s, err := OpenPostgres(ctx, dsn)
		if err != nil {
			t.Fatalf("round %d: the database does not open afterwards: %v", round, err)
		}
		var n int
		if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM schema_migrations`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != len(migrations.Postgres) {
			t.Errorf("round %d: %d migrations recorded, want %d", round, n, len(migrations.Postgres))
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// A migration step that another process already recorded is skipped rather than re-run.
func TestMigrationStepIsSkippedWhenAlreadyApplied(t *testing.T) {
	ctx := context.Background()
	s := openTestPostgres(t)

	last := migrations.Postgres[len(migrations.Postgres)-1]
	last.SQL = `CREATE TABLE must_not_exist (x INTEGER)`
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if err := applyMigrationPG(ctx, conn, last); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = 'must_not_exist'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Error("a migration that was already applied ran again")
	}
}

package store

import (
	"path/filepath"
	"sync"
	"testing"

	"carthago/backend/migrations"
)

// A command-line tool started beside a gateway that is creating its database opens the
// same file at the same moment. Both must end with an open database, and the file must
// open again afterwards: a version number written back by the one that came second would
// leave it refused by every later start.
func TestOpenSQLiteAtTheSameMomentLeavesAnOpenableDatabase(t *testing.T) {
	const openers = 6
	for round := 0; round < 5; round++ {
		path := filepath.Join(t.TempDir(), "gateway.db")
		errs := make([]error, openers)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < openers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				s, err := OpenSQLite(path)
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

		s, err := OpenSQLite(path)
		if err != nil {
			t.Fatalf("round %d: the database does not open afterwards: %v", round, err)
		}
		var v, n int
		if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
			t.Fatal(err)
		}
		if v != len(migrations.SQLite) {
			t.Errorf("round %d: user_version = %d, want %d", round, v, len(migrations.SQLite))
		}
		if err := s.db.QueryRow(`SELECT count(*) FROM schema_migrations`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != len(migrations.SQLiteNumbered) {
			t.Errorf("round %d: %d numbered migrations recorded, want %d", round, n, len(migrations.SQLiteNumbered))
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// A step another process finished between this one reading the version and taking the
// write lock is skipped, not run again.
func TestMigrationStepIsSkippedWhenAlreadyApplied(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gateway.db")
	s, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// Position 0 is long applied: running it as if it were pending must change nothing.
	if err := applyPositioned(s.db, 0, `CREATE TABLE must_not_exist (x INTEGER)`); err != nil {
		t.Fatal(err)
	}
	last := migrations.SQLiteNumbered[len(migrations.SQLiteNumbered)-1]
	last.SQL = `CREATE TABLE must_not_exist (x INTEGER)`
	if err := applyNumbered(s.db, last); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name = 'must_not_exist'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Error("a migration that was already applied ran again")
	}
	var v int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	if v != len(migrations.SQLite) {
		t.Errorf("user_version = %d, want %d", v, len(migrations.SQLite))
	}
}

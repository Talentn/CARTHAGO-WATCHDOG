package store

import (
	"context"
	"testing"
	"time"

	"carthago/backend/migrations"
)

// Every PostgreSQL migration has a unique strictly increasing number, and opening a fresh
// schema applies both Carthago's schema migrations and River's job queue migrations.
func TestPostgresAndRiverMigrations(t *testing.T) {
	ctx := context.Background()
	var prev int
	for _, m := range migrations.Postgres {
		if m.Number <= prev {
			t.Fatalf("migration %d_%s is not strictly greater than %d", m.Number, m.Name, prev)
		}
		prev = m.Number
	}

	dsn := newTestSchema(t)
	now := time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)
	for i := range 2 {
		s, err := OpenPostgres(ctx, dsn)
		if err != nil {
			t.Fatalf("open %d: %v", i+1, err)
		}
		if i == 0 {
			if err := s.PutOracleScore(ctx, &OracleScore{
				TenantID: "t1", SessionID: "s1", PlayerHash: "p1",
				ModelID: "cob-test", FeatureVersion: 1, Score: 0.9, Band: OracleBandReview, UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			if err := s.SetSessionLabel(ctx, &SessionLabel{
				TenantID: "t1", SessionID: "s1", PlayerHash: "p1",
				Label: LabelCleared, Reviewer: "ala", LabelledAt: now,
			}, LabelSet, "127.0.0.1"); err != nil {
				t.Fatal(err)
			}
			mustUser(t, s, "t1", "ala", RoleAdmin)
		}
		if sc, err := s.GetOracleScore(ctx, "t1", "s1"); err != nil || sc.Band != OracleBandReview {
			t.Fatalf("open %d: oracle score %+v %v", i+1, sc, err)
		}
		if l, err := s.GetSessionLabel(ctx, "t1", "s1"); err != nil || l.Label != LabelCleared {
			t.Fatalf("open %d: label %+v %v", i+1, l, err)
		}
		if n, _ := s.CountDashUsers(ctx, "t1"); n != 1 {
			t.Fatalf("open %d: %d dashboard users", i+1, n)
		}
		// River tables exist in the store's schema.
		var riverJobs int
		if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = 'river_job'`).Scan(&riverJobs); err != nil || riverJobs != 1 {
			t.Fatalf("open %d: river_job table missing (count=%d, err=%v)", i+1, riverJobs, err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

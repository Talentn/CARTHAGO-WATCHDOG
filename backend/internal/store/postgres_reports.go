package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

func (s *Postgres) AddPlayerReport(ctx context.Context, r *PlayerReport) (bool, error) {
	if r.State == "" {
		r.State = ReportOpen
	}
	err := s.pool.QueryRow(ctx, `INSERT INTO player_reports (tenant_id, reporter, reported, match_id, match_ms, reason, note, state, created_ms)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (tenant_id, reporter, reported, match_id) DO NOTHING RETURNING id`,
		r.TenantID, r.Reporter, r.Reported, r.MatchID, r.MatchMs, r.Reason, r.Note, r.State, ms(r.CreatedAt)).Scan(&r.ID)
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return false, err
	}
	err = s.pool.QueryRow(ctx, `SELECT id FROM player_reports WHERE tenant_id = $1 AND reporter = $2 AND reported = $3 AND match_id = $4`,
		r.TenantID, r.Reporter, r.Reported, r.MatchID).Scan(&r.ID)
	return false, err
}

const reportColumns = `id, reporter, reported, match_id, match_ms, reason, note, state, created_ms, decided_by, decided_ms`

func scanReport(row interface{ Scan(...any) error }, tenant string) (PlayerReport, error) {
	r := PlayerReport{TenantID: tenant}
	var created, decided int64
	err := row.Scan(&r.ID, &r.Reporter, &r.Reported, &r.MatchID, &r.MatchMs, &r.Reason, &r.Note, &r.State, &created, &r.DecidedBy, &decided)
	r.CreatedAt = fromMS(created)
	if decided != 0 {
		r.DecidedAt = fromMS(decided)
	}
	return r, err
}

func (s *Postgres) GetPlayerReport(ctx context.Context, tenant string, id int64) (*PlayerReport, error) {
	r, err := scanReport(s.pool.QueryRow(ctx, `SELECT `+reportColumns+` FROM player_reports WHERE tenant_id = $1 AND id = $2`, tenant, id), tenant)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func reportWhere(tenant string, f ReportFilter) (string, []any) {
	q, args := ` WHERE tenant_id = $1`, []any{tenant}
	for _, c := range []struct{ col, v string }{{"state", f.State}, {"reporter", f.Reporter}, {"reported", f.Reported}, {"match_id", f.MatchID}} {
		if c.v != "" {
			args = append(args, c.v)
			q += fmt.Sprintf(` AND %s = $%d`, c.col, len(args))
		}
	}
	if !f.Since.IsZero() {
		args = append(args, ms(f.Since))
		q += fmt.Sprintf(` AND created_ms >= $%d`, len(args))
	}
	return q, args
}

func (s *Postgres) ListPlayerReports(ctx context.Context, tenant string, f ReportFilter) ([]PlayerReport, error) {
	where, args := reportWhere(tenant, f)
	args = append(args, limitOr(f.Limit, 100))
	rows, err := s.pool.Query(ctx, `SELECT `+reportColumns+` FROM player_reports`+where+fmt.Sprintf(` ORDER BY created_ms DESC, id DESC LIMIT $%d`, len(args)), args...) // #nosec G202 -- reportColumns and the column names in reportWhere are constants of this file; every value is bound
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PlayerReport
	for rows.Next() {
		r, err := scanReport(rows, tenant)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Postgres) CountPlayerReports(ctx context.Context, tenant string, f ReportFilter) (int, error) {
	where, args := reportWhere(tenant, f)
	var n int
	err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM player_reports`+where, args...).Scan(&n)
	return n, err
}

func (s *Postgres) SetPlayerReportState(ctx context.Context, tenant string, id int64, state, by string, at time.Time) error {
	res, err := s.pool.Exec(ctx, `UPDATE player_reports SET state = $1, decided_by = $2, decided_ms = $3 WHERE tenant_id = $4 AND id = $5`, state, by, ms(at), tenant, id)
	if err != nil {
		return err
	}
	if res.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Postgres) TallyPlayerReports(ctx context.Context, tenant string, since time.Time) (map[string]ReportTally, error) {
	rows, err := s.pool.Query(ctx, `SELECT reported, COUNT(*), COUNT(DISTINCT reporter) FROM player_reports
		WHERE tenant_id = $1 AND created_ms >= $2 AND state <> $3 GROUP BY reported`, tenant, ms(since), ReportDismissed)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]ReportTally{}
	for rows.Next() {
		var p string
		var t ReportTally
		if err := rows.Scan(&p, &t.Reports, &t.Reporters); err != nil {
			return nil, err
		}
		out[p] = t
	}
	return out, rows.Err()
}

func (s *Postgres) PrunePlayerReports(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.pool.Exec(ctx, `DELETE FROM player_reports WHERE created_ms < $1`, ms(before))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected(), nil
}

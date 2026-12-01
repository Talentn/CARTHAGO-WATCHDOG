package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

func (s *Postgres) AddToxicityFindings(ctx context.Context, rows []ToxicityFinding) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for i := range rows {
		r := &rows[i]
		if err := tx.QueryRow(ctx, `INSERT INTO toxicity_findings (tenant_id, player_hash, session_id, match_id, slot, kind, count, match_ms, summary, bot, observed_ms)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING id`,
			r.TenantID, r.PlayerHash, r.SessionID, r.MatchID, r.Slot, r.Kind, r.Count, r.MatchMs, r.Summary, r.Bot, ms(r.ObservedAt)).Scan(&r.ID); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (s *Postgres) ListToxicityFindings(ctx context.Context, tenant string, f ToxicityFilter) ([]ToxicityFinding, error) {
	q := `SELECT id, player_hash, session_id, match_id, slot, kind, count, match_ms, summary, bot, observed_ms FROM toxicity_findings WHERE tenant_id = $1`
	args := []any{tenant}
	if f.PlayerHash != "" {
		args = append(args, f.PlayerHash)
		q += fmt.Sprintf(` AND player_hash = $%d`, len(args))
	}
	if f.MatchID != "" {
		args = append(args, f.MatchID)
		q += fmt.Sprintf(` AND match_id = $%d`, len(args))
	}
	if !f.Since.IsZero() {
		args = append(args, ms(f.Since))
		q += fmt.Sprintf(` AND observed_ms >= $%d`, len(args))
	}
	args = append(args, limitOr(f.Limit, 100))
	q += fmt.Sprintf(` ORDER BY observed_ms DESC, id DESC LIMIT $%d`, len(args))
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ToxicityFinding
	for rows.Next() {
		r := ToxicityFinding{TenantID: tenant}
		var at int64
		if err := rows.Scan(&r.ID, &r.PlayerHash, &r.SessionID, &r.MatchID, &r.Slot, &r.Kind, &r.Count, &r.MatchMs, &r.Summary, &r.Bot, &at); err != nil {
			return nil, err
		}
		r.ObservedAt = fromMS(at)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Postgres) PruneToxicityFindings(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.pool.Exec(ctx, `DELETE FROM toxicity_findings WHERE observed_ms < $1`, ms(before))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected(), nil
}

func (s *Postgres) GetToxicityLimits(ctx context.Context, tenant string) (string, error) {
	var limits string
	err := s.pool.QueryRow(ctx, `SELECT limits FROM toxicity_settings WHERE tenant_id = $1`, tenant).Scan(&limits)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return limits, err
}

func (s *Postgres) SetToxicityLimits(ctx context.Context, tenant, limits string, at time.Time) error {
	if limits == "" {
		_, err := s.pool.Exec(ctx, `DELETE FROM toxicity_settings WHERE tenant_id = $1`, tenant)
		return err
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO toxicity_settings (tenant_id, limits, updated_ms) VALUES ($1, $2, $3)
		ON CONFLICT (tenant_id) DO UPDATE SET limits = excluded.limits, updated_ms = excluded.updated_ms`, tenant, limits, ms(at))
	return err
}

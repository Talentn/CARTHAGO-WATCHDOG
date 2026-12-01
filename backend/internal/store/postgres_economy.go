package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

func (s *Postgres) AddEconomyEntry(ctx context.Context, e *EconomyEntry) error {
	err := s.pool.QueryRow(ctx, `INSERT INTO economy_entries (tenant_id, event_id, player_hash, currency, amount, source, counterparty, at_ms, received_ms, dirty, dirty_from)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING id`,
		e.TenantID, e.EventID, e.PlayerHash, e.Currency, e.Amount, e.Source, e.Counterparty, ms(e.At), ms(e.ReceivedAt), e.Dirty, e.DirtyFrom).Scan(&e.ID)
	if isUniqueViolation(err) {
		return ErrDuplicate
	}
	return err
}

func (s *Postgres) ListEconomyEntries(ctx context.Context, tenant string, f EconomyFilter) ([]EconomyEntry, error) {
	q := `SELECT id, event_id, player_hash, currency, amount, source, counterparty, at_ms, received_ms, dirty, dirty_from FROM economy_entries WHERE tenant_id = $1`
	args := []any{tenant}
	add := func(col, op string, v any) {
		args = append(args, v)
		q += fmt.Sprintf(" AND %s %s $%d", col, op, len(args)) // #nosec G202 -- col and op are constants of the callers below; every value is bound
	}
	if f.PlayerHash != "" {
		add("player_hash", "=", f.PlayerHash)
	}
	if f.Currency != "" {
		add("currency", "=", f.Currency)
	}
	if f.Counterparty != "" {
		add("counterparty", "=", f.Counterparty)
	}
	if f.DirtyFrom != "" {
		add("dirty_from", "=", f.DirtyFrom)
	}
	if f.DirtyOnly {
		q += " AND dirty > 0"
	}
	if !f.Since.IsZero() {
		add("at_ms", ">=", ms(f.Since))
	}
	args = append(args, limitOr(f.Limit, 200))
	if f.OldestFirst {
		q += fmt.Sprintf(" ORDER BY at_ms, id LIMIT $%d", len(args))
	} else {
		q += fmt.Sprintf(" ORDER BY at_ms DESC, id DESC LIMIT $%d", len(args))
	}
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EconomyEntry
	for rows.Next() {
		e := EconomyEntry{TenantID: tenant}
		var at, received int64
		if err := rows.Scan(&e.ID, &e.EventID, &e.PlayerHash, &e.Currency, &e.Amount, &e.Source, &e.Counterparty, &at, &received, &e.Dirty, &e.DirtyFrom); err != nil {
			return nil, err
		}
		e.At, e.ReceivedAt = fromMS(at), fromMS(received)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Postgres) SumEconomy(ctx context.Context, tenant, player, currency string, f EconomySum) (int64, int, error) {
	q := `SELECT COALESCE(SUM(amount), 0), COUNT(*) FROM economy_entries WHERE tenant_id = $1 AND player_hash = $2 AND currency = $3`
	args := []any{tenant, player, currency}
	if f.Source != "" {
		args = append(args, f.Source)
		q += fmt.Sprintf(" AND source = $%d", len(args))
	}
	if f.CreditsOnly {
		q += " AND amount > 0"
	}
	if !f.After.IsZero() {
		args = append(args, ms(f.After))
		q += fmt.Sprintf(" AND at_ms > $%d", len(args))
	}
	if !f.Until.IsZero() {
		args = append(args, ms(f.Until))
		q += fmt.Sprintf(" AND at_ms <= $%d", len(args))
	}
	var sum int64
	var n int
	err := s.pool.QueryRow(ctx, q, args...).Scan(&sum, &n)
	return sum, n, err
}

func (s *Postgres) SetEconomyDirty(ctx context.Context, tenant string, id, dirty int64, from string) error {
	_, err := s.pool.Exec(ctx, `UPDATE economy_entries SET dirty = $1, dirty_from = $2 WHERE tenant_id = $3 AND id = $4`, dirty, from, tenant, id)
	return err
}

func (s *Postgres) AddEconomyFlag(ctx context.Context, f *EconomyFlag) error {
	return s.pool.QueryRow(ctx, `INSERT INTO economy_flags (tenant_id, player_hash, rule, certain, currency, amount, source, summary, event_id, ban_ref, at_ms)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING id`,
		f.TenantID, f.PlayerHash, f.Rule, f.Certain, f.Currency, f.Amount, f.Source, f.Summary, f.EventID, f.BanRef, ms(f.At)).Scan(&f.ID)
}

func (s *Postgres) ListEconomyFlags(ctx context.Context, tenant, player string, limit int) ([]EconomyFlag, error) {
	q := `SELECT id, player_hash, rule, certain, currency, amount, source, summary, event_id, ban_ref, at_ms FROM economy_flags WHERE tenant_id = $1`
	args := []any{tenant}
	if player != "" {
		args = append(args, player)
		q += fmt.Sprintf(" AND player_hash = $%d", len(args))
	}
	args = append(args, limitOr(limit, 200))
	rows, err := s.pool.Query(ctx, q+fmt.Sprintf(" ORDER BY id DESC LIMIT $%d", len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EconomyFlag
	for rows.Next() {
		f := EconomyFlag{TenantID: tenant}
		var at int64
		if err := rows.Scan(&f.ID, &f.PlayerHash, &f.Rule, &f.Certain, &f.Currency, &f.Amount, &f.Source, &f.Summary, &f.EventID, &f.BanRef, &at); err != nil {
			return nil, err
		}
		f.At = fromMS(at)
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Postgres) EconomyLimits(ctx context.Context, tenant string) ([]EconomyLimit, error) {
	rows, err := s.pool.Query(ctx, `SELECT source, currency, per_hour, per_day FROM economy_limits WHERE tenant_id = $1 ORDER BY source, currency`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EconomyLimit
	for rows.Next() {
		l := EconomyLimit{TenantID: tenant}
		if err := rows.Scan(&l.Source, &l.Currency, &l.PerHour, &l.PerDay); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func (s *Postgres) SetEconomyLimit(ctx context.Context, l EconomyLimit) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO economy_limits (tenant_id, source, currency, per_hour, per_day) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (tenant_id, source, currency) DO UPDATE SET per_hour = excluded.per_hour, per_day = excluded.per_day`, l.TenantID, l.Source, l.Currency, l.PerHour, l.PerDay)
	return err
}

func (s *Postgres) RemoveEconomyLimit(ctx context.Context, tenant, source, currency string) error {
	res, err := s.pool.Exec(ctx, `DELETE FROM economy_limits WHERE tenant_id = $1 AND source = $2 AND currency = $3`, tenant, source, currency)
	if err != nil {
		return err
	}
	if res.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Postgres) EconomyTolerance(ctx context.Context, tenant string) (int64, error) {
	var v int64
	err := s.pool.QueryRow(ctx, `SELECT tolerance FROM economy_settings WHERE tenant_id = $1`, tenant).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	return v, err
}

func (s *Postgres) SetEconomyTolerance(ctx context.Context, tenant string, tolerance int64) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO economy_settings (tenant_id, tolerance) VALUES ($1, $2)
		ON CONFLICT (tenant_id) DO UPDATE SET tolerance = excluded.tolerance`, tenant, tolerance)
	return err
}

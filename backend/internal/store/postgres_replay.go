package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

func (s *Postgres) PutMatchReplay(ctx context.Context, r *MatchReplay) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO match_replays (tenant_id, match_id, started_ms, updated_ms, duration_ms, samples, truncated, data) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (tenant_id, match_id) DO UPDATE SET updated_ms = excluded.updated_ms, duration_ms = excluded.duration_ms, samples = excluded.samples,
			truncated = excluded.truncated, data = excluded.data`,
		r.TenantID, r.MatchID, ms(r.StartedAt), ms(r.UpdatedAt), r.DurationMs, r.Samples, r.Truncated, r.Data); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM match_replay_players WHERE tenant_id = $1 AND match_id = $2`, r.TenantID, r.MatchID); err != nil {
		return err
	}
	for _, p := range r.Players {
		if _, err := tx.Exec(ctx, `INSERT INTO match_replay_players (tenant_id, match_id, slot, player_hash, session_id, bot) VALUES ($1, $2, $3, $4, $5, $6)`,
			r.TenantID, r.MatchID, p.Slot, p.PlayerHash, p.SessionID, p.Bot); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (s *Postgres) GetMatchReplay(ctx context.Context, tenant, matchID string) (*MatchReplay, error) {
	r := MatchReplay{TenantID: tenant, MatchID: matchID}
	var started, updated int64
	err := s.pool.QueryRow(ctx, `SELECT started_ms, updated_ms, duration_ms, samples, truncated, data FROM match_replays WHERE tenant_id = $1 AND match_id = $2`, tenant, matchID).
		Scan(&started, &updated, &r.DurationMs, &r.Samples, &r.Truncated, &r.Data)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.StartedAt, r.UpdatedAt = fromMS(started), fromMS(updated)
	rows, err := s.pool.Query(ctx, `SELECT slot, player_hash, session_id, bot FROM match_replay_players WHERE tenant_id = $1 AND match_id = $2 ORDER BY slot`, tenant, matchID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var p ReplayPlayer
		if err := rows.Scan(&p.Slot, &p.PlayerHash, &p.SessionID, &p.Bot); err != nil {
			return nil, err
		}
		r.Players = append(r.Players, p)
	}
	return &r, rows.Err()
}

func (s *Postgres) ListMatchReplays(ctx context.Context, tenant string, f ReplayFilter) ([]MatchReplay, error) {
	q := `SELECT match_id, started_ms, updated_ms, duration_ms, samples, truncated FROM match_replays r WHERE tenant_id = $1`
	args := []any{tenant}
	if f.PlayerHash != "" {
		args = append(args, f.PlayerHash)
		q += fmt.Sprintf(` AND EXISTS (SELECT 1 FROM match_replay_players p WHERE p.tenant_id = r.tenant_id AND p.match_id = r.match_id AND p.player_hash = $%d)`, len(args))
	}
	if f.SessionID != "" {
		args = append(args, f.SessionID)
		q += fmt.Sprintf(` AND EXISTS (SELECT 1 FROM match_replay_players p WHERE p.tenant_id = r.tenant_id AND p.match_id = r.match_id AND p.session_id = $%d)`, len(args))
	}
	args = append(args, limitOr(f.Limit, 100))
	q += fmt.Sprintf(` ORDER BY started_ms DESC, match_id LIMIT $%d`, len(args))
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MatchReplay
	for rows.Next() {
		r := MatchReplay{TenantID: tenant}
		var started, updated int64
		if err := rows.Scan(&r.MatchID, &started, &updated, &r.DurationMs, &r.Samples, &r.Truncated); err != nil {
			return nil, err
		}
		r.StartedAt, r.UpdatedAt = fromMS(started), fromMS(updated)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Postgres) PruneMatchReplays(ctx context.Context, before time.Time) (int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `DELETE FROM match_replay_players WHERE (tenant_id, match_id) IN (SELECT tenant_id, match_id FROM match_replays WHERE updated_ms < $1)`, ms(before)); err != nil {
		return 0, err
	}
	res, err := tx.Exec(ctx, `DELETE FROM match_replays WHERE updated_ms < $1`, ms(before))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected(), tx.Commit(ctx)
}

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

func (s *Postgres) PutMap(ctx context.Context, r *MapRecord) error {
	res, err := s.pool.Exec(ctx, `INSERT INTO maps (tenant_id, map_id, version, hash, geometry, created_ms) VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (tenant_id, map_id, version) DO NOTHING`, r.TenantID, r.MapID, r.Version, r.Hash, r.Geometry, ms(r.CreatedAt))
	if err != nil {
		return err
	}
	if res.RowsAffected() == 1 {
		return nil
	}
	var hash string
	if err := s.pool.QueryRow(ctx, `SELECT hash FROM maps WHERE tenant_id = $1 AND map_id = $2 AND version = $3`, r.TenantID, r.MapID, r.Version).Scan(&hash); err != nil {
		return err
	}
	if hash != r.Hash {
		return ErrMapConflict
	}
	return nil
}

func (s *Postgres) GetMap(ctx context.Context, tenant, mapID string, version uint32) (*MapRecord, error) {
	r := MapRecord{TenantID: tenant, MapID: mapID, Version: version}
	var created int64
	err := s.pool.QueryRow(ctx, `SELECT hash, geometry, created_ms FROM maps WHERE tenant_id = $1 AND map_id = $2 AND version = $3`, tenant, mapID, version).
		Scan(&r.Hash, &r.Geometry, &created)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.CreatedAt = fromMS(created)
	return &r, nil
}

func (s *Postgres) PutGameplayBatch(ctx context.Context, b *GameplayBatchRow) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO gameplay_batches (tenant_id, match_id, batch_seq, received_ms, data) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (tenant_id, match_id, batch_seq) DO NOTHING`, b.TenantID, b.MatchID, i64(b.BatchSeq), ms(b.ReceivedAt), b.Data)
	return err
}

func (s *Postgres) ListGameplayBatches(ctx context.Context, tenant, matchID string, limit int) ([]GameplayBatchRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT batch_seq, received_ms, data FROM gameplay_batches WHERE tenant_id = $1 AND match_id = $2 ORDER BY batch_seq LIMIT $3`,
		tenant, matchID, limitOr(limit, 100000))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GameplayBatchRow
	for rows.Next() {
		b := GameplayBatchRow{TenantID: tenant, MatchID: matchID}
		var seq, at int64
		if err := rows.Scan(&seq, &at, &b.Data); err != nil {
			return nil, err
		}
		b.BatchSeq, b.ReceivedAt = uint64(seq), fromMS(at) // #nosec G115 -- PostgreSQL BIGINT stores uint64 bit patterns losslessly
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Postgres) PruneGameplayBatches(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.pool.Exec(ctx, `DELETE FROM gameplay_batches WHERE received_ms < $1`, ms(before))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected(), nil
}

func (s *Postgres) UpsertGameplaySummaries(ctx context.Context, rows []GameplaySummary) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	const q = `INSERT INTO gameplay_sessions (tenant_id, match_id, slot, session_id, player_hash, team, device, aim_assist, mode,
			map_id, map_version, schema_version, batches, motion_samples, sounds, team_info, shots, dropped_events, leak_scored, leak_score, leak_flagged, updated_ms)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22)
		ON CONFLICT (tenant_id, match_id, slot) DO UPDATE SET session_id = excluded.session_id, player_hash = excluded.player_hash, team = excluded.team,
			device = excluded.device, aim_assist = excluded.aim_assist, mode = excluded.mode, map_id = excluded.map_id, map_version = excluded.map_version,
			schema_version = excluded.schema_version, batches = excluded.batches, motion_samples = excluded.motion_samples, sounds = excluded.sounds,
			team_info = excluded.team_info, shots = excluded.shots, dropped_events = excluded.dropped_events, leak_scored = excluded.leak_scored,
			leak_score = excluded.leak_score, leak_flagged = excluded.leak_flagged, updated_ms = excluded.updated_ms`
	for _, r := range rows {
		if _, err := tx.Exec(ctx, q, r.TenantID, r.MatchID, r.Slot, r.SessionID, r.PlayerHash, r.Team, r.Device, r.AimAssist, r.Mode,
			r.MapID, r.MapVersion, r.SchemaVersion, i64(r.Batches), i64(r.MotionSamples), i64(r.Sounds), i64(r.TeamInfo), i64(r.Shots),
			i64(r.DroppedEvents), r.LeakScored, r.LeakScore, r.LeakFlagged, ms(r.UpdatedAt)); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (s *Postgres) ListGameplaySummaries(ctx context.Context, tenant string, f GameplayFilter) ([]GameplaySummary, error) {
	rows, err := s.pool.Query(ctx, `SELECT match_id, slot, session_id, player_hash, team, device, aim_assist, mode, map_id, map_version, schema_version,
			batches, motion_samples, sounds, team_info, shots, dropped_events, leak_scored, leak_score, leak_flagged, updated_ms
		FROM gameplay_sessions WHERE tenant_id = $1 AND ($2 = '' OR session_id = $2) AND ($3 = '' OR match_id = $3)
		ORDER BY updated_ms DESC, match_id, slot LIMIT $4`, tenant, f.SessionID, f.MatchID, limitOr(f.Limit, 100))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GameplaySummary
	for rows.Next() {
		r := GameplaySummary{TenantID: tenant}
		var batches, motion, sounds, team, shots, dropped, updated int64
		if err := rows.Scan(&r.MatchID, &r.Slot, &r.SessionID, &r.PlayerHash, &r.Team, &r.Device, &r.AimAssist, &r.Mode, &r.MapID, &r.MapVersion,
			&r.SchemaVersion, &batches, &motion, &sounds, &team, &shots, &dropped, &r.LeakScored, &r.LeakScore, &r.LeakFlagged, &updated); err != nil {
			return nil, err
		}
		r.Batches, r.MotionSamples, r.Sounds, r.TeamInfo, r.Shots, r.DroppedEvents = uint64(batches), uint64(motion), uint64(sounds), uint64(team), uint64(shots), uint64(dropped) // #nosec G115 -- PostgreSQL BIGINT stores uint64 bit patterns losslessly
		r.UpdatedAt = fromMS(updated)
		out = append(out, r)
	}
	return out, rows.Err()
}

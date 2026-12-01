package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

func (s *Postgres) PutSDKBuild(ctx context.Context, b *SDKBuild) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "sdk_builds:"+s.schema+":"+b.TenantID); err != nil {
		return err
	}
	var n, have int
	if err := tx.QueryRow(ctx, `SELECT COUNT(*), COUNT(*) FILTER (WHERE code_id = $1) FROM sdk_builds WHERE tenant_id = $2`, b.CodeID, b.TenantID).Scan(&n, &have); err != nil {
		return err
	}
	if have > 0 {
		return ErrDuplicate
	}
	if n >= MaxSDKBuilds {
		return ErrLimit
	}
	if _, err := tx.Exec(ctx, `INSERT INTO sdk_builds (tenant_id, code_id, name, added_by, added_ms, code) VALUES ($1, $2, $3, $4, $5, $6)`,
		b.TenantID, b.CodeID, b.Name, b.AddedBy, ms(b.AddedAt), b.Code); err != nil {
		if isUniqueViolation(err) {
			return ErrDuplicate
		}
		return err
	}
	return tx.Commit(ctx)
}

func (s *Postgres) SDKBuild(ctx context.Context, tenant, codeID string) (*SDKBuild, error) {
	b := SDKBuild{TenantID: tenant, CodeID: codeID}
	var added int64
	err := s.pool.QueryRow(ctx, `SELECT name, added_by, added_ms, code FROM sdk_builds WHERE tenant_id = $1 AND code_id = $2`, tenant, codeID).
		Scan(&b.Name, &b.AddedBy, &added, &b.Code)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	b.AddedAt = fromMS(added)
	return &b, nil
}

func (s *Postgres) ListSDKBuilds(ctx context.Context, tenant string) ([]SDKBuild, error) {
	rows, err := s.pool.Query(ctx, `SELECT code_id, name, added_by, added_ms FROM sdk_builds WHERE tenant_id = $1 ORDER BY added_ms DESC, code_id`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SDKBuild
	for rows.Next() {
		b := SDKBuild{TenantID: tenant}
		var added int64
		if err := rows.Scan(&b.CodeID, &b.Name, &b.AddedBy, &added); err != nil {
			return nil, err
		}
		b.AddedAt = fromMS(added)
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Postgres) RemoveSDKBuild(ctx context.Context, tenant, codeID string) error {
	res, err := s.pool.Exec(ctx, `DELETE FROM sdk_builds WHERE tenant_id = $1 AND code_id = $2`, tenant, codeID)
	if err != nil {
		return err
	}
	if res.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

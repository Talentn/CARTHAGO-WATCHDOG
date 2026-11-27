package store

import (
	"context"
	"database/sql"
	"errors"
)

func (s *SQLite) PutSDKBuild(ctx context.Context, b *SDKBuild) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var n, have int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(code_id = ?), 0) FROM sdk_builds WHERE tenant_id = ?`, b.CodeID, b.TenantID).Scan(&n, &have); err != nil {
		return err
	}
	if have > 0 {
		return ErrDuplicate
	}
	if n >= MaxSDKBuilds {
		return ErrLimit
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO sdk_builds (tenant_id, code_id, name, added_by, added_ms, code) VALUES (?, ?, ?, ?, ?, ?)`,
		b.TenantID, b.CodeID, b.Name, b.AddedBy, ms(b.AddedAt), b.Code); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLite) SDKBuild(ctx context.Context, tenant, codeID string) (*SDKBuild, error) {
	b := SDKBuild{TenantID: tenant, CodeID: codeID}
	var added int64
	err := s.db.QueryRowContext(ctx, `SELECT name, added_by, added_ms, code FROM sdk_builds WHERE tenant_id = ? AND code_id = ?`, tenant, codeID).
		Scan(&b.Name, &b.AddedBy, &added, &b.Code)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	b.AddedAt = fromMS(added)
	return &b, nil
}

func (s *SQLite) ListSDKBuilds(ctx context.Context, tenant string) ([]SDKBuild, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT code_id, name, added_by, added_ms FROM sdk_builds WHERE tenant_id = ? ORDER BY added_ms DESC, code_id`, tenant)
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

func (s *SQLite) RemoveSDKBuild(ctx context.Context, tenant, codeID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM sdk_builds WHERE tenant_id = ? AND code_id = ?`, tenant, codeID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

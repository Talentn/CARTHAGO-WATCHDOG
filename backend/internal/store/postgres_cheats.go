package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

const cheatCols = `id, sha256, name, note, added_by, added_ms`

func scanCheat(tenant string, sc interface{ Scan(...any) error }) (*KnownCheat, error) {
	c := KnownCheat{TenantID: tenant}
	var added int64
	if err := sc.Scan(&c.ID, &c.SHA256, &c.Name, &c.Note, &c.AddedBy, &added); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	c.AddedAt = fromMS(added)
	return &c, nil
}

func (s *Postgres) AddKnownCheat(ctx context.Context, c *KnownCheat) error {
	err := s.pool.QueryRow(ctx, `INSERT INTO known_cheats (tenant_id, sha256, name, note, added_by, added_ms) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
		c.TenantID, c.SHA256, c.Name, c.Note, c.AddedBy, ms(c.AddedAt)).Scan(&c.ID)
	if isUniqueViolation(err) {
		return ErrDuplicate
	}
	return err
}

func (s *Postgres) RemoveKnownCheat(ctx context.Context, tenant string, id int64) (*KnownCheat, error) {
	return scanCheat(tenant, s.pool.QueryRow(ctx, `DELETE FROM known_cheats WHERE tenant_id = $1 AND id = $2 RETURNING `+cheatCols, tenant, id))
}

func (s *Postgres) ListKnownCheats(ctx context.Context, tenant string) ([]KnownCheat, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+cheatCols+` FROM known_cheats WHERE tenant_id = $1 ORDER BY id DESC`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KnownCheat
	for rows.Next() {
		c, err := scanCheat(tenant, rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

func (s *Postgres) KnownCheat(ctx context.Context, tenant, sha256 string) (*KnownCheat, error) {
	return scanCheat(tenant, s.pool.QueryRow(ctx, `SELECT `+cheatCols+` FROM known_cheats WHERE tenant_id = $1 AND sha256 = $2`, tenant, sha256))
}

func (s *Postgres) ListModuleSightings(ctx context.Context, tenant string) ([]ModuleSighting, error) {
	rows, err := s.pool.Query(ctx, `SELECT COALESCE(raw::jsonb->>'sha256', ''), COALESCE(raw::jsonb->>'detail', ''), right(COALESCE(raw::jsonb->>'b', ''), 4),
			player_hash, COUNT(DISTINCT session_id), MAX(observed_ms)
		FROM evidence
		WHERE tenant_id = $1 AND source = $2 AND raw LIKE '%"sha256"%' AND pg_input_is_valid(raw, 'jsonb') AND (raw::jsonb->>'code') = $3
		GROUP BY 1, 2, 3, 4`, tenant, SourceClient, moduleSignatureCode)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ModuleSighting
	for rows.Next() {
		var m ModuleSighting
		var sum, bits string
		var seen int64
		if err := rows.Scan(&sum, &m.Module, &bits, &m.PlayerHash, &m.Sessions, &seen); err != nil {
			return nil, err
		}
		var ok bool
		if m.SHA256, ok = CleanSHA256(sum); !ok {
			continue
		}
		m.Signature, m.PathClass = moduleBits(bits)
		m.LastSeen = fromMS(seen)
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Postgres) CheatProposalAccounts(ctx context.Context, tenant string) (int, error) {
	n := DefaultProposalAccounts
	err := s.pool.QueryRow(ctx, `SELECT min_accounts FROM cheat_proposal_settings WHERE tenant_id = $1`, tenant).Scan(&n)
	if errors.Is(err, pgx.ErrNoRows) {
		return DefaultProposalAccounts, nil
	}
	return n, err
}

func (s *Postgres) SetCheatProposalAccounts(ctx context.Context, tenant string, n int) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO cheat_proposal_settings (tenant_id, min_accounts) VALUES ($1, $2)
		ON CONFLICT (tenant_id) DO UPDATE SET min_accounts = excluded.min_accounts`, tenant, n)
	return err
}

func (s *Postgres) DismissCheatProposal(ctx context.Context, tenant, sha256, by string, at time.Time) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO cheat_proposal_dismissals (tenant_id, sha256, dismissed_by, dismissed_ms) VALUES ($1, $2, $3, $4)
		ON CONFLICT (tenant_id, sha256) DO NOTHING`, tenant, sha256, by, ms(at))
	return err
}

func (s *Postgres) DismissedCheatProposals(ctx context.Context, tenant string) (map[string]bool, error) {
	rows, err := s.pool.Query(ctx, `SELECT sha256 FROM cheat_proposal_dismissals WHERE tenant_id = $1`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var sum string
		if err := rows.Scan(&sum); err != nil {
			return nil, err
		}
		out[sum] = true
	}
	return out, rows.Err()
}

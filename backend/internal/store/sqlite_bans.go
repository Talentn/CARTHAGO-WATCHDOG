package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

const banCols = `id, ref, player_hash, device_id, device_tpm, reason, rule, session_id, banned_by, banned_ms, effective_ms, lifted_by, lifted_ms, lift_note, shadow, shadow_of, landed_ms, expires_ms, tier, decision, confirmed_by, confirmed_ms, override_reason`

func scanBan(tenant string, sc interface{ Scan(...any) error }) (*Ban, error) {
	b := Ban{TenantID: tenant}
	var banned, effective, lifted, landed, expires, confirmed int64
	dest := []any{&b.ID, &b.Ref, &b.PlayerHash, &b.DeviceID, &b.DeviceTPM, &b.Reason, &b.Rule, &b.SessionID, &b.BannedBy, &banned, &effective, &b.LiftedBy, &lifted, &b.LiftNote,
		&b.Shadow, &b.ShadowOf, &landed, &expires, &b.Tier, &b.Decision, &b.ConfirmedBy, &confirmed, &b.OverrideReason}
	if tenant == "" {
		// The row leads with its tenant.
		dest = append([]any{&b.TenantID}, dest...)
	}
	if err := sc.Scan(dest...); err != nil {
		return nil, err
	}
	b.BannedAt, b.EffectiveAt = fromMS(banned), fromMS(effective)
	if lifted != 0 {
		b.LiftedAt = fromMS(lifted)
	}
	if landed != 0 {
		b.LandedAt = fromMS(landed)
	}
	if expires != 0 {
		b.ExpiresAt = fromMS(expires)
	}
	if confirmed != 0 {
		b.ConfirmedAt = fromMS(confirmed)
	}
	return &b, nil
}

func (s *SQLite) AddBan(ctx context.Context, b *Ban) error {
	if !b.endAllowed() {
		return ErrAutomaticWithoutEnd
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO bans (tenant_id, ref, player_hash, device_id, device_tpm, reason, rule, session_id, banned_by, banned_ms, effective_ms, shadow, shadow_of,
			expires_ms, tier, decision, confirmed_by, confirmed_ms, override_reason)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		b.TenantID, b.Ref, b.PlayerHash, b.DeviceID, b.DeviceTPM, b.Reason, b.Rule, b.SessionID, b.BannedBy, ms(b.BannedAt), ms(b.EffectiveAt), b.Shadow, b.ShadowOf,
		msOrZero(b.ExpiresAt), b.Tier, b.Decision, b.ConfirmedBy, msOrZero(b.ConfirmedAt), b.OverrideReason)
	if err != nil {
		return err
	}
	b.ID, err = res.LastInsertId()
	return err
}

func (s *SQLite) LiftBan(ctx context.Context, tenant string, id int64, by, note string, at time.Time) (*Ban, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE bans SET lifted_by = ?, lifted_ms = ?, lift_note = ? WHERE tenant_id = ? AND id = ? AND lifted_ms = 0`, by, ms(at), note, tenant, id)
	if err != nil {
		return nil, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return nil, err
	} else if n == 0 {
		return nil, ErrNotFound
	}
	return scanBan(tenant, s.db.QueryRowContext(ctx, `SELECT `+banCols+` FROM bans WHERE tenant_id = ? AND id = ?`, tenant, id))
}

func (s *SQLite) ListBans(ctx context.Context, tenant string, limit int) ([]Ban, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+banCols+` FROM bans WHERE tenant_id = ? ORDER BY id DESC LIMIT ?`, tenant, limitOr(limit, 200))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Ban
	for rows.Next() {
		b, err := scanBan(tenant, rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *b)
	}
	return out, rows.Err()
}

func (s *SQLite) StandingBan(ctx context.Context, tenant, playerHash, deviceID string, now time.Time) (*Ban, error) {
	b, err := scanBan(tenant, s.db.QueryRowContext(ctx, `SELECT `+banCols+` FROM bans
		WHERE tenant_id = ? AND lifted_ms = 0 AND (expires_ms = 0 OR expires_ms > ?) AND (player_hash = ? OR (? <> '' AND device_id = ?))
		ORDER BY effective_ms, id LIMIT 1`, tenant, ms(now), playerHash, deviceID, deviceID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return b, err
}

func (s *SQLite) GetBan(ctx context.Context, tenant string, id int64) (*Ban, error) {
	b, err := scanBan(tenant, s.db.QueryRowContext(ctx, `SELECT `+banCols+` FROM bans WHERE tenant_id = ? AND id = ?`, tenant, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return b, err
}

func (s *SQLite) GetBanByRef(ctx context.Context, tenant, ref string) (*Ban, error) {
	b, err := scanBan(tenant, s.db.QueryRowContext(ctx, `SELECT `+banCols+` FROM bans WHERE tenant_id = ? AND ref = ? ORDER BY id DESC LIMIT 1`, tenant, ref))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return b, err
}

func (s *SQLite) ReviewBan(ctx context.Context, tenant string, id int64, by string, at time.Time, expires *time.Time, override string) (*Ban, error) {
	if by == "" || by == BanAutomatic {
		return nil, ErrNoReviewer
	}
	q, args := `UPDATE bans SET confirmed_by = ?, confirmed_ms = ?`, []any{by, ms(at)}
	if expires != nil {
		q += `, expires_ms = ?, override_reason = ?`
		args = append(args, msOrZero(*expires), override)
	}
	q += ` WHERE tenant_id = ? AND id = ? AND lifted_ms = 0 AND (expires_ms = 0 OR expires_ms > ?)`
	res, err := s.db.ExecContext(ctx, q, append(args, tenant, id, ms(at))...)
	if err != nil {
		return nil, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return nil, err
	} else if n == 0 {
		return nil, ErrNotFound
	}
	return s.GetBan(ctx, tenant, id)
}

const proposalCols = `id, tenant_id, player_hash, device_id, session_id, rule, reason, tier, decision, created_ms, state, decided_by, decided_ms, note, ban_ref`

func scanProposal(sc interface{ Scan(...any) error }) (*BanProposal, error) {
	var p BanProposal
	var created, decided int64
	if err := sc.Scan(&p.ID, &p.TenantID, &p.PlayerHash, &p.DeviceID, &p.SessionID, &p.Rule, &p.Reason, &p.Tier, &p.Decision, &created, &p.State, &p.DecidedBy, &decided, &p.Note, &p.BanRef); err != nil {
		return nil, err
	}
	p.CreatedAt = fromMS(created)
	if decided != 0 {
		p.DecidedAt = fromMS(decided)
	}
	return &p, nil
}

func (s *SQLite) AddBanProposal(ctx context.Context, p *BanProposal) (bool, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO ban_proposals (tenant_id, player_hash, device_id, session_id, rule, reason, tier, decision, created_ms, state)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open') ON CONFLICT (tenant_id, player_hash) WHERE state = 'open' DO NOTHING`,
		p.TenantID, p.PlayerHash, p.DeviceID, p.SessionID, p.Rule, p.Reason, p.Tier, p.Decision, ms(p.CreatedAt))
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return false, err
	} else if n == 1 {
		p.ID, err = res.LastInsertId()
		p.State = ProposalOpen
		return true, err
	}
	open, err := scanProposal(s.db.QueryRowContext(ctx, `SELECT `+proposalCols+` FROM ban_proposals WHERE tenant_id = ? AND player_hash = ? AND state = 'open'`, p.TenantID, p.PlayerHash))
	if err != nil {
		return false, err
	}
	*p = *open
	return false, nil
}

func (s *SQLite) ListBanProposals(ctx context.Context, tenant, state string, limit int) ([]BanProposal, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+proposalCols+` FROM ban_proposals WHERE tenant_id = ? AND (? = '' OR state = ?) ORDER BY id DESC LIMIT ?`,
		tenant, state, state, limitOr(limit, 200))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BanProposal
	for rows.Next() {
		p, err := scanProposal(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

func (s *SQLite) DecideBanProposal(ctx context.Context, tenant string, id int64, state, by, note, banRef string, at time.Time) (*BanProposal, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE ban_proposals SET state = ?, decided_by = ?, decided_ms = ?, note = ?, ban_ref = ? WHERE tenant_id = ? AND id = ? AND state = 'open'`,
		state, by, ms(at), note, banRef, tenant, id)
	if err != nil {
		return nil, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return nil, err
	} else if n == 0 {
		return nil, ErrNotFound
	}
	return scanProposal(s.db.QueryRowContext(ctx, `SELECT `+proposalCols+` FROM ban_proposals WHERE tenant_id = ? AND id = ?`, tenant, id))
}

const appealCols = `id, tenant_id, ban_id, ban_ref, player_hash, statement, created_ms, state, decided_by, decided_ms, note`

func scanAppeal(sc interface{ Scan(...any) error }) (*BanAppeal, error) {
	var a BanAppeal
	var created, decided int64
	if err := sc.Scan(&a.ID, &a.TenantID, &a.BanID, &a.BanRef, &a.PlayerHash, &a.Statement, &created, &a.State, &a.DecidedBy, &decided, &a.Note); err != nil {
		return nil, err
	}
	a.CreatedAt = fromMS(created)
	if decided != 0 {
		a.DecidedAt = fromMS(decided)
	}
	return &a, nil
}

func (s *SQLite) AddBanAppeal(ctx context.Context, a *BanAppeal) (bool, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO ban_appeals (tenant_id, ban_id, ban_ref, player_hash, statement, created_ms, state)
		VALUES (?, ?, ?, ?, ?, ?, 'open') ON CONFLICT (tenant_id, ban_id) WHERE state = 'open' DO NOTHING`,
		a.TenantID, a.BanID, a.BanRef, a.PlayerHash, a.Statement, ms(a.CreatedAt))
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return false, err
	} else if n == 1 {
		a.ID, err = res.LastInsertId()
		a.State = AppealOpen
		return true, err
	}
	open, err := scanAppeal(s.db.QueryRowContext(ctx, `SELECT `+appealCols+` FROM ban_appeals WHERE tenant_id = ? AND ban_id = ? AND state = 'open'`, a.TenantID, a.BanID))
	if err != nil {
		return false, err
	}
	*a = *open
	return false, nil
}

func (s *SQLite) ListBanAppeals(ctx context.Context, tenant, state string, banID int64, limit int) ([]BanAppeal, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+appealCols+` FROM ban_appeals WHERE tenant_id = ? AND (? = '' OR state = ?) AND (? = 0 OR ban_id = ?) ORDER BY id DESC LIMIT ?`,
		tenant, state, state, banID, banID, limitOr(limit, 200))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BanAppeal
	for rows.Next() {
		a, err := scanAppeal(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

func (s *SQLite) DecideBanAppeal(ctx context.Context, tenant string, id int64, state, by, note string, at time.Time) (*BanAppeal, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE ban_appeals SET state = ?, decided_by = ?, decided_ms = ?, note = ? WHERE tenant_id = ? AND id = ? AND state = 'open'`,
		state, by, ms(at), note, tenant, id)
	if err != nil {
		return nil, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return nil, err
	} else if n == 0 {
		return nil, ErrNotFound
	}
	return scanAppeal(s.db.QueryRowContext(ctx, `SELECT `+appealCols+` FROM ban_appeals WHERE tenant_id = ? AND id = ?`, tenant, id))
}

func (s *SQLite) BanDelay(ctx context.Context, tenant string) (time.Duration, error) {
	var min int64
	err := s.db.QueryRowContext(ctx, `SELECT auto_delay_min FROM ban_settings WHERE tenant_id = ?`, tenant).Scan(&min)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return time.Duration(min) * time.Minute, err
}

func (s *SQLite) SetBanDelay(ctx context.Context, tenant string, d time.Duration) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO ban_settings (tenant_id, auto_delay_min) VALUES (?, ?)
		ON CONFLICT (tenant_id) DO UPDATE SET auto_delay_min = excluded.auto_delay_min`, tenant, int64(clampBanDelay(d)/time.Minute))
	return err
}

func clampBanDelay(d time.Duration) time.Duration {
	return min(max(d, 0), MaxBanDelay).Truncate(time.Minute)
}

func (s *SQLite) ShadowPeriod(ctx context.Context, tenant string) (time.Duration, error) {
	var sec int64
	err := s.db.QueryRowContext(ctx, `SELECT shadow_s FROM ban_settings WHERE tenant_id = ?`, tenant).Scan(&sec)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return time.Duration(sec) * time.Second, err
}

func (s *SQLite) SetShadowPeriod(ctx context.Context, tenant string, d time.Duration) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO ban_settings (tenant_id, shadow_s) VALUES (?, ?)
		ON CONFLICT (tenant_id) DO UPDATE SET shadow_s = excluded.shadow_s`, tenant, int64(clampShadowPeriod(d)/time.Second))
	return err
}

func (s *SQLite) ListShadowBans(ctx context.Context, tenant string) ([]Ban, error) {
	q, args := `SELECT tenant_id, `+banCols+` FROM bans WHERE shadow AND lifted_ms = 0 AND landed_ms = 0 ORDER BY effective_ms, id`, []any{}
	if tenant != "" {
		q, args = `SELECT `+banCols+` FROM bans WHERE tenant_id = ? AND shadow AND lifted_ms = 0 AND landed_ms = 0 ORDER BY effective_ms, id`, []any{tenant}
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Ban
	for rows.Next() {
		b, err := scanBan(tenant, rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *b)
	}
	return out, rows.Err()
}

func (s *SQLite) LandShadowBan(ctx context.Context, tenant string, id int64, at time.Time) (*Ban, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE bans SET landed_ms = ?, effective_ms = MIN(effective_ms, ?)
		WHERE tenant_id = ? AND id = ? AND shadow AND lifted_ms = 0 AND landed_ms = 0`, ms(at), ms(at), tenant, id)
	if err != nil {
		return nil, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return nil, err
	} else if n == 0 {
		return nil, ErrNotFound
	}
	return scanBan(tenant, s.db.QueryRowContext(ctx, `SELECT `+banCols+` FROM bans WHERE tenant_id = ? AND id = ?`, tenant, id))
}

func (s *SQLite) ListShadowMembers(ctx context.Context, tenant, of string) ([]Ban, error) {
	if of == "" {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+banCols+` FROM bans WHERE tenant_id = ? AND shadow_of = ? ORDER BY id DESC`, tenant, of)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Ban
	for rows.Next() {
		b, err := scanBan(tenant, rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *b)
	}
	return out, rows.Err()
}

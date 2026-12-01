package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

const banCols = `id, ref, player_hash, device_id, device_tpm, reason, rule, session_id, banned_by, banned_ms, effective_ms, lifted_by, lifted_ms, lift_note, shadow, shadow_of, landed_ms, expires_ms, tier, decision, confirmed_by, confirmed_ms, override_reason`

func scanBan(tenant string, sc interface{ Scan(...any) error }) (*Ban, error) {
	b := Ban{TenantID: tenant}
	var banned, effective, lifted, landed, expires, confirmed int64
	dest := []any{&b.ID, &b.Ref, &b.PlayerHash, &b.DeviceID, &b.DeviceTPM, &b.Reason, &b.Rule, &b.SessionID, &b.BannedBy, &banned, &effective, &b.LiftedBy, &lifted, &b.LiftNote,
		&b.Shadow, &b.ShadowOf, &landed, &expires, &b.Tier, &b.Decision, &b.ConfirmedBy, &confirmed, &b.OverrideReason}
	if tenant == "" {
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

// AddBanTx inserts a ban inside an existing PostgreSQL transaction so callers can
// atomically enqueue River jobs (e.g. delayed ban enforcement or shadow-pool landing).
func (s *Postgres) AddBanTx(ctx context.Context, tx pgx.Tx, b *Ban) error {
	if !b.endAllowed() {
		return ErrAutomaticWithoutEnd
	}
	return tx.QueryRow(ctx, `INSERT INTO bans (tenant_id, ref, player_hash, device_id, device_tpm, reason, rule, session_id, banned_by, banned_ms, effective_ms, shadow, shadow_of,
			expires_ms, tier, decision, confirmed_by, confirmed_ms, override_reason)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
		RETURNING id`,
		b.TenantID, b.Ref, b.PlayerHash, b.DeviceID, b.DeviceTPM, b.Reason, b.Rule, b.SessionID, b.BannedBy, ms(b.BannedAt), ms(b.EffectiveAt), b.Shadow, b.ShadowOf,
		msOrZero(b.ExpiresAt), b.Tier, b.Decision, b.ConfirmedBy, msOrZero(b.ConfirmedAt), b.OverrideReason).Scan(&b.ID)
}

func (s *Postgres) AddBan(ctx context.Context, b *Ban) error {
	if !b.endAllowed() {
		return ErrAutomaticWithoutEnd
	}
	return s.pool.QueryRow(ctx, `INSERT INTO bans (tenant_id, ref, player_hash, device_id, device_tpm, reason, rule, session_id, banned_by, banned_ms, effective_ms, shadow, shadow_of,
			expires_ms, tier, decision, confirmed_by, confirmed_ms, override_reason)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
		RETURNING id`,
		b.TenantID, b.Ref, b.PlayerHash, b.DeviceID, b.DeviceTPM, b.Reason, b.Rule, b.SessionID, b.BannedBy, ms(b.BannedAt), ms(b.EffectiveAt), b.Shadow, b.ShadowOf,
		msOrZero(b.ExpiresAt), b.Tier, b.Decision, b.ConfirmedBy, msOrZero(b.ConfirmedAt), b.OverrideReason).Scan(&b.ID)
}

func (s *Postgres) LiftBan(ctx context.Context, tenant string, id int64, by, note string, at time.Time) (*Ban, error) {
	b, err := scanBan(tenant, s.pool.QueryRow(ctx, `UPDATE bans SET lifted_by = $1, lifted_ms = $2, lift_note = $3
		WHERE tenant_id = $4 AND id = $5 AND lifted_ms = 0 RETURNING `+banCols, by, ms(at), note, tenant, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return b, err
}

func (s *Postgres) ListBans(ctx context.Context, tenant string, limit int) ([]Ban, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+banCols+` FROM bans WHERE tenant_id = $1 ORDER BY id DESC LIMIT $2`, tenant, limitOr(limit, 200))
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

func (s *Postgres) StandingBan(ctx context.Context, tenant, playerHash, deviceID string, now time.Time) (*Ban, error) {
	b, err := scanBan(tenant, s.pool.QueryRow(ctx, `SELECT `+banCols+` FROM bans
		WHERE tenant_id = $1 AND lifted_ms = 0 AND (expires_ms = 0 OR expires_ms > $2) AND (player_hash = $3 OR ($4 <> '' AND device_id = $4))
		ORDER BY effective_ms, id LIMIT 1`, tenant, ms(now), playerHash, deviceID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return b, err
}

func (s *Postgres) GetBan(ctx context.Context, tenant string, id int64) (*Ban, error) {
	b, err := scanBan(tenant, s.pool.QueryRow(ctx, `SELECT `+banCols+` FROM bans WHERE tenant_id = $1 AND id = $2`, tenant, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return b, err
}

func (s *Postgres) GetBanByRef(ctx context.Context, tenant, ref string) (*Ban, error) {
	b, err := scanBan(tenant, s.pool.QueryRow(ctx, `SELECT `+banCols+` FROM bans WHERE tenant_id = $1 AND ref = $2 ORDER BY id DESC LIMIT 1`, tenant, ref))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return b, err
}

func (s *Postgres) ReviewBan(ctx context.Context, tenant string, id int64, by string, at time.Time, expires *time.Time, override string) (*Ban, error) {
	if by == "" || by == BanAutomatic {
		return nil, ErrNoReviewer
	}
	q, args := `UPDATE bans SET confirmed_by = $1, confirmed_ms = $2`, []any{by, ms(at)}
	if expires != nil {
		args = append(args, msOrZero(*expires), override)
		q += fmt.Sprintf(`, expires_ms = $%d, override_reason = $%d`, len(args)-1, len(args))
	}
	args = append(args, tenant, id, ms(at))
	q += fmt.Sprintf(` WHERE tenant_id = $%d AND id = $%d AND lifted_ms = 0 AND (expires_ms = 0 OR expires_ms > $%d) RETURNING `+banCols, len(args)-2, len(args)-1, len(args))
	b, err := scanBan(tenant, s.pool.QueryRow(ctx, q, args...))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return b, err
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

func (s *Postgres) AddBanProposal(ctx context.Context, p *BanProposal) (bool, error) {
	err := s.pool.QueryRow(ctx, `INSERT INTO ban_proposals (tenant_id, player_hash, device_id, session_id, rule, reason, tier, decision, created_ms, state)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'open') ON CONFLICT (tenant_id, player_hash) WHERE state = 'open' DO NOTHING RETURNING id`,
		p.TenantID, p.PlayerHash, p.DeviceID, p.SessionID, p.Rule, p.Reason, p.Tier, p.Decision, ms(p.CreatedAt)).Scan(&p.ID)
	if err == nil {
		p.State = ProposalOpen
		return true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return false, err
	}
	open, err := scanProposal(s.pool.QueryRow(ctx, `SELECT `+proposalCols+` FROM ban_proposals WHERE tenant_id = $1 AND player_hash = $2 AND state = 'open'`, p.TenantID, p.PlayerHash))
	if err != nil {
		return false, err
	}
	*p = *open
	return false, nil
}

func (s *Postgres) ListBanProposals(ctx context.Context, tenant, state string, limit int) ([]BanProposal, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+proposalCols+` FROM ban_proposals WHERE tenant_id = $1 AND ($2 = '' OR state = $2) ORDER BY id DESC LIMIT $3`,
		tenant, state, limitOr(limit, 200))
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

func (s *Postgres) DecideBanProposal(ctx context.Context, tenant string, id int64, state, by, note, banRef string, at time.Time) (*BanProposal, error) {
	p, err := scanProposal(s.pool.QueryRow(ctx, `UPDATE ban_proposals SET state = $1, decided_by = $2, decided_ms = $3, note = $4, ban_ref = $5
		WHERE tenant_id = $6 AND id = $7 AND state = 'open' RETURNING `+proposalCols,
		state, by, ms(at), note, banRef, tenant, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return p, err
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

func (s *Postgres) AddBanAppeal(ctx context.Context, a *BanAppeal) (bool, error) {
	err := s.pool.QueryRow(ctx, `INSERT INTO ban_appeals (tenant_id, ban_id, ban_ref, player_hash, statement, created_ms, state)
		VALUES ($1, $2, $3, $4, $5, $6, 'open') ON CONFLICT (tenant_id, ban_id) WHERE state = 'open' DO NOTHING RETURNING id`,
		a.TenantID, a.BanID, a.BanRef, a.PlayerHash, a.Statement, ms(a.CreatedAt)).Scan(&a.ID)
	if err == nil {
		a.State = AppealOpen
		return true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return false, err
	}
	open, err := scanAppeal(s.pool.QueryRow(ctx, `SELECT `+appealCols+` FROM ban_appeals WHERE tenant_id = $1 AND ban_id = $2 AND state = 'open'`, a.TenantID, a.BanID))
	if err != nil {
		return false, err
	}
	*a = *open
	return false, nil
}

func (s *Postgres) ListBanAppeals(ctx context.Context, tenant, state string, banID int64, limit int) ([]BanAppeal, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+appealCols+` FROM ban_appeals WHERE tenant_id = $1 AND ($2 = '' OR state = $2) AND ($3 = 0 OR ban_id = $3) ORDER BY id DESC LIMIT $4`,
		tenant, state, banID, limitOr(limit, 200))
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

func (s *Postgres) DecideBanAppeal(ctx context.Context, tenant string, id int64, state, by, note string, at time.Time) (*BanAppeal, error) {
	a, err := scanAppeal(s.pool.QueryRow(ctx, `UPDATE ban_appeals SET state = $1, decided_by = $2, decided_ms = $3, note = $4
		WHERE tenant_id = $5 AND id = $6 AND state = 'open' RETURNING `+appealCols,
		state, by, ms(at), note, tenant, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return a, err
}

func (s *Postgres) BanDelay(ctx context.Context, tenant string) (time.Duration, error) {
	var mins int64
	err := s.pool.QueryRow(ctx, `SELECT auto_delay_min FROM ban_settings WHERE tenant_id = $1`, tenant).Scan(&mins)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	return time.Duration(mins) * time.Minute, err
}

func (s *Postgres) SetBanDelay(ctx context.Context, tenant string, d time.Duration) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO ban_settings (tenant_id, auto_delay_min) VALUES ($1, $2)
		ON CONFLICT (tenant_id) DO UPDATE SET auto_delay_min = excluded.auto_delay_min`, tenant, int64(clampBanDelay(d)/time.Minute))
	return err
}

func clampBanDelay(d time.Duration) time.Duration {
	return min(max(d, 0), MaxBanDelay).Truncate(time.Minute)
}

func (s *Postgres) ShadowPeriod(ctx context.Context, tenant string) (time.Duration, error) {
	var sec int64
	err := s.pool.QueryRow(ctx, `SELECT shadow_s FROM ban_settings WHERE tenant_id = $1`, tenant).Scan(&sec)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	return time.Duration(sec) * time.Second, err
}

func (s *Postgres) SetShadowPeriod(ctx context.Context, tenant string, d time.Duration) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO ban_settings (tenant_id, shadow_s) VALUES ($1, $2)
		ON CONFLICT (tenant_id) DO UPDATE SET shadow_s = excluded.shadow_s`, tenant, int64(clampShadowPeriod(d)/time.Second))
	return err
}

func (s *Postgres) ListShadowBans(ctx context.Context, tenant string) ([]Ban, error) {
	q, args := `SELECT tenant_id, `+banCols+` FROM bans WHERE shadow AND lifted_ms = 0 AND landed_ms = 0 ORDER BY effective_ms, id`, []any{}
	if tenant != "" {
		q, args = `SELECT `+banCols+` FROM bans WHERE tenant_id = $1 AND shadow AND lifted_ms = 0 AND landed_ms = 0 ORDER BY effective_ms, id`, []any{tenant}
	}
	rows, err := s.pool.Query(ctx, q, args...)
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

func (s *Postgres) LandShadowBan(ctx context.Context, tenant string, id int64, at time.Time) (*Ban, error) {
	b, err := scanBan(tenant, s.pool.QueryRow(ctx, `UPDATE bans SET landed_ms = $1, effective_ms = LEAST(effective_ms, $1)
		WHERE tenant_id = $2 AND id = $3 AND shadow AND lifted_ms = 0 AND landed_ms = 0 RETURNING `+banCols, ms(at), tenant, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return b, err
}

func (s *Postgres) ListShadowMembers(ctx context.Context, tenant, of string) ([]Ban, error) {
	if of == "" {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT `+banCols+` FROM bans WHERE tenant_id = $1 AND shadow_of = $2 ORDER BY id DESC`, tenant, of)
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

package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

func (s *Postgres) SetAuditSeal(seal func(hash string) string) {
	s.auth.mu.Lock()
	s.auth.seal = seal
	s.auth.mu.Unlock()
}

func (s *Postgres) auditSeal() func(string) string {
	s.auth.mu.RLock()
	defer s.auth.mu.RUnlock()
	return s.auth.seal
}

const dashUserCols = `id, tenant_id, name, role, password_hash, totp_secret, totp_last_step, disabled, created_ms, created_by, password_changed_ms, last_login_ms`

type rowScanner interface{ Scan(dest ...any) error }

func scanDashUser(r rowScanner) (*DashUser, error) {
	var u DashUser
	var created, changed, login int64
	err := r.Scan(&u.ID, &u.TenantID, &u.Name, &u.Role, &u.PasswordHash, &u.TOTPSecret, &u.TOTPLastStep, &u.Disabled, &created, &u.CreatedBy, &changed, &login)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	u.CreatedAt, u.PasswordChangedAt = fromMS(created), fromMS(changed)
	if login > 0 {
		u.LastLoginAt = fromMS(login)
	}
	return &u, nil
}

func msOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return ms(t)
}

func (s *Postgres) CountDashUsers(ctx context.Context, tenant string) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM dashboard_users WHERE tenant_id = $1`, tenant).Scan(&n)
	return n, err
}

func (s *Postgres) CreateDashUser(ctx context.Context, u *DashUser) error {
	err := s.pool.QueryRow(ctx, `INSERT INTO dashboard_users (tenant_id, name, role, password_hash, totp_secret, disabled, created_ms, created_by, password_changed_ms, last_login_ms)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) ON CONFLICT (tenant_id, name) DO NOTHING RETURNING id`,
		u.TenantID, u.Name, u.Role, u.PasswordHash, u.TOTPSecret, u.Disabled, ms(u.CreatedAt), u.CreatedBy, ms(u.PasswordChangedAt), msOrZero(u.LastLoginAt)).Scan(&u.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrConflict
	}
	return err
}

func (s *Postgres) GetDashUser(ctx context.Context, tenant string, id int64) (*DashUser, error) {
	return scanDashUser(s.pool.QueryRow(ctx, `SELECT `+dashUserCols+` FROM dashboard_users WHERE tenant_id = $1 AND id = $2`, tenant, id))
}

func (s *Postgres) GetDashUserByName(ctx context.Context, tenant, name string) (*DashUser, error) {
	return scanDashUser(s.pool.QueryRow(ctx, `SELECT `+dashUserCols+` FROM dashboard_users WHERE tenant_id = $1 AND name = $2`, tenant, name))
}

func (s *Postgres) ListDashUsers(ctx context.Context, tenant string) ([]DashUser, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+dashUserCols+` FROM dashboard_users WHERE tenant_id = $1 ORDER BY name`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DashUser
	for rows.Next() {
		u, err := scanDashUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	return out, rows.Err()
}

func (s *Postgres) UpdateDashUser(ctx context.Context, tenant string, id int64, ch DashUserChange) error {
	var set []string
	var args []any
	add := func(col string, v any) {
		args = append(args, v)
		set = append(set, fmt.Sprintf("%s = $%d", col, len(args)))
	}
	if ch.Role != nil {
		add("role", *ch.Role)
	}
	if ch.Disabled != nil {
		add("disabled", *ch.Disabled)
	}
	if ch.PasswordHash != nil {
		add("password_hash", *ch.PasswordHash)
		add("password_changed_ms", ms(ch.PasswordChangedAt))
	}
	if ch.TOTPSecret != nil {
		add("totp_secret", *ch.TOTPSecret)
		set = append(set, "totp_last_step = 0")
	}
	if ch.LastLoginAt != nil {
		add("last_login_ms", msOrZero(*ch.LastLoginAt))
	}
	if len(set) == 0 {
		_, err := s.GetDashUser(ctx, tenant, id)
		return err
	}
	args = append(args, tenant, id)
	q := fmt.Sprintf(`UPDATE dashboard_users SET %s WHERE tenant_id = $%d AND id = $%d`, strings.Join(set, ", "), len(args)-1, len(args)) // #nosec G202 -- only constant column names from this function are joined; every value is bound
	res, err := s.pool.Exec(ctx, q, args...)
	if err != nil {
		return err
	}
	if res.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Postgres) AdvanceTOTPStep(ctx context.Context, tenant string, userID, step int64) (bool, error) {
	res, err := s.pool.Exec(ctx, `UPDATE dashboard_users SET totp_last_step = $1 WHERE tenant_id = $2 AND id = $3 AND totp_last_step < $1`, step, tenant, userID)
	if err != nil {
		return false, err
	}
	return res.RowsAffected() == 1, nil
}

func (s *Postgres) SetRecoveryCodes(ctx context.Context, tenant string, userID int64, hashes []string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var owned int
	if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM dashboard_users WHERE id = $1 AND tenant_id = $2`, userID, tenant).Scan(&owned); err != nil {
		return err
	}
	if owned == 0 {
		return ErrNotFound
	}
	if _, err := tx.Exec(ctx, `DELETE FROM dashboard_recovery_codes WHERE user_id = $1`, userID); err != nil {
		return err
	}
	for _, h := range hashes {
		if _, err := tx.Exec(ctx, `INSERT INTO dashboard_recovery_codes (user_id, code_hash) VALUES ($1, $2)`, userID, h); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (s *Postgres) UseRecoveryCode(ctx context.Context, tenant string, userID int64, hash string) (bool, error) {
	res, err := s.pool.Exec(ctx, `DELETE FROM dashboard_recovery_codes WHERE user_id = $1 AND code_hash = $2
		AND EXISTS (SELECT 1 FROM dashboard_users u WHERE u.id = $1 AND u.tenant_id = $3)`, userID, hash, tenant)
	if err != nil {
		return false, err
	}
	return res.RowsAffected() == 1, nil
}

func (s *Postgres) CountRecoveryCodes(ctx context.Context, tenant string, userID int64) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM dashboard_recovery_codes WHERE user_id = $1
		AND EXISTS (SELECT 1 FROM dashboard_users u WHERE u.id = $1 AND u.tenant_id = $2)`, userID, tenant).Scan(&n)
	return n, err
}

// #nosec G101 -- a list of column names, not a credential
const passkeyCols = `id, tenant_id, user_id, credential_id, public_key, alg, sign_count, rp_id, name, created_ms, last_used_ms`

func (s *Postgres) AddPasskey(ctx context.Context, p *Passkey) error {
	err := s.pool.QueryRow(ctx, `INSERT INTO dashboard_passkeys (tenant_id, user_id, credential_id, public_key, alg, sign_count, rp_id, name, created_ms, last_used_ms)
		SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10 WHERE EXISTS (SELECT 1 FROM dashboard_users u WHERE u.id = $2 AND u.tenant_id = $1)
		ON CONFLICT (credential_id) DO NOTHING RETURNING id`,
		p.TenantID, p.UserID, p.CredentialID, p.PublicKey, p.Alg, int64(p.SignCount), p.RPID, p.Name, ms(p.CreatedAt), msOrZero(p.LastUsedAt)).Scan(&p.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		if _, err := s.GetDashUser(ctx, p.TenantID, p.UserID); err != nil {
			return err
		}
		return ErrConflict
	}
	return err
}

func (s *Postgres) ListPasskeys(ctx context.Context, tenant string, userID int64) ([]Passkey, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+passkeyCols+` FROM dashboard_passkeys WHERE tenant_id = $1 AND user_id = $2 ORDER BY id`, tenant, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Passkey
	for rows.Next() {
		var p Passkey
		var count, created, used int64
		if err := rows.Scan(&p.ID, &p.TenantID, &p.UserID, &p.CredentialID, &p.PublicKey, &p.Alg, &count, &p.RPID, &p.Name, &created, &used); err != nil {
			return nil, err
		}
		p.SignCount, p.CreatedAt = uint32(count), fromMS(created) // #nosec G115 -- the column holds what was written from a uint32
		if used > 0 {
			p.LastUsedAt = fromMS(used)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Postgres) PasskeyCounts(ctx context.Context, tenant string) (map[int64]int, error) {
	rows, err := s.pool.Query(ctx, `SELECT user_id, COUNT(*) FROM dashboard_passkeys WHERE tenant_id = $1 GROUP BY user_id`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int{}
	for rows.Next() {
		var id int64
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

func (s *Postgres) UsePasskey(ctx context.Context, tenant string, userID, id int64, signCount uint32, at time.Time) error {
	res, err := s.pool.Exec(ctx, `UPDATE dashboard_passkeys SET sign_count = $1, last_used_ms = $2 WHERE tenant_id = $3 AND user_id = $4 AND id = $5`, int64(signCount), ms(at), tenant, userID, id)
	if err != nil {
		return err
	}
	if res.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Postgres) DeletePasskey(ctx context.Context, tenant string, userID, id int64) error {
	res, err := s.pool.Exec(ctx, `DELETE FROM dashboard_passkeys WHERE tenant_id = $1 AND user_id = $2 AND id = $3`, tenant, userID, id)
	if err != nil {
		return err
	}
	if res.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Postgres) DeletePasskeys(ctx context.Context, tenant string, userID int64) (int, error) {
	res, err := s.pool.Exec(ctx, `DELETE FROM dashboard_passkeys WHERE tenant_id = $1 AND user_id = $2`, tenant, userID)
	if err != nil {
		return 0, err
	}
	return int(res.RowsAffected()), nil
}

const dashInviteCols = `token_hash, tenant_id, kind, name, role, user_id, created_by, created_ms, expires_ms, used_ms`

func scanDashInvite(r rowScanner) (*DashInvite, error) {
	var v DashInvite
	var created, expires, used int64
	err := r.Scan(&v.TokenHash, &v.TenantID, &v.Kind, &v.Name, &v.Role, &v.UserID, &v.CreatedBy, &created, &expires, &used)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	v.CreatedAt, v.ExpiresAt = fromMS(created), fromMS(expires)
	if used > 0 {
		v.UsedAt = fromMS(used)
	}
	return &v, nil
}

func (s *Postgres) CreateDashInvite(ctx context.Context, v *DashInvite) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO dashboard_invites (`+dashInviteCols+`) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 0)`,
		v.TokenHash, v.TenantID, v.Kind, v.Name, v.Role, v.UserID, v.CreatedBy, ms(v.CreatedAt), ms(v.ExpiresAt))
	return err
}

func (s *Postgres) GetDashInvite(ctx context.Context, tokenHash string, now time.Time) (*DashInvite, error) {
	return scanDashInvite(s.pool.QueryRow(ctx, `SELECT `+dashInviteCols+` FROM dashboard_invites WHERE token_hash = $1 AND used_ms = 0 AND expires_ms > $2`, tokenHash, ms(now)))
}

func (s *Postgres) RedeemDashInvite(ctx context.Context, tokenHash string, now time.Time) (*DashInvite, error) {
	return scanDashInvite(s.pool.QueryRow(ctx, `UPDATE dashboard_invites SET used_ms = $1 WHERE token_hash = $2 AND used_ms = 0 AND expires_ms > $1 RETURNING `+dashInviteCols, ms(now), tokenHash))
}

func (s *Postgres) ListDashInvites(ctx context.Context, tenant string, now time.Time) ([]DashInvite, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+dashInviteCols+` FROM dashboard_invites WHERE tenant_id = $1 AND used_ms = 0 AND expires_ms > $2 ORDER BY created_ms DESC`, tenant, ms(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DashInvite
	for rows.Next() {
		v, err := scanDashInvite(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *v)
	}
	return out, rows.Err()
}

func (s *Postgres) RevokeDashInvite(ctx context.Context, tenant, tokenHash string) error {
	res, err := s.pool.Exec(ctx, `DELETE FROM dashboard_invites WHERE tenant_id = $1 AND token_hash = $2 AND used_ms = 0`, tenant, tokenHash)
	if err != nil {
		return err
	}
	if res.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Postgres) RevokeDashResets(ctx context.Context, tenant string, userID int64) (int, error) {
	res, err := s.pool.Exec(ctx, `DELETE FROM dashboard_invites WHERE tenant_id = $1 AND kind = $2 AND user_id = $3 AND used_ms = 0`, tenant, InviteReset, userID)
	if err != nil {
		return 0, err
	}
	return int(res.RowsAffected()), nil
}

const dashSessionCols = `id_hash, tenant_id, user_id, kind, created_ms, last_seen_ms, expires_ms, ip, user_agent, reauth_ms, challenge`

func scanDashSession(r rowScanner) (*DashSession, error) {
	var x DashSession
	var created, seen, expires, reauth int64
	err := r.Scan(&x.IDHash, &x.TenantID, &x.UserID, &x.Kind, &created, &seen, &expires, &x.IP, &x.UserAgent, &reauth, &x.Challenge)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	x.CreatedAt, x.LastSeenAt, x.ExpiresAt = fromMS(created), fromMS(seen), fromMS(expires)
	if reauth > 0 {
		x.ReauthAt = fromMS(reauth)
	}
	return &x, nil
}

func (s *Postgres) PutDashSession(ctx context.Context, x *DashSession) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO dashboard_sessions (`+dashSessionCols+`) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		x.IDHash, x.TenantID, x.UserID, x.Kind, ms(x.CreatedAt), ms(x.LastSeenAt), ms(x.ExpiresAt), x.IP, x.UserAgent, msOrZero(x.ReauthAt), x.Challenge)
	return err
}

func (s *Postgres) GetDashSession(ctx context.Context, idHash string) (*DashSession, error) {
	return scanDashSession(s.pool.QueryRow(ctx, `SELECT `+dashSessionCols+` FROM dashboard_sessions WHERE id_hash = $1`, idHash))
}

func (s *Postgres) TouchDashSession(ctx context.Context, idHash string, at time.Time) error {
	_, err := s.pool.Exec(ctx, `UPDATE dashboard_sessions SET last_seen_ms = $1 WHERE id_hash = $2`, ms(at), idHash)
	return err
}

func (s *Postgres) DeleteDashSession(ctx context.Context, idHash string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM dashboard_sessions WHERE id_hash = $1`, idHash)
	return err
}

func (s *Postgres) DeleteDashSessions(ctx context.Context, tenant string, userID int64, exceptHash string) (int, error) {
	res, err := s.pool.Exec(ctx, `DELETE FROM dashboard_sessions WHERE tenant_id = $1 AND user_id = $2 AND id_hash <> $3`, tenant, userID, exceptHash)
	if err != nil {
		return 0, err
	}
	return int(res.RowsAffected()), nil
}

func (s *Postgres) ListDashSessions(ctx context.Context, tenant string, userID int64, now time.Time) ([]DashSession, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+dashSessionCols+` FROM dashboard_sessions WHERE tenant_id = $1 AND user_id = $2 AND expires_ms > $3 ORDER BY last_seen_ms DESC`, tenant, userID, ms(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DashSession
	for rows.Next() {
		x, err := scanDashSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}

func (s *Postgres) PruneDashSessions(ctx context.Context, now, idleBefore time.Time) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM dashboard_sessions WHERE expires_ms <= $1 OR last_seen_ms < $2`, ms(now), msOrZero(idleBefore))
	return err
}

func (s *Postgres) ConfirmDashSession(ctx context.Context, idHash string, at time.Time) error {
	_, err := s.pool.Exec(ctx, `UPDATE dashboard_sessions SET reauth_ms = $1 WHERE id_hash = $2`, ms(at), idHash)
	return err
}

func (s *Postgres) SetDashChallenge(ctx context.Context, idHash, challenge string) error {
	_, err := s.pool.Exec(ctx, `UPDATE dashboard_sessions SET challenge = $1 WHERE id_hash = $2`, challenge, idHash)
	return err
}

func (s *Postgres) TakeDashChallenge(ctx context.Context, idHash, challenge string) (bool, error) {
	if challenge == "" {
		return false, nil
	}
	res, err := s.pool.Exec(ctx, `UPDATE dashboard_sessions SET challenge = '' WHERE id_hash = $1 AND challenge = $2`, idHash, challenge)
	if err != nil {
		return false, err
	}
	return res.RowsAffected() == 1, nil
}

func (s *Postgres) GetTenantSettings(ctx context.Context, tenant string) (TenantSettings, error) {
	var t TenantSettings
	err := s.pool.QueryRow(ctx, `SELECT require_totp FROM dashboard_tenant_settings WHERE tenant_id = $1`, tenant).Scan(&t.RequireTOTP)
	if errors.Is(err, pgx.ErrNoRows) {
		return TenantSettings{}, nil
	}
	return t, err
}

func (s *Postgres) PutTenantSettings(ctx context.Context, tenant string, t TenantSettings) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO dashboard_tenant_settings (tenant_id, require_totp) VALUES ($1, $2)
		ON CONFLICT (tenant_id) DO UPDATE SET require_totp = excluded.require_totp`, tenant, t.RequireTOTP)
	return err
}

// AppendAudit serializes writers per tenant and schema with a transaction-scoped advisory
// lock so concurrent processes never fork the audit hash chain.
func (s *Postgres) AppendAudit(ctx context.Context, e *AuditEntry) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	lockKey := "dashboard_audit:" + s.schema + ":" + e.TenantID
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, lockKey); err != nil {
		return err
	}
	var prev string
	err = tx.QueryRow(ctx, `SELECT hash FROM dashboard_audit WHERE tenant_id = $1 ORDER BY id DESC LIMIT 1`, e.TenantID).Scan(&prev)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	e.At = fromMS(ms(e.At))
	if errors.Is(err, pgx.ErrNoRows) {
		err = tx.QueryRow(ctx, `SELECT hash FROM dashboard_audit_floor WHERE tenant_id = $1`, e.TenantID).Scan(&prev)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
	}
	e.PrevHash, e.Hash, e.Seal = prev, auditHash(prev, e), ""
	if seal := s.auditSeal(); seal != nil {
		e.Seal = seal(e.Hash)
	}
	if err := tx.QueryRow(ctx, `INSERT INTO dashboard_audit (tenant_id, at_ms, actor_id, actor, ip, action, target, detail, prev_hash, hash, seal)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING id`,
		e.TenantID, ms(e.At), e.ActorID, e.Actor, e.IP, e.Action, e.Target, e.Detail, e.PrevHash, e.Hash, e.Seal).Scan(&e.ID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

const auditCols = `id, tenant_id, at_ms, actor_id, actor, ip, action, target, detail, prev_hash, hash, seal`

func scanAudit(r rowScanner) (*AuditEntry, error) {
	var e AuditEntry
	var at int64
	if err := r.Scan(&e.ID, &e.TenantID, &at, &e.ActorID, &e.Actor, &e.IP, &e.Action, &e.Target, &e.Detail, &e.PrevHash, &e.Hash, &e.Seal); err != nil {
		return nil, err
	}
	e.At = fromMS(at)
	return &e, nil
}

func (s *Postgres) ListAudit(ctx context.Context, tenant string, f AuditFilter) ([]AuditEntry, error) {
	q := `SELECT ` + auditCols + ` FROM dashboard_audit WHERE tenant_id = $1`
	args := []any{tenant}
	if f.BeforeID > 0 {
		args = append(args, f.BeforeID)
		q += fmt.Sprintf(` AND id < $%d`, len(args))
	}
	if len(f.ActionPrefixes) > 0 {
		var ors []string
		for _, p := range f.ActionPrefixes {
			args = append(args, len(p), p)
			ors = append(ors, fmt.Sprintf(`substr(action, 1, $%d) = $%d`, len(args)-1, len(args)))
		}
		q += ` AND (` + strings.Join(ors, ` OR `) + `)` // #nosec G202 -- only constant fragments and numbered placeholders are joined; every value is bound
	}
	args = append(args, limitOr(f.Limit, 100))
	q += fmt.Sprintf(` ORDER BY id DESC LIMIT $%d`, len(args))
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		e, err := scanAudit(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *e)
	}
	return out, rows.Err()
}

func (s *Postgres) AuditAfter(ctx context.Context, tenant string, afterID int64, limit int) ([]AuditEntry, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+auditCols+` FROM dashboard_audit WHERE tenant_id = $1 AND id > $2 ORDER BY id LIMIT $3`, tenant, afterID, limitOr(limit, 100))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		e, err := scanAudit(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *e)
	}
	return out, rows.Err()
}

func (s *Postgres) auditFloor(ctx context.Context, tenant string) (AuditFloor, error) {
	var f AuditFloor
	var at int64
	err := s.pool.QueryRow(ctx, `SELECT through_id, hash, pruned_ms, seal FROM dashboard_audit_floor WHERE tenant_id = $1`, tenant).Scan(&f.ThroughID, &f.Hash, &at, &f.Seal)
	if errors.Is(err, pgx.ErrNoRows) {
		return AuditFloor{}, nil
	}
	f.PrunedAt = fromMS(at)
	return f, err
}

func (s *Postgres) VerifyAudit(ctx context.Context, tenant string) (AuditCheck, error) {
	floor, err := s.auditFloor(ctx, tenant)
	if err != nil {
		return AuditCheck{}, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+auditCols+` FROM dashboard_audit WHERE tenant_id = $1 ORDER BY id`, tenant)
	if err != nil {
		return AuditCheck{}, err
	}
	defer rows.Close()
	return checkAudit(tenant, floor, s.auditSeal(), func() (*AuditEntry, error) {
		if !rows.Next() {
			return nil, rows.Err()
		}
		return scanAudit(rows)
	})
}

func (s *Postgres) PruneAudit(ctx context.Context, tenant string, before time.Time, maxID int64, at time.Time) (int, int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var through int64
	var hash string
	err = tx.QueryRow(ctx, `SELECT id, hash FROM dashboard_audit WHERE tenant_id = $1 AND at_ms < $2 AND id <= $3 ORDER BY id DESC LIMIT 1`, tenant, ms(before), maxID).Scan(&through, &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, 0, nil
	}
	if err != nil {
		return 0, 0, err
	}
	seal := ""
	if f := s.auditSeal(); f != nil {
		seal = f(floorSealInput(tenant, through, hash))
	}
	if _, err := tx.Exec(ctx, `INSERT INTO dashboard_audit_floor (tenant_id, through_id, hash, pruned_ms, seal) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (tenant_id) DO UPDATE SET through_id = excluded.through_id, hash = excluded.hash, pruned_ms = excluded.pruned_ms, seal = excluded.seal`,
		tenant, through, hash, ms(at), seal); err != nil {
		return 0, 0, err
	}
	res, err := tx.Exec(ctx, `DELETE FROM dashboard_audit WHERE tenant_id = $1 AND id <= $2`, tenant, through)
	if err != nil {
		return 0, 0, err
	}
	return int(res.RowsAffected()), through, tx.Commit(ctx)
}

func (s *Postgres) PutLoginLimit(ctx context.Context, l LoginLimit) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO dashboard_login_limits (kind, key, n, locks, first_ms, last_ms, until_ms, expires_ms) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (kind, key) DO UPDATE SET n = excluded.n, locks = excluded.locks, first_ms = excluded.first_ms, last_ms = excluded.last_ms,
			until_ms = excluded.until_ms, expires_ms = excluded.expires_ms`,
		l.Kind, l.Key, l.N, l.Locks, msOrZero(l.First), msOrZero(l.Last), msOrZero(l.Until), ms(l.Expires))
	return err
}

func (s *Postgres) DeleteLoginLimit(ctx context.Context, kind, key string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM dashboard_login_limits WHERE kind = $1 AND key = $2`, kind, key)
	return err
}

func (s *Postgres) LoginLimits(ctx context.Context, now time.Time) ([]LoginLimit, error) {
	if _, err := s.pool.Exec(ctx, `DELETE FROM dashboard_login_limits WHERE expires_ms <= $1`, ms(now)); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT kind, key, n, locks, first_ms, last_ms, until_ms, expires_ms FROM dashboard_login_limits ORDER BY kind, key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LoginLimit
	for rows.Next() {
		var l LoginLimit
		var first, last, until, expires int64
		if err := rows.Scan(&l.Kind, &l.Key, &l.N, &l.Locks, &first, &last, &until, &expires); err != nil {
			return nil, err
		}
		l.First, l.Last, l.Until, l.Expires = timeOrZero(first), timeOrZero(last), timeOrZero(until), timeOrZero(expires)
		out = append(out, l)
	}
	return out, rows.Err()
}

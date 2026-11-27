package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"time"
)

// sqliteAuth is the dashboard-account state a SQLite store keeps outside the database.
type sqliteAuth struct {
	mu   sync.RWMutex
	seal func(string) string
}

func (s *SQLite) SetAuditSeal(seal func(hash string) string) {
	s.auth.mu.Lock()
	s.auth.seal = seal
	s.auth.mu.Unlock()
}

func (s *SQLite) auditSeal() func(string) string {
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
	if errors.Is(err, sql.ErrNoRows) {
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

func (s *SQLite) CountDashUsers(ctx context.Context, tenant string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM dashboard_users WHERE tenant_id = ?`, tenant).Scan(&n)
	return n, err
}

func (s *SQLite) CreateDashUser(ctx context.Context, u *DashUser) error {
	res, err := s.db.ExecContext(ctx, `INSERT INTO dashboard_users (tenant_id, name, role, password_hash, totp_secret, disabled, created_ms, created_by, password_changed_ms, last_login_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (tenant_id, name) DO NOTHING`,
		u.TenantID, u.Name, u.Role, u.PasswordHash, u.TOTPSecret, u.Disabled, ms(u.CreatedAt), u.CreatedBy, ms(u.PasswordChangedAt), msOrZero(u.LastLoginAt))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrConflict
	}
	u.ID, err = res.LastInsertId()
	return err
}

func (s *SQLite) GetDashUser(ctx context.Context, tenant string, id int64) (*DashUser, error) {
	return scanDashUser(s.db.QueryRowContext(ctx, `SELECT `+dashUserCols+` FROM dashboard_users WHERE tenant_id = ? AND id = ?`, tenant, id))
}

func (s *SQLite) GetDashUserByName(ctx context.Context, tenant, name string) (*DashUser, error) {
	return scanDashUser(s.db.QueryRowContext(ctx, `SELECT `+dashUserCols+` FROM dashboard_users WHERE tenant_id = ? AND name = ?`, tenant, name))
}

func (s *SQLite) ListDashUsers(ctx context.Context, tenant string) ([]DashUser, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+dashUserCols+` FROM dashboard_users WHERE tenant_id = ? ORDER BY name`, tenant)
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

func (s *SQLite) UpdateDashUser(ctx context.Context, tenant string, id int64, ch DashUserChange) error {
	var set []string
	var args []any
	if ch.Role != nil {
		set, args = append(set, "role = ?"), append(args, *ch.Role)
	}
	if ch.Disabled != nil {
		set, args = append(set, "disabled = ?"), append(args, *ch.Disabled)
	}
	if ch.PasswordHash != nil {
		set, args = append(set, "password_hash = ?", "password_changed_ms = ?"), append(args, *ch.PasswordHash, ms(ch.PasswordChangedAt))
	}
	if ch.TOTPSecret != nil {
		set, args = append(set, "totp_secret = ?", "totp_last_step = 0"), append(args, *ch.TOTPSecret)
	}
	if ch.LastLoginAt != nil {
		set, args = append(set, "last_login_ms = ?"), append(args, msOrZero(*ch.LastLoginAt))
	}
	if len(set) == 0 {
		_, err := s.GetDashUser(ctx, tenant, id)
		return err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE dashboard_users SET `+strings.Join(set, ", ")+` WHERE tenant_id = ? AND id = ?`, append(args, tenant, id)...) // #nosec G202 -- only constant fragments of this file are joined into the statement; every value is bound
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLite) AdvanceTOTPStep(ctx context.Context, tenant string, userID, step int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE dashboard_users SET totp_last_step = ? WHERE tenant_id = ? AND id = ? AND totp_last_step < ?`, step, tenant, userID, step)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// ownsUser limits a statement on a table keyed by user id alone to a user of that tenant.
const ownsUser = ` AND EXISTS (SELECT 1 FROM dashboard_users u WHERE u.id = ? AND u.tenant_id = ?)`

func (s *SQLite) SetRecoveryCodes(ctx context.Context, tenant string, userID int64, hashes []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var owned int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM dashboard_users WHERE id = ? AND tenant_id = ?`, userID, tenant).Scan(&owned); err != nil {
		return err
	}
	if owned == 0 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM dashboard_recovery_codes WHERE user_id = ?`, userID); err != nil {
		return err
	}
	for _, h := range hashes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO dashboard_recovery_codes (user_id, code_hash) VALUES (?, ?)`, userID, h); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLite) UseRecoveryCode(ctx context.Context, tenant string, userID int64, hash string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM dashboard_recovery_codes WHERE user_id = ? AND code_hash = ?`+ownsUser, userID, hash, userID, tenant)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func (s *SQLite) CountRecoveryCodes(ctx context.Context, tenant string, userID int64) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM dashboard_recovery_codes WHERE user_id = ?`+ownsUser, userID, userID, tenant).Scan(&n)
	return n, err
}

// #nosec G101 -- a list of column names, not a credential
const passkeyCols = `id, tenant_id, user_id, credential_id, public_key, alg, sign_count, rp_id, name, created_ms, last_used_ms`

func (s *SQLite) AddPasskey(ctx context.Context, p *Passkey) error {
	res, err := s.db.ExecContext(ctx, `INSERT INTO dashboard_passkeys (tenant_id, user_id, credential_id, public_key, alg, sign_count, rp_id, name, created_ms, last_used_ms)
		SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM dashboard_users u WHERE u.id = ? AND u.tenant_id = ?)
		ON CONFLICT (credential_id) DO NOTHING`,
		p.TenantID, p.UserID, p.CredentialID, p.PublicKey, p.Alg, int64(p.SignCount), p.RPID, p.Name, ms(p.CreatedAt), msOrZero(p.LastUsedAt), p.UserID, p.TenantID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if _, err := s.GetDashUser(ctx, p.TenantID, p.UserID); err != nil {
			return err
		}
		return ErrConflict
	}
	p.ID, err = res.LastInsertId()
	return err
}

func (s *SQLite) ListPasskeys(ctx context.Context, tenant string, userID int64) ([]Passkey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+passkeyCols+` FROM dashboard_passkeys WHERE tenant_id = ? AND user_id = ? ORDER BY id`, tenant, userID)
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

func (s *SQLite) PasskeyCounts(ctx context.Context, tenant string) (map[int64]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT user_id, COUNT(*) FROM dashboard_passkeys WHERE tenant_id = ? GROUP BY user_id`, tenant)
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

func (s *SQLite) UsePasskey(ctx context.Context, tenant string, userID, id int64, signCount uint32, at time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE dashboard_passkeys SET sign_count = ?, last_used_ms = ? WHERE tenant_id = ? AND user_id = ? AND id = ?`, int64(signCount), ms(at), tenant, userID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLite) DeletePasskey(ctx context.Context, tenant string, userID, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM dashboard_passkeys WHERE tenant_id = ? AND user_id = ? AND id = ?`, tenant, userID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLite) DeletePasskeys(ctx context.Context, tenant string, userID int64) (int, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM dashboard_passkeys WHERE tenant_id = ? AND user_id = ?`, tenant, userID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

const dashInviteCols = `token_hash, tenant_id, kind, name, role, user_id, created_by, created_ms, expires_ms, used_ms`

func scanDashInvite(r rowScanner) (*DashInvite, error) {
	var v DashInvite
	var created, expires, used int64
	err := r.Scan(&v.TokenHash, &v.TenantID, &v.Kind, &v.Name, &v.Role, &v.UserID, &v.CreatedBy, &created, &expires, &used)
	if errors.Is(err, sql.ErrNoRows) {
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

func (s *SQLite) CreateDashInvite(ctx context.Context, v *DashInvite) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO dashboard_invites (`+dashInviteCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`,
		v.TokenHash, v.TenantID, v.Kind, v.Name, v.Role, v.UserID, v.CreatedBy, ms(v.CreatedAt), ms(v.ExpiresAt))
	return err
}

func (s *SQLite) GetDashInvite(ctx context.Context, tokenHash string, now time.Time) (*DashInvite, error) {
	return scanDashInvite(s.db.QueryRowContext(ctx, `SELECT `+dashInviteCols+` FROM dashboard_invites WHERE token_hash = ? AND used_ms = 0 AND expires_ms > ?`, tokenHash, ms(now)))
}

func (s *SQLite) RedeemDashInvite(ctx context.Context, tokenHash string, now time.Time) (*DashInvite, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE dashboard_invites SET used_ms = ? WHERE token_hash = ? AND used_ms = 0 AND expires_ms > ?`, ms(now), tokenHash, ms(now))
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, ErrNotFound
	}
	return scanDashInvite(s.db.QueryRowContext(ctx, `SELECT `+dashInviteCols+` FROM dashboard_invites WHERE token_hash = ?`, tokenHash))
}

func (s *SQLite) ListDashInvites(ctx context.Context, tenant string, now time.Time) ([]DashInvite, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+dashInviteCols+` FROM dashboard_invites WHERE tenant_id = ? AND used_ms = 0 AND expires_ms > ? ORDER BY created_ms DESC`, tenant, ms(now))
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

func (s *SQLite) RevokeDashInvite(ctx context.Context, tenant, tokenHash string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM dashboard_invites WHERE tenant_id = ? AND token_hash = ? AND used_ms = 0`, tenant, tokenHash)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLite) RevokeDashResets(ctx context.Context, tenant string, userID int64) (int, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM dashboard_invites WHERE tenant_id = ? AND kind = ? AND user_id = ? AND used_ms = 0`, tenant, InviteReset, userID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

const dashSessionCols = `id_hash, tenant_id, user_id, kind, created_ms, last_seen_ms, expires_ms, ip, user_agent, reauth_ms, challenge`

func scanDashSession(r rowScanner) (*DashSession, error) {
	var x DashSession
	var created, seen, expires, reauth int64
	err := r.Scan(&x.IDHash, &x.TenantID, &x.UserID, &x.Kind, &created, &seen, &expires, &x.IP, &x.UserAgent, &reauth, &x.Challenge)
	if errors.Is(err, sql.ErrNoRows) {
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

func (s *SQLite) PutDashSession(ctx context.Context, x *DashSession) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO dashboard_sessions (`+dashSessionCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		x.IDHash, x.TenantID, x.UserID, x.Kind, ms(x.CreatedAt), ms(x.LastSeenAt), ms(x.ExpiresAt), x.IP, x.UserAgent, msOrZero(x.ReauthAt), x.Challenge)
	return err
}

func (s *SQLite) GetDashSession(ctx context.Context, idHash string) (*DashSession, error) {
	return scanDashSession(s.db.QueryRowContext(ctx, `SELECT `+dashSessionCols+` FROM dashboard_sessions WHERE id_hash = ?`, idHash))
}

func (s *SQLite) TouchDashSession(ctx context.Context, idHash string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE dashboard_sessions SET last_seen_ms = ? WHERE id_hash = ?`, ms(at), idHash)
	return err
}

func (s *SQLite) DeleteDashSession(ctx context.Context, idHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM dashboard_sessions WHERE id_hash = ?`, idHash)
	return err
}

func (s *SQLite) DeleteDashSessions(ctx context.Context, tenant string, userID int64, exceptHash string) (int, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM dashboard_sessions WHERE tenant_id = ? AND user_id = ? AND id_hash <> ?`, tenant, userID, exceptHash)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

func (s *SQLite) ListDashSessions(ctx context.Context, tenant string, userID int64, now time.Time) ([]DashSession, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+dashSessionCols+` FROM dashboard_sessions WHERE tenant_id = ? AND user_id = ? AND expires_ms > ? ORDER BY last_seen_ms DESC`, tenant, userID, ms(now))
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

func (s *SQLite) PruneDashSessions(ctx context.Context, now, idleBefore time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM dashboard_sessions WHERE expires_ms <= ? OR last_seen_ms < ?`, ms(now), msOrZero(idleBefore))
	return err
}

func (s *SQLite) ConfirmDashSession(ctx context.Context, idHash string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE dashboard_sessions SET reauth_ms = ? WHERE id_hash = ?`, ms(at), idHash)
	return err
}

func (s *SQLite) SetDashChallenge(ctx context.Context, idHash, challenge string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE dashboard_sessions SET challenge = ? WHERE id_hash = ?`, challenge, idHash)
	return err
}

func (s *SQLite) TakeDashChallenge(ctx context.Context, idHash, challenge string) (bool, error) {
	if challenge == "" {
		return false, nil
	}
	res, err := s.db.ExecContext(ctx, `UPDATE dashboard_sessions SET challenge = '' WHERE id_hash = ? AND challenge = ?`, idHash, challenge)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func (s *SQLite) GetTenantSettings(ctx context.Context, tenant string) (TenantSettings, error) {
	var t TenantSettings
	err := s.db.QueryRowContext(ctx, `SELECT require_totp FROM dashboard_tenant_settings WHERE tenant_id = ?`, tenant).Scan(&t.RequireTOTP)
	if errors.Is(err, sql.ErrNoRows) {
		return TenantSettings{}, nil
	}
	return t, err
}

func (s *SQLite) PutTenantSettings(ctx context.Context, tenant string, t TenantSettings) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO dashboard_tenant_settings (tenant_id, require_totp) VALUES (?, ?)
		ON CONFLICT (tenant_id) DO UPDATE SET require_totp = excluded.require_totp`, tenant, t.RequireTOTP)
	return err
}

// AppendAudit takes the write lock before it reads the previous hash, so two writers (the
// gateway and the command line, which is another process) cannot both chain onto the same
// entry.
func (s *SQLite) AppendAudit(ctx context.Context, e *AuditEntry) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return err
	}
	done := false
	defer func() {
		if !done {
			_, _ = conn.ExecContext(context.WithoutCancel(ctx), `ROLLBACK`)
		}
	}()
	var prev string
	err = conn.QueryRowContext(ctx, `SELECT hash FROM dashboard_audit WHERE tenant_id = ? ORDER BY id DESC LIMIT 1`, e.TenantID).Scan(&prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	e.At = fromMS(ms(e.At))
	if errors.Is(err, sql.ErrNoRows) {
		// Nothing left in the database: the chain goes on from what retention moved out.
		err = conn.QueryRowContext(ctx, `SELECT hash FROM dashboard_audit_floor WHERE tenant_id = ?`, e.TenantID).Scan(&prev)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	e.PrevHash, e.Hash, e.Seal = prev, auditHash(prev, e), ""
	if seal := s.auditSeal(); seal != nil {
		e.Seal = seal(e.Hash)
	}
	res, err := conn.ExecContext(ctx, `INSERT INTO dashboard_audit (tenant_id, at_ms, actor_id, actor, ip, action, target, detail, prev_hash, hash, seal) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.TenantID, ms(e.At), e.ActorID, e.Actor, e.IP, e.Action, e.Target, e.Detail, e.PrevHash, e.Hash, e.Seal)
	if err != nil {
		return err
	}
	if e.ID, err = res.LastInsertId(); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return err
	}
	done = true
	return nil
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

func (s *SQLite) ListAudit(ctx context.Context, tenant string, f AuditFilter) ([]AuditEntry, error) {
	q := `SELECT ` + auditCols + ` FROM dashboard_audit WHERE tenant_id = ?`
	args := []any{tenant}
	if f.BeforeID > 0 {
		q += ` AND id < ?`
		args = append(args, f.BeforeID)
	}
	if len(f.ActionPrefixes) > 0 {
		var ors []string
		for _, p := range f.ActionPrefixes {
			ors = append(ors, `substr(action, 1, ?) = ?`)
			args = append(args, len(p), p)
		}
		q += ` AND (` + strings.Join(ors, ` OR `) + `)` // #nosec G202 -- only constant fragments of this file are joined into the statement; every value is bound
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limitOr(f.Limit, 100))
	rows, err := s.db.QueryContext(ctx, q, args...)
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

func (s *SQLite) AuditAfter(ctx context.Context, tenant string, afterID int64, limit int) ([]AuditEntry, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+auditCols+` FROM dashboard_audit WHERE tenant_id = ? AND id > ? ORDER BY id LIMIT ?`, tenant, afterID, limitOr(limit, 100))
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

func (s *SQLite) auditFloor(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, tenant string) (AuditFloor, error) {
	var f AuditFloor
	var at int64
	err := q.QueryRowContext(ctx, `SELECT through_id, hash, pruned_ms, seal FROM dashboard_audit_floor WHERE tenant_id = ?`, tenant).Scan(&f.ThroughID, &f.Hash, &at, &f.Seal)
	if errors.Is(err, sql.ErrNoRows) {
		return AuditFloor{}, nil
	}
	f.PrunedAt = fromMS(at)
	return f, err
}

func (s *SQLite) VerifyAudit(ctx context.Context, tenant string) (AuditCheck, error) {
	floor, err := s.auditFloor(ctx, s.db, tenant)
	if err != nil {
		return AuditCheck{}, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+auditCols+` FROM dashboard_audit WHERE tenant_id = ? ORDER BY id`, tenant)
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

// PruneAudit records the new floor and deletes up to it in one transaction; the delete
// trigger lets an entry go only once the floor has passed it.
func (s *SQLite) PruneAudit(ctx context.Context, tenant string, before time.Time, maxID int64, at time.Time) (int, int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()
	var through int64
	var hash string
	err = tx.QueryRowContext(ctx, `SELECT id, hash FROM dashboard_audit WHERE tenant_id = ? AND at_ms < ? AND id <= ? ORDER BY id DESC LIMIT 1`, tenant, ms(before), maxID).Scan(&through, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, nil
	}
	if err != nil {
		return 0, 0, err
	}
	seal := ""
	if f := s.auditSeal(); f != nil {
		seal = f(floorSealInput(tenant, through, hash))
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO dashboard_audit_floor (tenant_id, through_id, hash, pruned_ms, seal) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (tenant_id) DO UPDATE SET through_id = excluded.through_id, hash = excluded.hash, pruned_ms = excluded.pruned_ms, seal = excluded.seal`,
		tenant, through, hash, ms(at), seal); err != nil {
		return 0, 0, err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM dashboard_audit WHERE tenant_id = ? AND id <= ?`, tenant, through)
	if err != nil {
		return 0, 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), through, tx.Commit()
}

func (s *SQLite) PutLoginLimit(ctx context.Context, l LoginLimit) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO dashboard_login_limits (kind, key, n, locks, first_ms, last_ms, until_ms, expires_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (kind, key) DO UPDATE SET n = excluded.n, locks = excluded.locks, first_ms = excluded.first_ms, last_ms = excluded.last_ms,
			until_ms = excluded.until_ms, expires_ms = excluded.expires_ms`,
		l.Kind, l.Key, l.N, l.Locks, msOrZero(l.First), msOrZero(l.Last), msOrZero(l.Until), ms(l.Expires))
	return err
}

func (s *SQLite) DeleteLoginLimit(ctx context.Context, kind, key string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM dashboard_login_limits WHERE kind = ? AND key = ?`, kind, key)
	return err
}

func (s *SQLite) LoginLimits(ctx context.Context, now time.Time) ([]LoginLimit, error) {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM dashboard_login_limits WHERE expires_ms <= ?`, ms(now)); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT kind, key, n, locks, first_ms, last_ms, until_ms, expires_ms FROM dashboard_login_limits ORDER BY kind, key`)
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

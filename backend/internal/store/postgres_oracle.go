package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

const putOracleScoreSQL = `INSERT INTO oracle_scores (tenant_id, session_id, player_hash, match_id, model_id, feature_version, score, band, signals, features, updated_ms)
	VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	ON CONFLICT (tenant_id, session_id) DO UPDATE SET player_hash = excluded.player_hash, match_id = excluded.match_id, model_id = excluded.model_id,
		feature_version = excluded.feature_version, score = excluded.score, band = excluded.band, signals = excluded.signals,
		features = excluded.features, updated_ms = excluded.updated_ms`

func (s *Postgres) PutOracleScore(ctx context.Context, x *OracleScore) error {
	_, err := s.pool.Exec(ctx, putOracleScoreSQL,
		x.TenantID, x.SessionID, x.PlayerHash, x.MatchID, x.ModelID, x.FeatureVersion, x.Score, x.Band, x.Signals, x.Features, ms(x.UpdatedAt))
	return err
}

// PutOracleScoreAndQueueCaseTx writes an oracle_scores row and upserts the oracle_cases
// row inside an existing PostgreSQL transaction so callers can atomically enqueue a
// River job via InsertTx in the same commit.
func (s *Postgres) PutOracleScoreAndQueueCaseTx(ctx context.Context, tx pgx.Tx, x *OracleScore, c *OracleCase) (*OracleCase, error) {
	if x != nil {
		if _, err := tx.Exec(ctx, putOracleScoreSQL,
			x.TenantID, x.SessionID, x.PlayerHash, x.MatchID, x.ModelID, x.FeatureVersion, x.Score, x.Band, x.Signals, x.Features, ms(x.UpdatedAt)); err != nil {
			return nil, err
		}
	}
	row := tx.QueryRow(ctx, queueOracleCaseSQL, c.TenantID, c.SessionID, c.PlayerHash, ms(c.DueAt), ms(c.CreatedAt), ms(c.CreatedAt))
	return scanOracleCase(row)
}

const oracleScoreCols = `session_id, player_hash, match_id, model_id, feature_version, score, band, signals, features, updated_ms`

func scanOracleScore(tenant string, sc interface{ Scan(...any) error }) (*OracleScore, error) {
	x := OracleScore{TenantID: tenant}
	var at int64
	if err := sc.Scan(&x.SessionID, &x.PlayerHash, &x.MatchID, &x.ModelID, &x.FeatureVersion, &x.Score, &x.Band, &x.Signals, &x.Features, &at); err != nil {
		return nil, err
	}
	x.UpdatedAt = fromMS(at)
	return &x, nil
}

func (s *Postgres) GetOracleScore(ctx context.Context, tenant, sessionID string) (*OracleScore, error) {
	x, err := scanOracleScore(tenant, s.pool.QueryRow(ctx, `SELECT `+oracleScoreCols+` FROM oracle_scores WHERE tenant_id = $1 AND session_id = $2`, tenant, sessionID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return x, err
}

func (s *Postgres) ListOracleScores(ctx context.Context, tenant string, f OracleFilter) ([]OracleScore, error) {
	q, args := `SELECT `+oracleScoreCols+` FROM oracle_scores WHERE tenant_id = $1`, []any{tenant}
	if f.PlayerHash != "" {
		args = append(args, f.PlayerHash)
		q += fmt.Sprintf(` AND player_hash = $%d`, len(args))
	}
	args = append(args, oracleScoreLimit(f.Limit))
	rows, err := s.pool.Query(ctx, q+fmt.Sprintf(` ORDER BY updated_ms DESC LIMIT $%d`, len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OracleScore
	for rows.Next() {
		x, err := scanOracleScore(tenant, rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}

func (s *Postgres) PutOracleVerdict(ctx context.Context, v *OracleVerdict) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO oracle_verdicts (tenant_id, session_id, player_hash, case_hash, status, reason, provider, analyst_model, prompt_version,
			cheat_type, confidence, action, summary, cited, case_file, latency_ms, tokens_in, tokens_out, created_ms)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
		ON CONFLICT (tenant_id, session_id) DO UPDATE SET player_hash = excluded.player_hash, case_hash = excluded.case_hash, status = excluded.status,
			reason = excluded.reason, provider = excluded.provider, analyst_model = excluded.analyst_model, prompt_version = excluded.prompt_version,
			cheat_type = excluded.cheat_type, confidence = excluded.confidence, action = excluded.action, summary = excluded.summary,
			cited = excluded.cited, case_file = excluded.case_file, latency_ms = excluded.latency_ms, tokens_in = excluded.tokens_in,
			tokens_out = excluded.tokens_out, created_ms = excluded.created_ms`,
		v.TenantID, v.SessionID, v.PlayerHash, v.CaseHash, v.Status, v.Reason, v.Provider, v.AnalystModel, v.PromptVersion,
		v.CheatType, v.Confidence, v.Action, v.Summary, v.Cited, v.CaseFile, v.LatencyMs, v.TokensIn, v.TokensOut, ms(v.CreatedAt))
	return err
}

const oracleCaseCols = `tenant_id, session_id, player_hash, state, reason, attempts, due_ms, created_ms, updated_ms`

const queueOracleCaseSQL = `INSERT INTO oracle_cases (tenant_id, session_id, player_hash, state, reason, attempts, due_ms, created_ms, updated_ms)
	VALUES ($1, $2, $3, 'waiting', '', 0, $4, $5, $6)
	ON CONFLICT (tenant_id, session_id) DO UPDATE SET player_hash = excluded.player_hash,
		due_ms = CASE WHEN oracle_cases.state = 'waiting' AND oracle_cases.attempts > 0 THEN oracle_cases.due_ms ELSE excluded.due_ms END,
		created_ms = CASE WHEN oracle_cases.state = 'waiting' THEN oracle_cases.created_ms ELSE excluded.created_ms END,
		attempts = CASE WHEN oracle_cases.state = 'waiting' THEN oracle_cases.attempts ELSE 0 END,
		reason = CASE WHEN oracle_cases.state = 'waiting' THEN oracle_cases.reason ELSE '' END,
		state = 'waiting', updated_ms = excluded.updated_ms
	RETURNING ` + oracleCaseCols

func scanOracleCase(sc interface{ Scan(...any) error }) (*OracleCase, error) {
	var c OracleCase
	var due, created, updated int64
	if err := sc.Scan(&c.TenantID, &c.SessionID, &c.PlayerHash, &c.State, &c.Reason, &c.Attempts, &due, &created, &updated); err != nil {
		return nil, err
	}
	c.DueAt, c.CreatedAt, c.UpdatedAt = fromMS(due), fromMS(created), fromMS(updated)
	return &c, nil
}

func (s *Postgres) QueueOracleCase(ctx context.Context, c *OracleCase) (*OracleCase, error) {
	row := s.pool.QueryRow(ctx, queueOracleCaseSQL, c.TenantID, c.SessionID, c.PlayerHash, ms(c.DueAt), ms(c.CreatedAt), ms(c.CreatedAt))
	return scanOracleCase(row)
}

func (s *Postgres) SetOracleCase(ctx context.Context, c *OracleCase) error {
	_, err := s.pool.Exec(ctx, `UPDATE oracle_cases SET state = $1, reason = $2, attempts = $3, due_ms = $4, updated_ms = $5 WHERE tenant_id = $6 AND session_id = $7`,
		c.State, c.Reason, c.Attempts, ms(c.DueAt), ms(c.UpdatedAt), c.TenantID, c.SessionID)
	return err
}

func (s *Postgres) GetOracleCase(ctx context.Context, tenant, sessionID string) (*OracleCase, error) {
	c, err := scanOracleCase(s.pool.QueryRow(ctx, `SELECT `+oracleCaseCols+` FROM oracle_cases WHERE tenant_id = $1 AND session_id = $2`, tenant, sessionID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return c, err
}

func (s *Postgres) DeleteOracleCase(ctx context.Context, tenant, sessionID string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM oracle_cases WHERE tenant_id = $1 AND session_id = $2`, tenant, sessionID)
	return err
}

func (s *Postgres) DueOracleCases(ctx context.Context, now time.Time, limit int) ([]OracleCase, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+oracleCaseCols+` FROM oracle_cases WHERE state = 'waiting' AND due_ms <= $1
		ORDER BY due_ms, tenant_id, session_id LIMIT $2`, ms(now), limitOr(limit, 64))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OracleCase
	for rows.Next() {
		c, err := scanOracleCase(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

func (s *Postgres) CountOracleCases(ctx context.Context) (waiting, retrying int, err error) {
	err = s.pool.QueryRow(ctx, `SELECT COUNT(*), COUNT(*) FILTER (WHERE attempts > 0) FROM oracle_cases WHERE state = 'waiting'`).Scan(&waiting, &retrying)
	return waiting, retrying, err
}

const oracleVerdictCols = `v.session_id, v.player_hash, v.case_hash, v.status, v.reason, v.provider, v.analyst_model, v.prompt_version,
	v.cheat_type, v.confidence, v.action, v.summary, v.cited, v.case_file, v.latency_ms, v.tokens_in, v.tokens_out, v.created_ms`

func oracleVerdictDest(v *OracleVerdict, at *int64) []any {
	return []any{&v.SessionID, &v.PlayerHash, &v.CaseHash, &v.Status, &v.Reason, &v.Provider, &v.AnalystModel, &v.PromptVersion,
		&v.CheatType, &v.Confidence, &v.Action, &v.Summary, &v.Cited, &v.CaseFile, &v.LatencyMs, &v.TokensIn, &v.TokensOut, at}
}

func (s *Postgres) GetOracleVerdict(ctx context.Context, tenant, sessionID string) (*OracleVerdict, error) {
	v := OracleVerdict{TenantID: tenant}
	var at int64
	err := s.pool.QueryRow(ctx, `SELECT `+oracleVerdictCols+` FROM oracle_verdicts v WHERE v.tenant_id = $1 AND v.session_id = $2`, tenant, sessionID).
		Scan(oracleVerdictDest(&v, &at)...)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	v.CreatedAt = fromMS(at)
	return &v, nil
}

func (s *Postgres) ListOracleVerdicts(ctx context.Context, tenant string, f OracleFilter) ([]OracleVerdict, error) {
	q, args := `SELECT `+oracleVerdictCols+` FROM oracle_verdicts v WHERE v.tenant_id = $1`, []any{tenant}
	if f.PlayerHash != "" {
		args = append(args, f.PlayerHash)
		q += fmt.Sprintf(` AND v.player_hash = $%d`, len(args))
	}
	args = append(args, limitOr(f.Limit, 100))
	rows, err := s.pool.Query(ctx, q+fmt.Sprintf(` ORDER BY v.created_ms DESC LIMIT $%d`, len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OracleVerdict
	for rows.Next() {
		v := OracleVerdict{TenantID: tenant}
		var at int64
		if err := rows.Scan(oracleVerdictDest(&v, &at)...); err != nil {
			return nil, err
		}
		v.CreatedAt = fromMS(at)
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Postgres) AddOracleUsage(ctx context.Context, tenant, day string, cases, tokens int64) (OracleUsage, error) {
	var u OracleUsage
	err := s.pool.QueryRow(ctx, `INSERT INTO oracle_usage (tenant_id, day, cases, tokens) VALUES ($1, $2, $3, $4)
		ON CONFLICT (tenant_id, day) DO UPDATE SET cases = oracle_usage.cases + excluded.cases, tokens = oracle_usage.tokens + excluded.tokens
		RETURNING cases, tokens`, tenant, day, cases, tokens).Scan(&u.Cases, &u.Tokens)
	return u, err
}

func (s *Postgres) SetSessionLabel(ctx context.Context, l *SessionLabel, action, remote string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if l.Label == "" {
		_, err = tx.Exec(ctx, `DELETE FROM session_labels WHERE tenant_id = $1 AND session_id = $2`, l.TenantID, l.SessionID)
	} else {
		_, err = tx.Exec(ctx, `INSERT INTO session_labels (tenant_id, session_id, player_hash, label, cheat_type, note, reviewer, labelled_ms, source, ban_ref)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			ON CONFLICT (tenant_id, session_id) DO UPDATE SET player_hash = excluded.player_hash, label = excluded.label, cheat_type = excluded.cheat_type,
				note = excluded.note, reviewer = excluded.reviewer, labelled_ms = excluded.labelled_ms, source = excluded.source, ban_ref = excluded.ban_ref`,
			l.TenantID, l.SessionID, l.PlayerHash, l.Label, l.CheatType, l.Note, l.Reviewer, ms(l.LabelledAt), l.Source, l.BanRef)
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO session_label_audit (tenant_id, session_id, action, label, cheat_type, note, reviewer, remote, at_ms) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		l.TenantID, l.SessionID, action, l.Label, l.CheatType, l.Note, l.Reviewer, remote, ms(l.LabelledAt)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Postgres) GetSessionLabel(ctx context.Context, tenant, sessionID string) (*SessionLabel, error) {
	l := SessionLabel{TenantID: tenant, SessionID: sessionID}
	var at int64
	err := s.pool.QueryRow(ctx, `SELECT player_hash, label, cheat_type, note, reviewer, labelled_ms, source, ban_ref FROM session_labels WHERE tenant_id = $1 AND session_id = $2`,
		tenant, sessionID).Scan(&l.PlayerHash, &l.Label, &l.CheatType, &l.Note, &l.Reviewer, &at, &l.Source, &l.BanRef)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	l.LabelledAt = fromMS(at)
	return &l, nil
}

func (s *Postgres) ListSessionLabels(ctx context.Context, tenant string, f OracleFilter) ([]SessionLabel, error) {
	q, args := `SELECT session_id, player_hash, label, cheat_type, note, reviewer, labelled_ms, source, ban_ref FROM session_labels WHERE tenant_id = $1`, []any{tenant}
	if f.PlayerHash != "" {
		args = append(args, f.PlayerHash)
		q += fmt.Sprintf(` AND player_hash = $%d`, len(args))
	}
	args = append(args, limitOr(f.Limit, 100))
	rows, err := s.pool.Query(ctx, q+fmt.Sprintf(` ORDER BY labelled_ms DESC, session_id LIMIT $%d`, len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SessionLabel
	for rows.Next() {
		l := SessionLabel{TenantID: tenant}
		var at int64
		if err := rows.Scan(&l.SessionID, &l.PlayerHash, &l.Label, &l.CheatType, &l.Note, &l.Reviewer, &at, &l.Source, &l.BanRef); err != nil {
			return nil, err
		}
		l.LabelledAt = fromMS(at)
		out = append(out, l)
	}
	return out, rows.Err()
}

func (s *Postgres) ListLabelAudit(ctx context.Context, tenant, sessionID string, limit int) ([]LabelAudit, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, action, label, cheat_type, note, reviewer, remote, at_ms FROM session_label_audit
		WHERE tenant_id = $1 AND session_id = $2 ORDER BY id DESC LIMIT $3`, tenant, sessionID, limitOr(limit, 50))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LabelAudit
	for rows.Next() {
		a := LabelAudit{TenantID: tenant, SessionID: sessionID}
		var at int64
		if err := rows.Scan(&a.ID, &a.Action, &a.Label, &a.CheatType, &a.Note, &a.Reviewer, &a.Remote, &at); err != nil {
			return nil, err
		}
		a.At = fromMS(at)
		out = append(out, a)
	}
	return out, rows.Err()
}

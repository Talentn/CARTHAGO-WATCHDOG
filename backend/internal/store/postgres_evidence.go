package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

func (s *Postgres) AddEvidence(ctx context.Context, evs []Evidence) error {
	if len(evs) == 0 {
		return nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	const q = `INSERT INTO evidence (tenant_id, player_hash, session_id, match_id, source, rule, severity, score, integrity, summary, raw, observed_ms, bot,
			tier, class, mechanism, observer, trust_level, fingerprint, dedup, occurrences, last_ms, expires_ms)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, 1, $21, $22)
		ON CONFLICT (tenant_id, session_id, dedup) WHERE dedup <> '' DO UPDATE
			SET occurrences = evidence.occurrences + 1, last_ms = GREATEST(evidence.last_ms, excluded.last_ms)
		RETURNING id, occurrences, last_ms, expires_ms`
	for i := range evs {
		e := &evs[i]
		if e.ExpiresAt.IsZero() {
			e.ExpiresAt = e.ObservedAt.Add(DefaultEvidenceLifetime)
		}
		var last, expires int64
		if err := tx.QueryRow(ctx, q, e.TenantID, e.PlayerHash, e.SessionID, e.MatchID, e.Source, e.Rule, e.Severity, e.Score, e.Integrity, e.Summary, e.Raw, ms(e.ObservedAt), e.Bot,
			e.Tier, e.Class, e.Mechanism, e.Observer, e.TrustLevel, e.Fingerprint, e.Dedup, ms(e.ObservedAt), ms(e.ExpiresAt)).Scan(&e.ID, &e.Occurrences, &last, &expires); err != nil {
			return err
		}
		e.LastSeen, e.ExpiresAt = fromMS(last), fromMS(expires)
	}
	return tx.Commit(ctx)
}

func (s *Postgres) PutTelemetry(ctx context.Context, t *Telemetry) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO session_telemetry (session_id, updated_ms, activity, worker_cpu_ns, slices, slice_cpu_max_ns, slice_overruns, frames,
			jobs_quarantined, findings_dropped, findings_total, input_thread_cpu_ns, mouse_events, injected_events, mitigations_applied, mitigations_failed, coverage,
			coverage_level, coverage_note, link)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)
		ON CONFLICT (session_id) DO UPDATE SET updated_ms = excluded.updated_ms, activity = excluded.activity, worker_cpu_ns = excluded.worker_cpu_ns,
			slices = excluded.slices, slice_cpu_max_ns = excluded.slice_cpu_max_ns, slice_overruns = excluded.slice_overruns, frames = excluded.frames,
			jobs_quarantined = excluded.jobs_quarantined, findings_dropped = excluded.findings_dropped, findings_total = excluded.findings_total,
			input_thread_cpu_ns = excluded.input_thread_cpu_ns, mouse_events = excluded.mouse_events, injected_events = excluded.injected_events,
			mitigations_applied = excluded.mitigations_applied, mitigations_failed = excluded.mitigations_failed, coverage = excluded.coverage,
			coverage_level = excluded.coverage_level, coverage_note = excluded.coverage_note, link = excluded.link`,
		t.SessionID, ms(t.UpdatedAt), t.Activity, i64(t.WorkerCPUNs), i64(t.Slices), i64(t.SliceCPUMaxNs), i64(t.SliceOverruns), i64(t.Frames),
		t.JobsQuarantined, i64(t.FindingsDropped), i64(t.FindingsTotal), i64(t.InputThreadCPUNs), i64(t.MouseEvents), i64(t.InjectedEvents),
		i64(t.MitigationsApplied), i64(t.MitigationsFailed), t.Coverage, t.CoverageLevel, t.CoverageNote, t.Link)
	return err
}

func i64(v uint64) int64 { return int64(v) } // #nosec G115 -- PostgreSQL BIGINT stores uint64 bit patterns losslessly

func (s *Postgres) AdvanceMatch(ctx context.Context, tenant, matchID string, seq uint64, at time.Time, over bool) (bool, error) {
	res, err := s.pool.Exec(ctx, `INSERT INTO matches (tenant_id, match_id, last_batch_seq, started_ms, updated_ms, over) VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (tenant_id, match_id) DO UPDATE SET last_batch_seq = excluded.last_batch_seq, updated_ms = excluded.updated_ms, over = excluded.over
		WHERE excluded.last_batch_seq > matches.last_batch_seq`,
		tenant, matchID, i64(seq), ms(at), ms(at), over)
	if err != nil {
		return false, err
	}
	return res.RowsAffected() == 1, nil
}

func (s *Postgres) Overview(ctx context.Context, tenant string, since, online, now time.Time) (Overview, error) {
	var o Overview
	row := s.pool.QueryRow(ctx, `SELECT
			(SELECT COUNT(*) FROM sessions WHERE tenant_id = $1 AND state = 'active' AND last_heartbeat_ms >= $3),
			(SELECT COUNT(*) FROM sessions WHERE tenant_id = $1 AND created_ms >= $2),
			(SELECT COUNT(DISTINCT player_hash) FROM sessions WHERE tenant_id = $1 AND created_ms >= $2),
			(SELECT COUNT(*) FROM evidence WHERE tenant_id = $1 AND observed_ms >= $2 AND severity > 0 AND NOT bot),
			(SELECT COUNT(*) FROM matches WHERE tenant_id = $1 AND updated_ms >= $2)`,
		tenant, ms(since), ms(online))
	if err := row.Scan(&o.OnlineSessions, &o.Sessions, &o.Players, &o.Evidence, &o.Matches); err != nil {
		return o, err
	}
	rows, err := s.pool.Query(ctx, `SELECT trust_level, COUNT(*) FROM sessions WHERE tenant_id = $1 AND created_ms >= $2 GROUP BY trust_level`, tenant, ms(since))
	if err != nil {
		return o, err
	}
	defer rows.Close()
	for rows.Next() {
		var lvl, n int
		if err := rows.Scan(&lvl, &n); err != nil {
			return o, err
		}
		if lvl >= 0 && lvl < len(o.TrustLevels) {
			o.TrustLevels[lvl] = n
		}
	}
	if err := rows.Err(); err != nil {
		return o, err
	}
	err = s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM (`+riskRows+`) AS risk_summary WHERE risk >= $3`, tenant, ms(now), FlaggedRisk).Scan(&o.FlaggedPlayers)
	return o, err
}

var riskCase = func() string {
	var b strings.Builder
	b.WriteString("CASE severity")
	for sev, w := range RiskWeight {
		fmt.Fprintf(&b, " WHEN %d THEN %g", sev, w)
	}
	b.WriteString(" ELSE 0 END")
	return b.String()
}()

var riskRows = `SELECT player_hash, SUM(w) AS risk FROM (
		SELECT player_hash, MAX(score * ` + riskCase + `) AS w FROM evidence
		WHERE tenant_id = $1 AND severity > 0 AND NOT bot AND class NOT IN ('` + ClassAdvisory + `', '` + ClassHealth + `', '` + ClassTrial + `') AND (expires_ms = 0 OR expires_ms > $2)
		GROUP BY player_hash, CASE WHEN fingerprint = '' THEN 'row ' || id::text ELSE fingerprint END) AS dedup_ev
	GROUP BY player_hash`

const sessionCols = `s.session_id, s.tenant_id, s.player_hash, s.device_id, s.trust_level, s.attest_flags, s.state, s.kick_reason, s.created_ms, s.expires_ms, s.last_heartbeat_ms, s.heartbeats`

func (s *Postgres) ListSessions(ctx context.Context, tenant string, f SessionFilter) ([]SessionRow, error) {
	q := `SELECT ` + sessionCols + `, COUNT(e.id), COALESCE(MAX(e.severity), -1)
		FROM sessions s LEFT JOIN evidence e ON e.session_id = s.session_id AND e.severity > 0 AND NOT e.bot
		WHERE s.tenant_id = $1`
	args := []any{tenant}
	if f.PlayerHash != "" {
		args = append(args, f.PlayerHash)
		q += fmt.Sprintf(` AND s.player_hash = $%d`, len(args))
	}
	args = append(args, limitOr(f.Limit, 100))
	q += fmt.Sprintf(` GROUP BY s.session_id ORDER BY s.created_ms DESC LIMIT $%d`, len(args))
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SessionRow
	for rows.Next() {
		var r SessionRow
		var flags, hb, created, expires, last int64
		var state string
		if err := rows.Scan(&r.SessionID, &r.TenantID, &r.PlayerHash, &r.DeviceID, &r.TrustLevel, &flags, &state, &r.KickReason, &created, &expires, &last, &hb,
			&r.EvidenceCount, &r.MaxSeverity); err != nil {
			return nil, err
		}
		r.AttestFlags, r.Heartbeats, r.State = uint64(flags), uint64(hb), SessionState(state) // #nosec G115 -- PostgreSQL BIGINT stores uint64 bit patterns losslessly
		r.CreatedAt, r.ExpiresAt, r.LastHeartbeat = fromMS(created), fromMS(expires), fromMS(last)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Postgres) GetTelemetry(ctx context.Context, tenant, sessionID string) (*Telemetry, error) {
	t := Telemetry{SessionID: sessionID}
	var upd, cpu, slices, smax, over, frames, dropped, total, icpu, mouse, inj, mapp, mfail int64
	err := s.pool.QueryRow(ctx, `SELECT t.updated_ms, t.activity, t.worker_cpu_ns, t.slices, t.slice_cpu_max_ns, t.slice_overruns, t.frames, t.jobs_quarantined,
			t.findings_dropped, t.findings_total, t.input_thread_cpu_ns, t.mouse_events, t.injected_events, t.mitigations_applied, t.mitigations_failed, t.coverage, t.coverage_level, t.coverage_note, t.link
		FROM session_telemetry t JOIN sessions s ON s.session_id = t.session_id WHERE t.session_id = $1 AND s.tenant_id = $2`, sessionID, tenant).
		Scan(&upd, &t.Activity, &cpu, &slices, &smax, &over, &frames, &t.JobsQuarantined, &dropped, &total, &icpu, &mouse, &inj, &mapp, &mfail, &t.Coverage, &t.CoverageLevel, &t.CoverageNote, &t.Link)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	t.UpdatedAt = fromMS(upd)
	t.WorkerCPUNs, t.Slices, t.SliceCPUMaxNs, t.SliceOverruns, t.Frames = uint64(cpu), uint64(slices), uint64(smax), uint64(over), uint64(frames) // #nosec G115 -- PostgreSQL BIGINT stores uint64 bit patterns losslessly
	t.FindingsDropped, t.FindingsTotal, t.InputThreadCPUNs = uint64(dropped), uint64(total), uint64(icpu)                                         // #nosec G115 -- PostgreSQL BIGINT stores uint64 bit patterns losslessly
	t.MouseEvents, t.InjectedEvents, t.MitigationsApplied, t.MitigationsFailed = uint64(mouse), uint64(inj), uint64(mapp), uint64(mfail)          // #nosec G115 -- PostgreSQL BIGINT stores uint64 bit patterns losslessly
	return &t, nil
}

const evidenceCols = `id, tenant_id, player_hash, session_id, match_id, source, rule, severity, score, integrity, summary, raw, observed_ms, bot,
	tier, class, mechanism, observer, trust_level, fingerprint, dedup, occurrences, last_ms, expires_ms`

func scanEvidence(sc interface{ Scan(...any) error }) (Evidence, error) {
	var e Evidence
	var at, last, expires int64
	err := sc.Scan(&e.ID, &e.TenantID, &e.PlayerHash, &e.SessionID, &e.MatchID, &e.Source, &e.Rule, &e.Severity, &e.Score, &e.Integrity, &e.Summary, &e.Raw, &at, &e.Bot,
		&e.Tier, &e.Class, &e.Mechanism, &e.Observer, &e.TrustLevel, &e.Fingerprint, &e.Dedup, &e.Occurrences, &last, &expires)
	e.ObservedAt = fromMS(at)
	if last != 0 {
		e.LastSeen = fromMS(last)
	}
	if expires != 0 {
		e.ExpiresAt = fromMS(expires)
	}
	return e, err
}

func (s *Postgres) ListEvidence(ctx context.Context, tenant string, f EvidenceFilter) ([]Evidence, error) {
	q := `SELECT ` + evidenceCols + ` FROM evidence WHERE tenant_id = $1 AND severity >= $2`
	args := []any{tenant, f.MinSeverity}
	add := func(cond string, v any) {
		args = append(args, v)
		q += fmt.Sprintf(cond, len(args))
	}
	if f.PlayerHash != "" {
		add(` AND player_hash = $%d`, f.PlayerHash)
	}
	if f.SessionID != "" {
		add(` AND session_id = $%d`, f.SessionID)
	}
	if f.MatchID != "" {
		add(` AND match_id = $%d`, f.MatchID)
	}
	if f.MinTier > 0 {
		add(` AND tier >= $%d`, f.MinTier)
	}
	if !f.ActiveAt.IsZero() {
		add(` AND (expires_ms = 0 OR expires_ms > $%d)`, ms(f.ActiveAt))
	}
	if f.Class != "" {
		add(` AND class = $%d`, f.Class)
	}
	args = append(args, limitOr(f.Limit, 100))
	q += fmt.Sprintf(` ORDER BY observed_ms DESC, id DESC LIMIT $%d`, len(args))
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Evidence
	for rows.Next() {
		e, err := scanEvidence(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Postgres) GetEvidence(ctx context.Context, tenant string, id int64) (*Evidence, error) {
	e, err := scanEvidence(s.pool.QueryRow(ctx, `SELECT `+evidenceCols+` FROM evidence WHERE id = $1 AND tenant_id = $2`, id, tenant))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

func (s *Postgres) ListPlayers(ctx context.Context, tenant string, f PlayerFilter) ([]PlayerRow, error) {
	minRisk := 0.0
	if f.FlaggedOnly {
		minRisk = FlaggedRisk
	}
	// #nosec G202 -- only constant fragments of this file are joined into the statement; every value is bound
	rows, err := s.pool.Query(ctx, `
		WITH s AS (SELECT player_hash, COUNT(*) AS n, MAX(created_ms) AS last FROM sessions WHERE tenant_id = $1 GROUP BY player_hash),
		     e AS (SELECT player_hash, COUNT(*) AS n, MAX(severity) AS maxsev, COUNT(*) FILTER (WHERE integrity) AS integ, MAX(observed_ms) AS last, BOOL_AND(bot) AS bot
		           FROM evidence WHERE tenant_id = $1 AND severity > 0 GROUP BY player_hash),
		     r AS (`+riskRows+`),
		     p AS (SELECT player_hash FROM s UNION SELECT player_hash FROM e)
		SELECT p.player_hash, COALESCE(s.n, 0), GREATEST(COALESCE(s.last, 0), COALESCE(e.last, 0)), COALESCE(e.n, 0), COALESCE(e.maxsev, -1),
		       COALESCE(e.integ, 0), COALESCE(r.risk, 0), (COALESCE(e.bot, FALSE) AND s.n IS NULL),
		       (SELECT trust_level FROM sessions x WHERE x.tenant_id = $1 AND x.player_hash = p.player_hash ORDER BY x.created_ms DESC LIMIT 1),
		       (SELECT rule FROM evidence y WHERE y.tenant_id = $1 AND y.player_hash = p.player_hash AND y.severity > 0 ORDER BY y.severity DESC, y.score DESC LIMIT 1)
		FROM p LEFT JOIN s ON s.player_hash = p.player_hash LEFT JOIN e ON e.player_hash = p.player_hash LEFT JOIN r ON r.player_hash = p.player_hash
		WHERE COALESCE(r.risk, 0) >= $3
		ORDER BY 7 DESC, 3 DESC LIMIT $4`, tenant, ms(f.now()), minRisk, limitOr(f.Limit, 100))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PlayerRow
	for rows.Next() {
		var r PlayerRow
		var last int64
		var trust sql.NullInt64
		var rule sql.NullString
		if err := rows.Scan(&r.PlayerHash, &r.Sessions, &last, &r.EvidenceCount, &r.MaxSeverity, &r.Integrity, &r.Risk, &r.Bot, &trust, &rule); err != nil {
			return nil, err
		}
		r.LastSeen, r.TrustLevel, r.TopRule = fromMS(last), uint32(trust.Int64), rule.String // #nosec G115 -- the trust level was stored from a uint32
		out = append(out, r)
	}
	return out, rows.Err()
}

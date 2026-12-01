package store

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// ErrPlayerActiveSessions is returned by ErasePlayer when the player still has an active
// session and EraseOptions.IncludeActive is false.
var ErrPlayerActiveSessions = errors.New("player has active sessions")

// PlayerExport is everything stored for one player in one studio (OPS-03).
type PlayerExport struct {
	ExportedAt             time.Time        `json:"exported_at"`
	TenantID               string           `json:"tenant_id"`
	PlayerHash             string           `json:"player_hash"`
	Sessions               []map[string]any `json:"sessions,omitempty"`
	Devices                []map[string]any `json:"devices,omitempty"`
	Attestations           []map[string]any `json:"attestations,omitempty"`
	Telemetry              []map[string]any `json:"session_telemetry,omitempty"`
	Drivers                []map[string]any `json:"session_drivers,omitempty"`
	Evidence               []map[string]any `json:"evidence,omitempty"`
	GameplaySessions       []map[string]any `json:"gameplay_sessions,omitempty"`
	MatchReplayPlayers     []map[string]any `json:"match_replay_players,omitempty"`
	OracleScores           []map[string]any `json:"oracle_scores,omitempty"`
	OracleVerdicts         []map[string]any `json:"oracle_verdicts,omitempty"`
	OracleCases            []map[string]any `json:"oracle_cases,omitempty"`
	SessionLabels          []map[string]any `json:"session_labels,omitempty"`
	ToxicityFindings       []map[string]any `json:"toxicity_findings,omitempty"`
	PlayerReportsFiled     []map[string]any `json:"player_reports_filed,omitempty"`
	PlayerReportsReceived  []map[string]any `json:"player_reports_received,omitempty"`
	ReviewCases            []map[string]any `json:"review_cases,omitempty"`
	ReviewAssignments      []map[string]any `json:"review_assignments,omitempty"`
	ReviewBadges           []map[string]any `json:"review_badges,omitempty"`
	EconomyEntries         []map[string]any `json:"economy_entries,omitempty"`
	EconomyFlags           []map[string]any `json:"economy_flags,omitempty"`
	Bans                   []map[string]any `json:"bans,omitempty"`
	BanProposals           []map[string]any `json:"ban_proposals,omitempty"`
	BanAppeals             []map[string]any `json:"ban_appeals,omitempty"`
	DashboardAuditMentions []map[string]any `json:"dashboard_audit_mentions,omitempty"`
}

// EraseOptions controls ErasePlayer.
type EraseOptions struct {
	DryRun        bool
	IncludeActive bool
}

// PlayerEraseReport summarises what ErasePlayer removed (or would remove in dry-run)
// and what it preserved on purpose.
type PlayerEraseReport struct {
	TenantID   string           `json:"tenant_id"`
	PlayerHash string           `json:"player_hash"`
	DryRun     bool             `json:"dry_run"`
	Erased     map[string]int64 `json:"erased"`
	Scrubbed   map[string]int64 `json:"scrubbed,omitempty"`
	Preserved  map[string]int64 `json:"preserved"`
}

func (r PlayerEraseReport) TotalErased() int64 {
	var n int64
	for _, v := range r.Erased {
		n += v
	}
	return n
}

func formatCounts(m map[string]int64) []string {
	out := make([]string, 0, len(m))
	for k, v := range m {
		if v > 0 {
			out = append(out, fmt.Sprintf("%s=%d", k, v))
		}
	}
	sort.Strings(out)
	return out
}

func (r PlayerEraseReport) ErasedTables() []string { return formatCounts(r.Erased) }

func (r PlayerEraseReport) PreservedTables() []string { return formatCounts(r.Preserved) }

// ExportPlayer returns every record stored for (tenant, playerHash) in one read-only
// transaction so the export is a consistent snapshot even while the gateway runs.
func (s *Postgres) ExportPlayer(ctx context.Context, tenant, playerHash string) (*PlayerExport, error) {
	if tenant == "" || playerHash == "" {
		return nil, errors.New("tenant and player_hash are required")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	out := &PlayerExport{
		ExportedAt: time.Now().UTC(),
		TenantID:   tenant,
		PlayerHash: playerHash,
	}

	var errQ error
	run := func(dst *[]map[string]any, q string, args ...any) {
		if errQ != nil {
			return
		}
		rows, err := queryMaps(ctx, tx, q, args...)
		if err != nil {
			errQ = err
			return
		}
		*dst = rows
	}

	run(&out.Sessions, `SELECT * FROM sessions WHERE tenant_id = $1 AND player_hash = $2 ORDER BY created_ms`, tenant, playerHash)
	run(&out.Devices, `SELECT DISTINCT d.* FROM devices d
		WHERE d.tenant_id = $1 AND (
			EXISTS (SELECT 1 FROM sessions s WHERE s.tenant_id = $1 AND s.player_hash = $2 AND s.device_id = d.device_id)
			OR EXISTS (SELECT 1 FROM bans b WHERE b.tenant_id = $1 AND b.player_hash = $2 AND b.device_id = d.device_id)
		) ORDER BY d.first_seen_ms`, tenant, playerHash)
	run(&out.Attestations, `SELECT a.* FROM attestations a
		JOIN sessions s ON s.session_id = a.session_id
		WHERE s.tenant_id = $1 AND s.player_hash = $2 ORDER BY a.verified_ms`, tenant, playerHash)
	run(&out.Telemetry, `SELECT t.* FROM session_telemetry t
		JOIN sessions s ON s.session_id = t.session_id
		WHERE s.tenant_id = $1 AND s.player_hash = $2 ORDER BY t.updated_ms`, tenant, playerHash)
	run(&out.Drivers, `SELECT * FROM session_drivers WHERE tenant_id = $1 AND (player_hash = $2 OR session_id IN (SELECT session_id FROM sessions WHERE tenant_id = $1 AND player_hash = $2)) ORDER BY received_ms`, tenant, playerHash)
	run(&out.Evidence, `SELECT * FROM evidence WHERE tenant_id = $1 AND (player_hash = $2 OR session_id IN (SELECT session_id FROM sessions WHERE tenant_id = $1 AND player_hash = $2)) ORDER BY observed_ms, id`, tenant, playerHash)
	run(&out.GameplaySessions, `SELECT * FROM gameplay_sessions WHERE tenant_id = $1 AND (player_hash = $2 OR session_id IN (SELECT session_id FROM sessions WHERE tenant_id = $1 AND player_hash = $2)) ORDER BY updated_ms`, tenant, playerHash)
	run(&out.MatchReplayPlayers, `SELECT * FROM match_replay_players WHERE tenant_id = $1 AND (player_hash = $2 OR session_id IN (SELECT session_id FROM sessions WHERE tenant_id = $1 AND player_hash = $2)) ORDER BY match_id, slot`, tenant, playerHash)
	run(&out.OracleScores, `SELECT * FROM oracle_scores WHERE tenant_id = $1 AND (player_hash = $2 OR session_id IN (SELECT session_id FROM sessions WHERE tenant_id = $1 AND player_hash = $2)) ORDER BY updated_ms`, tenant, playerHash)
	run(&out.OracleVerdicts, `SELECT * FROM oracle_verdicts WHERE tenant_id = $1 AND (player_hash = $2 OR session_id IN (SELECT session_id FROM sessions WHERE tenant_id = $1 AND player_hash = $2)) ORDER BY created_ms`, tenant, playerHash)
	run(&out.OracleCases, `SELECT * FROM oracle_cases WHERE tenant_id = $1 AND (player_hash = $2 OR session_id IN (SELECT session_id FROM sessions WHERE tenant_id = $1 AND player_hash = $2)) ORDER BY updated_ms`, tenant, playerHash)
	run(&out.SessionLabels, `SELECT * FROM session_labels WHERE tenant_id = $1 AND (player_hash = $2 OR session_id IN (SELECT session_id FROM sessions WHERE tenant_id = $1 AND player_hash = $2)) ORDER BY labelled_ms`, tenant, playerHash)
	run(&out.ToxicityFindings, `SELECT * FROM toxicity_findings WHERE tenant_id = $1 AND player_hash = $2 ORDER BY observed_ms, id`, tenant, playerHash)
	run(&out.PlayerReportsFiled, `SELECT * FROM player_reports WHERE tenant_id = $1 AND reporter = $2 ORDER BY created_ms, id`, tenant, playerHash)
	run(&out.PlayerReportsReceived, `SELECT * FROM player_reports WHERE tenant_id = $1 AND reported = $2 ORDER BY created_ms, id`, tenant, playerHash)
	run(&out.ReviewCases, `SELECT * FROM review_cases WHERE tenant_id = $1 AND suspect = $2 ORDER BY created_ms, id`, tenant, playerHash)
	run(&out.ReviewAssignments, `SELECT * FROM review_assignments WHERE tenant_id = $1 AND (reviewer = $2 OR suspect = $2) ORDER BY assigned_ms, id`, tenant, playerHash)
	run(&out.ReviewBadges, `SELECT * FROM review_badges WHERE tenant_id = $1 AND reviewer = $2 ORDER BY earned_ms`, tenant, playerHash)
	run(&out.EconomyEntries, `SELECT * FROM economy_entries WHERE tenant_id = $1 AND player_hash = $2 ORDER BY at_ms, id`, tenant, playerHash)
	run(&out.EconomyFlags, `SELECT * FROM economy_flags WHERE tenant_id = $1 AND player_hash = $2 ORDER BY at_ms, id`, tenant, playerHash)
	run(&out.Bans, `SELECT * FROM bans WHERE tenant_id = $1 AND player_hash = $2 ORDER BY banned_ms, id`, tenant, playerHash)
	run(&out.BanProposals, `SELECT * FROM ban_proposals WHERE tenant_id = $1 AND player_hash = $2 ORDER BY created_ms, id`, tenant, playerHash)
	run(&out.BanAppeals, `SELECT * FROM ban_appeals WHERE tenant_id = $1 AND player_hash = $2 ORDER BY created_ms, id`, tenant, playerHash)
	run(&out.DashboardAuditMentions, `SELECT id, tenant_id, at_ms, actor, action, target, detail FROM dashboard_audit WHERE tenant_id = $1 AND (strpos(target, $2) > 0 OR strpos(detail, $2) > 0) ORDER BY id`, tenant, playerHash)

	if errQ != nil {
		return nil, errQ
	}
	return out, nil
}

// ErasePlayer erases one player's data for one studio in a single atomic transaction
// (OPS-03). Ban records, ban appeals, session_label_audit, and dashboard_audit are
// preserved untouched.
func (s *Postgres) ErasePlayer(ctx context.Context, tenant, playerHash string, opts EraseOptions) (PlayerEraseReport, error) {
	rep := PlayerEraseReport{
		TenantID:   tenant,
		PlayerHash: playerHash,
		DryRun:     opts.DryRun,
		Erased:     map[string]int64{},
		Scrubbed:   map[string]int64{},
		Preserved:  map[string]int64{},
	}
	if tenant == "" || playerHash == "" {
		return rep, errors.New("tenant and player_hash are required")
	}
	tables, err := s.sessionTables(ctx)
	if err != nil {
		return rep, err
	}
	sessTableNames := make([]string, 0, len(tables))
	for name := range tables {
		sessTableNames = append(sessTableNames, name)
	}
	sort.Strings(sessTableNames)

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return rep, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if !opts.IncludeActive {
		var active int64
		if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM sessions WHERE tenant_id = $1 AND player_hash = $2 AND state = 'active'`, tenant, playerHash).Scan(&active); err != nil {
			return rep, err
		}
		if active > 0 {
			return rep, fmt.Errorf("%w: %d active session(s) for this player; end them first or pass -include-active", ErrPlayerActiveSessions, active)
		}
	}

	sessIDs, devIDs, err := playerSessionsAndDevices(ctx, tx, tenant, playerHash)
	if err != nil {
		return rep, err
	}

	countPreserved := func(key, q string, args ...any) error {
		var n int64
		if err := tx.QueryRow(ctx, q, args...).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			rep.Preserved[key] = n
		}
		return nil
	}
	if err := countPreserved("bans", `SELECT COUNT(*) FROM bans WHERE tenant_id = $1 AND player_hash = $2`, tenant, playerHash); err != nil {
		return rep, err
	}
	if err := countPreserved("ban_appeals", `SELECT COUNT(*) FROM ban_appeals WHERE tenant_id = $1 AND player_hash = $2`, tenant, playerHash); err != nil {
		return rep, err
	}
	if err := countPreserved("dashboard_audit", `SELECT COUNT(*) FROM dashboard_audit WHERE tenant_id = $1 AND (strpos(target, $2) > 0 OR strpos(detail, $2) > 0)`, tenant, playerHash); err != nil {
		return rep, err
	}

	// Erase per-session rows across all sessionTables (dynamic schema coverage).
	for _, t := range sessTableNames {
		if len(sessIDs) == 0 {
			break
		}
		q := "DELETE FROM " + t + " WHERE session_id = ANY($1)" // #nosec G202 -- t is a table name read from information_schema and checked by validIdent
		var n int64
		if tables[t] {
			res, e := tx.Exec(ctx, q+" AND tenant_id = $2", sessIDs, tenant)
			if e != nil {
				return rep, fmt.Errorf("erase %s: %w", t, e)
			}
			n = res.RowsAffected()
		} else {
			res, e := tx.Exec(ctx, q, sessIDs)
			if e != nil {
				return rep, fmt.Errorf("erase %s: %w", t, e)
			}
			n = res.RowsAffected()
		}
		if n > 0 {
			rep.Erased[t] += n
		}
	}

	execDelete := func(table, q string, args ...any) error {
		res, err := tx.Exec(ctx, q, args...)
		if err != nil {
			return fmt.Errorf("erase %s: %w", table, err)
		}
		if n := res.RowsAffected(); n > 0 {
			rep.Erased[table] += n
		}
		return nil
	}

	steps := []struct {
		table string
		q     string
		args  []any
	}{
		{"sessions", `DELETE FROM sessions WHERE tenant_id = $1 AND player_hash = $2`, []any{tenant, playerHash}},
		{"evidence", `DELETE FROM evidence WHERE tenant_id = $1 AND player_hash = $2`, []any{tenant, playerHash}},
		{"gameplay_sessions", `DELETE FROM gameplay_sessions WHERE tenant_id = $1 AND player_hash = $2`, []any{tenant, playerHash}},
		{"match_replay_players", `DELETE FROM match_replay_players WHERE tenant_id = $1 AND player_hash = $2`, []any{tenant, playerHash}},
		{"oracle_scores", `DELETE FROM oracle_scores WHERE tenant_id = $1 AND player_hash = $2`, []any{tenant, playerHash}},
		{"oracle_verdicts", `DELETE FROM oracle_verdicts WHERE tenant_id = $1 AND player_hash = $2`, []any{tenant, playerHash}},
		{"oracle_cases", `DELETE FROM oracle_cases WHERE tenant_id = $1 AND player_hash = $2`, []any{tenant, playerHash}},
		{"session_labels", `DELETE FROM session_labels WHERE tenant_id = $1 AND player_hash = $2`, []any{tenant, playerHash}},
		{"session_drivers", `DELETE FROM session_drivers WHERE tenant_id = $1 AND player_hash = $2`, []any{tenant, playerHash}},
		{"toxicity_findings", `DELETE FROM toxicity_findings WHERE tenant_id = $1 AND player_hash = $2`, []any{tenant, playerHash}},
		{"player_reports", `DELETE FROM player_reports WHERE tenant_id = $1 AND (reporter = $2 OR reported = $2)`, []any{tenant, playerHash}},
		{"review_assignments", `DELETE FROM review_assignments WHERE tenant_id = $1 AND (reviewer = $2 OR suspect = $2)`, []any{tenant, playerHash}},
		{"review_cases", `DELETE FROM review_cases WHERE tenant_id = $1 AND suspect = $2`, []any{tenant, playerHash}},
		{"review_badges", `DELETE FROM review_badges WHERE tenant_id = $1 AND reviewer = $2`, []any{tenant, playerHash}},
		{"ban_proposals", `DELETE FROM ban_proposals WHERE tenant_id = $1 AND player_hash = $2`, []any{tenant, playerHash}},
		{"economy_entries", `DELETE FROM economy_entries WHERE tenant_id = $1 AND player_hash = $2`, []any{tenant, playerHash}},
		{"economy_flags", `DELETE FROM economy_flags WHERE tenant_id = $1 AND player_hash = $2`, []any{tenant, playerHash}},
	}
	for _, st := range steps {
		if err := execDelete(st.table, st.q, st.args...); err != nil {
			return rep, err
		}
	}

	if res, err := tx.Exec(ctx, `UPDATE economy_entries SET counterparty = '' WHERE tenant_id = $1 AND counterparty = $2`, tenant, playerHash); err != nil {
		return rep, fmt.Errorf("scrub economy_entries.counterparty: %w", err)
	} else if n := res.RowsAffected(); n > 0 {
		rep.Scrubbed["economy_entries.counterparty"] = n
	}
	if res, err := tx.Exec(ctx, `UPDATE economy_entries SET dirty_from = '' WHERE tenant_id = $1 AND dirty_from = $2`, tenant, playerHash); err != nil {
		return rep, fmt.Errorf("scrub economy_entries.dirty_from: %w", err)
	} else if n := res.RowsAffected(); n > 0 {
		rep.Scrubbed["economy_entries.dirty_from"] = n
	}

	if len(devIDs) > 0 {
		res, err := tx.Exec(ctx, `DELETE FROM devices WHERE tenant_id = $1 AND device_id = ANY($2)
			AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.device_id = devices.device_id)
			AND NOT EXISTS (SELECT 1 FROM attestations a WHERE a.device_id = devices.device_id)
			AND NOT EXISTS (SELECT 1 FROM bans b WHERE b.device_id = devices.device_id)`, tenant, devIDs)
		if err != nil {
			return rep, fmt.Errorf("erase devices: %w", err)
		}
		if n := res.RowsAffected(); n > 0 {
			rep.Erased["devices"] += n
		}
	}

	if opts.DryRun {
		return rep, nil
	}
	if err := tx.Commit(ctx); err != nil {
		return rep, err
	}
	return rep, nil
}

func playerSessionsAndDevices(ctx context.Context, tx pgx.Tx, tenant, playerHash string) (sessions, devices []string, err error) {
	rows, err := tx.Query(ctx, `SELECT session_id, device_id FROM sessions WHERE tenant_id = $1 AND player_hash = $2`, tenant, playerHash)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	devSeen := map[string]bool{}
	for rows.Next() {
		var sid, did string
		if err := rows.Scan(&sid, &did); err != nil {
			return nil, nil, err
		}
		sessions = append(sessions, sid)
		if did != "" && !devSeen[did] {
			devSeen[did] = true
			devices = append(devices, did)
		}
	}
	return sessions, devices, rows.Err()
}

func queryMaps(ctx context.Context, tx pgx.Tx, q string, args ...any) ([]map[string]any, error) {
	rows, err := tx.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	fds := rows.FieldDescriptions()
	var out []map[string]any
	for rows.Next() {
		vals, err := rows.Values()
		if err != nil {
			return nil, err
		}
		row := make(map[string]any, len(fds))
		for i, fd := range fds {
			c := fd.Name
			v := vals[i]
			switch b := v.(type) {
			case []byte:
				if strings.HasSuffix(c, "_key") || strings.HasSuffix(c, "_hash") || !utf8.Valid(b) {
					row[c] = hex.EncodeToString(b)
				} else {
					row[c] = string(b)
				}
			default:
				row[c] = v
			}
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

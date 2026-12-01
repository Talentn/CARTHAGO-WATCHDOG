package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// ErrPlayerActiveSessions is returned by ErasePlayer when the player still has an active
// session and EraseOptions.IncludeActive is false.
var ErrPlayerActiveSessions = errors.New("player has active sessions")

// PlayerExport is everything stored for one player in one studio (OPS-03).
// Every slice is omitted when empty except the top-level identity and summary fields.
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
	// DryRun counts what would be erased or preserved without writing to the database.
	DryRun bool
	// IncludeActive allows erasing a player who currently has active session rows.
	// Leave false while the gateway may still be receiving heartbeats for that session.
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

// TotalErased returns the sum of rows deleted across all tables.
func (r PlayerEraseReport) TotalErased() int64 {
	var n int64
	for _, v := range r.Erased {
		n += v
	}
	return n
}

// Tables formats non-zero counts in sorted "table=count" form.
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

// ErasedTables lists non-zero deleted row counts in sorted "table=rows" form.
func (r PlayerEraseReport) ErasedTables() []string { return formatCounts(r.Erased) }

// PreservedTables lists non-zero preserved row counts in sorted "table=rows" form.
func (r PlayerEraseReport) PreservedTables() []string { return formatCounts(r.Preserved) }

// ExportPlayer returns every record stored for (tenant, playerHash) in one read-only
// transaction so the export is a consistent snapshot even while the gateway runs.
func (s *SQLite) ExportPlayer(ctx context.Context, tenant, playerHash string) (*PlayerExport, error) {
	if tenant == "" || playerHash == "" {
		return nil, errors.New("tenant and player_hash are required")
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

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

	run(&out.Sessions, `SELECT * FROM sessions WHERE tenant_id = ? AND player_hash = ? ORDER BY created_ms`, tenant, playerHash)
	run(&out.Devices, `SELECT DISTINCT d.* FROM devices d
		WHERE d.tenant_id = ? AND (
			EXISTS (SELECT 1 FROM sessions s WHERE s.tenant_id = ? AND s.player_hash = ? AND s.device_id = d.device_id)
			OR EXISTS (SELECT 1 FROM bans b WHERE b.tenant_id = ? AND b.player_hash = ? AND b.device_id = d.device_id)
		) ORDER BY d.first_seen_ms`, tenant, tenant, playerHash, tenant, playerHash)
	run(&out.Attestations, `SELECT a.* FROM attestations a
		JOIN sessions s ON s.session_id = a.session_id
		WHERE s.tenant_id = ? AND s.player_hash = ? ORDER BY a.verified_ms`, tenant, playerHash)
	run(&out.Telemetry, `SELECT t.* FROM session_telemetry t
		JOIN sessions s ON s.session_id = t.session_id
		WHERE s.tenant_id = ? AND s.player_hash = ? ORDER BY t.updated_ms`, tenant, playerHash)
	run(&out.Drivers, `SELECT * FROM session_drivers WHERE tenant_id = ? AND (player_hash = ? OR session_id IN (SELECT session_id FROM sessions WHERE tenant_id = ? AND player_hash = ?)) ORDER BY received_ms`, tenant, playerHash, tenant, playerHash)
	run(&out.Evidence, `SELECT * FROM evidence WHERE tenant_id = ? AND (player_hash = ? OR session_id IN (SELECT session_id FROM sessions WHERE tenant_id = ? AND player_hash = ?)) ORDER BY observed_ms, id`, tenant, playerHash, tenant, playerHash)
	run(&out.GameplaySessions, `SELECT * FROM gameplay_sessions WHERE tenant_id = ? AND (player_hash = ? OR session_id IN (SELECT session_id FROM sessions WHERE tenant_id = ? AND player_hash = ?)) ORDER BY updated_ms`, tenant, playerHash, tenant, playerHash)
	run(&out.MatchReplayPlayers, `SELECT * FROM match_replay_players WHERE tenant_id = ? AND (player_hash = ? OR session_id IN (SELECT session_id FROM sessions WHERE tenant_id = ? AND player_hash = ?)) ORDER BY match_id, slot`, tenant, playerHash, tenant, playerHash)
	run(&out.OracleScores, `SELECT * FROM oracle_scores WHERE tenant_id = ? AND (player_hash = ? OR session_id IN (SELECT session_id FROM sessions WHERE tenant_id = ? AND player_hash = ?)) ORDER BY updated_ms`, tenant, playerHash, tenant, playerHash)
	run(&out.OracleVerdicts, `SELECT * FROM oracle_verdicts WHERE tenant_id = ? AND (player_hash = ? OR session_id IN (SELECT session_id FROM sessions WHERE tenant_id = ? AND player_hash = ?)) ORDER BY created_ms`, tenant, playerHash, tenant, playerHash)
	run(&out.OracleCases, `SELECT * FROM oracle_cases WHERE tenant_id = ? AND (player_hash = ? OR session_id IN (SELECT session_id FROM sessions WHERE tenant_id = ? AND player_hash = ?)) ORDER BY updated_ms`, tenant, playerHash, tenant, playerHash)
	run(&out.SessionLabels, `SELECT * FROM session_labels WHERE tenant_id = ? AND (player_hash = ? OR session_id IN (SELECT session_id FROM sessions WHERE tenant_id = ? AND player_hash = ?)) ORDER BY labelled_ms`, tenant, playerHash, tenant, playerHash)
	run(&out.ToxicityFindings, `SELECT * FROM toxicity_findings WHERE tenant_id = ? AND player_hash = ? ORDER BY observed_ms, id`, tenant, playerHash)
	run(&out.PlayerReportsFiled, `SELECT * FROM player_reports WHERE tenant_id = ? AND reporter = ? ORDER BY created_ms, id`, tenant, playerHash)
	run(&out.PlayerReportsReceived, `SELECT * FROM player_reports WHERE tenant_id = ? AND reported = ? ORDER BY created_ms, id`, tenant, playerHash)
	run(&out.ReviewCases, `SELECT * FROM review_cases WHERE tenant_id = ? AND suspect = ? ORDER BY created_ms, id`, tenant, playerHash)
	run(&out.ReviewAssignments, `SELECT * FROM review_assignments WHERE tenant_id = ? AND (reviewer = ? OR suspect = ?) ORDER BY assigned_ms, id`, tenant, playerHash, playerHash)
	run(&out.ReviewBadges, `SELECT * FROM review_badges WHERE tenant_id = ? AND reviewer = ? ORDER BY earned_ms`, tenant, playerHash)
	run(&out.EconomyEntries, `SELECT * FROM economy_entries WHERE tenant_id = ? AND player_hash = ? ORDER BY at_ms, id`, tenant, playerHash)
	run(&out.EconomyFlags, `SELECT * FROM economy_flags WHERE tenant_id = ? AND player_hash = ? ORDER BY at_ms, id`, tenant, playerHash)
	run(&out.Bans, `SELECT * FROM bans WHERE tenant_id = ? AND player_hash = ? ORDER BY banned_ms, id`, tenant, playerHash)
	run(&out.BanProposals, `SELECT * FROM ban_proposals WHERE tenant_id = ? AND player_hash = ? ORDER BY created_ms, id`, tenant, playerHash)
	run(&out.BanAppeals, `SELECT * FROM ban_appeals WHERE tenant_id = ? AND player_hash = ? ORDER BY created_ms, id`, tenant, playerHash)
	run(&out.DashboardAuditMentions, `SELECT id, tenant_id, at_ms, actor, action, target, detail FROM dashboard_audit WHERE tenant_id = ? AND (instr(target, ?) > 0 OR instr(detail, ?) > 0) ORDER BY id`, tenant, playerHash, playerHash)

	if errQ != nil {
		return nil, errQ
	}
	return out, nil
}

// ErasePlayer erases one player's data for one studio in a single atomic transaction
// (OPS-03). Ban records, ban appeals, session_label_audit (which carries no player_hash),
// and the hash-chained, HMAC-sealed dashboard_audit log are preserved untouched.
func (s *SQLite) ErasePlayer(ctx context.Context, tenant, playerHash string, opts EraseOptions) (PlayerEraseReport, error) {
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

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return rep, err
	}
	defer func() { _ = tx.Rollback() }()

	if !opts.IncludeActive {
		var active int64
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions WHERE tenant_id = ? AND player_hash = ? AND state = 'active'`, tenant, playerHash).Scan(&active); err != nil {
			return rep, err
		}
		if active > 0 {
			return rep, fmt.Errorf("%w: %d active session(s) for this player; end them first or pass -include-active", ErrPlayerActiveSessions, active)
		}
	}

	// Collect this player's sessions and devices before removing them.
	sessIDs, devIDs, err := playerSessionsAndDevices(ctx, tx, tenant, playerHash)
	if err != nil {
		return rep, err
	}

	// Count preserved records (never modified or deleted).
	countPreserved := func(key, q string, args ...any) error {
		var n int64
		if err := tx.QueryRowContext(ctx, q, args...).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			rep.Preserved[key] = n
		}
		return nil
	}
	if err := countPreserved("bans", `SELECT COUNT(*) FROM bans WHERE tenant_id = ? AND player_hash = ?`, tenant, playerHash); err != nil {
		return rep, err
	}
	if err := countPreserved("ban_appeals", `SELECT COUNT(*) FROM ban_appeals WHERE tenant_id = ? AND player_hash = ?`, tenant, playerHash); err != nil {
		return rep, err
	}
	if err := countPreserved("dashboard_audit", `SELECT COUNT(*) FROM dashboard_audit WHERE tenant_id = ? AND (instr(target, ?) > 0 OR instr(detail, ?) > 0)`, tenant, playerHash, playerHash); err != nil {
		return rep, err
	}

	// Erase per-session rows across all sessionTables (dynamic schema coverage).
	for _, t := range sessTableNames {
		if len(sessIDs) == 0 {
			break
		}
		q := "DELETE FROM " + t + " WHERE session_id = ?" // #nosec G202 -- t is a table name read from this database's own schema and checked by validIdent; values are bound
		if tables[t] {
			q += " AND tenant_id = ?"
		}
		stmt, err := tx.PrepareContext(ctx, q)
		if err != nil {
			return rep, err
		}
		for _, sid := range sessIDs {
			var res sql.Result
			if tables[t] {
				res, err = stmt.ExecContext(ctx, sid, tenant)
			} else {
				res, err = stmt.ExecContext(ctx, sid)
			}
			if err != nil {
				_ = stmt.Close()
				return rep, fmt.Errorf("erase %s: %w", t, err)
			}
			n, _ := res.RowsAffected()
			if n > 0 {
				rep.Erased[t] += n
			}
		}
		if err := stmt.Close(); err != nil {
			return rep, err
		}
	}

	execDelete := func(table, q string, args ...any) error {
		res, err := tx.ExecContext(ctx, q, args...)
		if err != nil {
			return fmt.Errorf("erase %s: %w", table, err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			rep.Erased[table] += n
		}
		return nil
	}

	// Erase sessions and every player-keyed table (including rows with no session_id).
	steps := []struct {
		table string
		q     string
		args  []any
	}{
		{"sessions", `DELETE FROM sessions WHERE tenant_id = ? AND player_hash = ?`, []any{tenant, playerHash}},
		{"evidence", `DELETE FROM evidence WHERE tenant_id = ? AND player_hash = ?`, []any{tenant, playerHash}},
		{"gameplay_sessions", `DELETE FROM gameplay_sessions WHERE tenant_id = ? AND player_hash = ?`, []any{tenant, playerHash}},
		{"match_replay_players", `DELETE FROM match_replay_players WHERE tenant_id = ? AND player_hash = ?`, []any{tenant, playerHash}},
		{"oracle_scores", `DELETE FROM oracle_scores WHERE tenant_id = ? AND player_hash = ?`, []any{tenant, playerHash}},
		{"oracle_verdicts", `DELETE FROM oracle_verdicts WHERE tenant_id = ? AND player_hash = ?`, []any{tenant, playerHash}},
		{"oracle_cases", `DELETE FROM oracle_cases WHERE tenant_id = ? AND player_hash = ?`, []any{tenant, playerHash}},
		{"session_labels", `DELETE FROM session_labels WHERE tenant_id = ? AND player_hash = ?`, []any{tenant, playerHash}},
		{"session_drivers", `DELETE FROM session_drivers WHERE tenant_id = ? AND player_hash = ?`, []any{tenant, playerHash}},
		{"toxicity_findings", `DELETE FROM toxicity_findings WHERE tenant_id = ? AND player_hash = ?`, []any{tenant, playerHash}},
		{"player_reports", `DELETE FROM player_reports WHERE tenant_id = ? AND (reporter = ? OR reported = ?)`, []any{tenant, playerHash, playerHash}},
		{"review_assignments", `DELETE FROM review_assignments WHERE tenant_id = ? AND (reviewer = ? OR suspect = ?)`, []any{tenant, playerHash, playerHash}},
		{"review_cases", `DELETE FROM review_cases WHERE tenant_id = ? AND suspect = ?`, []any{tenant, playerHash}},
		{"review_badges", `DELETE FROM review_badges WHERE tenant_id = ? AND reviewer = ?`, []any{tenant, playerHash}},
		{"ban_proposals", `DELETE FROM ban_proposals WHERE tenant_id = ? AND player_hash = ?`, []any{tenant, playerHash}},
		{"economy_entries", `DELETE FROM economy_entries WHERE tenant_id = ? AND player_hash = ?`, []any{tenant, playerHash}},
		{"economy_flags", `DELETE FROM economy_flags WHERE tenant_id = ? AND player_hash = ?`, []any{tenant, playerHash}},
	}
	for _, st := range steps {
		if err := execDelete(st.table, st.q, st.args...); err != nil {
			return rep, err
		}
	}

	// Scrub references to this player in other players' economy ledger entries without
	// altering other players' balances.
	if res, err := tx.ExecContext(ctx, `UPDATE economy_entries SET counterparty = '' WHERE tenant_id = ? AND counterparty = ?`, tenant, playerHash); err != nil {
		return rep, fmt.Errorf("scrub economy_entries.counterparty: %w", err)
	} else if n, _ := res.RowsAffected(); n > 0 {
		rep.Scrubbed["economy_entries.counterparty"] = n
	}
	if res, err := tx.ExecContext(ctx, `UPDATE economy_entries SET dirty_from = '' WHERE tenant_id = ? AND dirty_from = ?`, tenant, playerHash); err != nil {
		return rep, fmt.Errorf("scrub economy_entries.dirty_from: %w", err)
	} else if n, _ := res.RowsAffected(); n > 0 {
		rep.Scrubbed["economy_entries.dirty_from"] = n
	}

	// Delete device keys used by this player's sessions if nothing else references them.
	if len(devIDs) > 0 {
		stmt, err := tx.PrepareContext(ctx, `DELETE FROM devices WHERE tenant_id = ? AND device_id = ?
			AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.device_id = devices.device_id)
			AND NOT EXISTS (SELECT 1 FROM attestations a WHERE a.device_id = devices.device_id)
			AND NOT EXISTS (SELECT 1 FROM bans b WHERE b.device_id = devices.device_id)`)
		if err != nil {
			return rep, err
		}
		for _, did := range devIDs {
			res, err := stmt.ExecContext(ctx, tenant, did)
			if err != nil {
				_ = stmt.Close()
				return rep, fmt.Errorf("erase devices: %w", err)
			}
			if n, _ := res.RowsAffected(); n > 0 {
				rep.Erased["devices"] += n
			}
		}
		if err := stmt.Close(); err != nil {
			return rep, err
		}
	}

	if opts.DryRun {
		// Roll back so dry-run leaves the database untouched while reporting exact counts.
		return rep, nil
	}
	if err := tx.Commit(); err != nil {
		return rep, err
	}
	return rep, nil
}

func playerSessionsAndDevices(ctx context.Context, tx *sql.Tx, tenant, playerHash string) (sessions, devices []string, err error) {
	rows, err := tx.QueryContext(ctx, `SELECT session_id, device_id FROM sessions WHERE tenant_id = ? AND player_hash = ?`, tenant, playerHash)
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

func queryMaps(ctx context.Context, tx *sql.Tx, q string, args ...any) ([]map[string]any, error) {
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	var out []map[string]any
	vals := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		row := make(map[string]any, len(cols))
		for i, c := range cols {
			v := vals[i]
			switch b := v.(type) {
			case []byte:
				// Binary blobs (public_key, ek_hash, raw bytes) are encoded as lowercase hex;
				// UTF-8 text columns stored as []byte stay plain strings.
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

package store

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// OPS-03: ExportPlayer and ErasePlayer cover every player-keyed table in one studio,
// scrub cross-player economy references, leave other players and other studios untouched,
// and keep bans, ban appeals, and the sealed dashboard audit chain intact.
func TestPlayerExportAndErase(t *testing.T) {
	ctx := context.Background()
	s, err := OpenSQLite(filepath.Join(t.TempDir(), "gateway.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SetAuditSeal(func(h string) string { return "seal:" + h })

	now := time.UnixMilli(1_790_000_000_000).UTC()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	count := func(q string, args ...any) (n int) {
		t.Helper()
		if err := s.db.QueryRowContext(ctx, q, args...).Scan(&n); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return n
	}

	// Devices: d-only (used only by alice), d-shared (alice + bob), d-banned (referenced by ban), d-other-tenant (t2).
	for _, tc := range []struct{ id, tenant string }{
		{"d-only", "t1"}, {"d-shared", "t1"}, {"d-banned", "t1"}, {"d-other-tenant", "t2"},
	} {
		if err := s.UpsertDevice(ctx, &Device{
			DeviceID: tc.id, TenantID: tc.tenant, KeyAlg: 1, PublicKey: []byte{0xaa, 0xbb}, FirstSeen: now, LastSeen: now,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Sessions for alice (one active to test the guard, two ended), bob (same tenant), and alice in t2.
	putSess := func(id, tenant, player, dev string, state SessionState) {
		t.Helper()
		if err := s.PutSession(ctx, &Session{
			SessionID: id, TenantID: tenant, PlayerHash: player, DeviceID: dev,
			State: state, Bound: true, CreatedAt: now, ExpiresAt: now.Add(time.Hour), LastHeartbeat: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.AddAttestation(ctx, &Attestation{SessionID: id, DeviceID: dev, VerifiedAt: now, CodeIntegrity: "ok"}); err != nil {
			t.Fatal(err)
		}
		if err := s.PutTelemetry(ctx, &Telemetry{SessionID: id, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	putSess("s-alice-1", "t1", "alice", "d-only", SessionClosed)
	putSess("s-alice-2", "t1", "alice", "d-shared", SessionKicked)
	putSess("s-alice-live", "t1", "alice", "d-banned", SessionActive)
	putSess("s-bob", "t1", "bob", "d-shared", SessionClosed)
	putSess("s-t2-alice", "t2", "alice", "d-other-tenant", SessionClosed)

	// Populate every player-keyed table for (t1, alice), plus rows for bob and (t2, alice).
	if err := s.AddEvidence(ctx, []Evidence{
		{TenantID: "t1", PlayerHash: "alice", SessionID: "s-alice-1", Source: "client", Rule: "r1", Summary: "s", ObservedAt: now},
		{TenantID: "t1", PlayerHash: "alice", Source: "gameplay", Rule: "r2", Summary: "s", ObservedAt: now},
		{TenantID: "t1", PlayerHash: "bob", SessionID: "s-bob", Source: "client", Rule: "r1", Summary: "s", ObservedAt: now},
		{TenantID: "t2", PlayerHash: "alice", SessionID: "s-t2-alice", Source: "client", Rule: "r1", Summary: "s", ObservedAt: now},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertGameplaySummaries(ctx, []GameplaySummary{
		{TenantID: "t1", MatchID: "m1", Slot: 1, SessionID: "s-alice-1", PlayerHash: "alice", UpdatedAt: now},
		{TenantID: "t1", MatchID: "m1", Slot: 2, SessionID: "s-bob", PlayerHash: "bob", UpdatedAt: now},
	}); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO match_replay_players (tenant_id, match_id, slot, player_hash, session_id) VALUES ('t1','m1',1,'alice','s-alice-1'), ('t1','m1',2,'bob','s-bob')`)
	exec(`INSERT INTO oracle_scores (tenant_id, session_id, player_hash, model_id, feature_version, score, band, updated_ms) VALUES ('t1','s-alice-1','alice','m',1,0.8,'review',?), ('t1','s-bob','bob','m',1,0.1,'clear',?)`, ms(now), ms(now))
	exec(`INSERT INTO oracle_verdicts (tenant_id, session_id, player_hash, case_hash, status, created_ms) VALUES ('t1','s-alice-1','alice','h1','ok',?)`, ms(now))
	exec(`INSERT INTO oracle_cases (tenant_id, session_id, player_hash, state, reason, attempts, due_ms, created_ms, updated_ms) VALUES ('t1','s-alice-1','alice','waiting','rate_limited',1,?,?,?), ('t1','s-bob','bob','done','',1,?,?,?)`, ms(now), ms(now), ms(now), ms(now), ms(now), ms(now))
	exec(`INSERT INTO session_labels (tenant_id, session_id, player_hash, label, labelled_ms) VALUES ('t1','s-alice-1','alice','confirmed_cheat',?)`, ms(now))
	exec(`INSERT INTO session_label_audit (tenant_id, session_id, action, label, at_ms) VALUES ('t1','s-alice-1','set','confirmed_cheat',?)`, ms(now))
	exec(`INSERT INTO session_drivers (tenant_id, session_id, player_hash, status, received_ms) VALUES ('t1','s-alice-1','alice','verified',?)`, ms(now))
	exec(`INSERT INTO toxicity_findings (tenant_id, player_hash, session_id, match_id, slot, kind, summary, observed_ms) VALUES ('t1','alice','s-alice-1','m1',1,'idle','idle',?)`, ms(now))
	exec(`INSERT INTO player_reports (tenant_id, reporter, reported, match_id, reason, note, created_ms) VALUES ('t1','alice','bob','m1','cheating','note1',?), ('t1','bob','alice','m2','cheating','note2',?), ('t1','bob','carol','m3','cheating','note3',?)`, ms(now), ms(now), ms(now))
	exec(`INSERT INTO review_cases (tenant_id, match_id, suspect, source, created_ms) VALUES ('t1','m1','alice','oracle',?), ('t1','m2','bob','oracle',?)`, ms(now), ms(now))
	exec(`INSERT INTO review_assignments (tenant_id, case_id, reviewer, suspect, assigned_ms, expires_ms) VALUES ('t1',1,'bob','alice',?,?), ('t1',2,'alice','bob',?,?)`, ms(now), ms(now), ms(now), ms(now))
	exec(`INSERT INTO review_badges (tenant_id, reviewer, badge, earned_ms) VALUES ('t1','alice','gold',?), ('t1','bob','gold',?)`, ms(now), ms(now))
	exec(`INSERT INTO economy_entries (tenant_id, event_id, player_hash, currency, amount, counterparty, at_ms, received_ms, dirty, dirty_from) VALUES
		('t1','e1','alice','gold',100,'bob',?,?,0,''),
		('t1','e2','bob','gold',50,'alice',?,?,50,'alice')`, ms(now), ms(now), ms(now), ms(now))
	exec(`INSERT INTO economy_flags (tenant_id, player_hash, rule, at_ms) VALUES ('t1','alice','unbacked',?), ('t1','bob','unbacked',?)`, ms(now), ms(now))
	exec(`INSERT INTO bans (tenant_id, ref, player_hash, device_id, banned_by, banned_ms, effective_ms) VALUES ('t1','REF-1','alice','d-banned','admin',?,?)`, ms(now), ms(now))
	exec(`INSERT INTO ban_proposals (tenant_id, player_hash, tier, created_ms) VALUES ('t1','alice',3,?)`, ms(now))
	exec(`INSERT INTO ban_appeals (tenant_id, ban_id, ban_ref, player_hash, statement, created_ms) VALUES ('t1',1,'REF-1','alice','please review',?)`, ms(now))

	// Write two sealed dashboard audit entries, one mentioning alice.
	if err := s.AppendAudit(ctx, &AuditEntry{TenantID: "t1", At: now, Actor: "admin@t1", Action: "ban.create", Target: "alice", Detail: "banned player alice (REF-1)"}); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendAudit(ctx, &AuditEntry{TenantID: "t1", At: now.Add(time.Second), Actor: "admin@t1", Action: "settings.save", Detail: "updated policy"}); err != nil {
		t.Fatal(err)
	}

	// 1. Export includes every populated section and encodes cleanly to JSON.
	exp, err := s.ExportPlayer(ctx, "t1", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(exp.Sessions) != 3 || len(exp.Devices) != 3 || len(exp.Evidence) != 2 ||
		len(exp.OracleCases) != 1 ||
		len(exp.PlayerReportsFiled) != 1 || len(exp.PlayerReportsReceived) != 1 ||
		len(exp.Bans) != 1 || len(exp.BanAppeals) != 1 || len(exp.DashboardAuditMentions) != 1 {
		t.Fatalf("unexpected export counts: sessions=%d devices=%d ev=%d cases=%d repF=%d repR=%d bans=%d appeals=%d audit=%d",
			len(exp.Sessions), len(exp.Devices), len(exp.Evidence), len(exp.OracleCases), len(exp.PlayerReportsFiled),
			len(exp.PlayerReportsReceived), len(exp.Bans), len(exp.BanAppeals), len(exp.DashboardAuditMentions))
	}
	if _, err := json.Marshal(exp); err != nil {
		t.Fatalf("marshal export: %v", err)
	}

	// 2. Erase refuses while an active session exists unless IncludeActive is set.
	if _, err := s.ErasePlayer(ctx, "t1", "alice", EraseOptions{}); !errors.Is(err, ErrPlayerActiveSessions) {
		t.Fatalf("expected ErrPlayerActiveSessions, got %v", err)
	}

	// End the live session so normal erase proceeds.
	exec(`UPDATE sessions SET state = 'closed' WHERE session_id = 's-alice-live'`)

	// 3. Dry-run reports exact counts and leaves everything in the DB.
	dry, err := s.ErasePlayer(ctx, "t1", "alice", EraseOptions{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if !dry.DryRun || dry.Erased["sessions"] != 3 || dry.Erased["devices"] != 1 || dry.Preserved["bans"] != 1 || dry.Preserved["ban_appeals"] != 1 || dry.Preserved["dashboard_audit"] != 1 {
		t.Fatalf("unexpected dry-run report: %+v", dry)
	}
	if n := count(`SELECT COUNT(*) FROM sessions WHERE tenant_id = 't1' AND player_hash = 'alice'`); n != 3 {
		t.Fatalf("dry-run modified sessions: %d left", n)
	}

	// 4. Actual erase removes all erasable data for (t1, alice) atomically.
	rep, err := s.ErasePlayer(ctx, "t1", "alice", EraseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.DryRun || rep.Erased["sessions"] != 3 || rep.Erased["devices"] != 1 ||
		rep.Scrubbed["economy_entries.counterparty"] != 1 || rep.Scrubbed["economy_entries.dirty_from"] != 1 ||
		rep.Preserved["bans"] != 1 || rep.Preserved["ban_appeals"] != 1 || rep.Preserved["dashboard_audit"] != 1 {
		t.Fatalf("unexpected erase report: %+v", rep)
	}

	// Verify (t1, alice) erasable rows are gone.
	for _, tc := range []struct {
		name string
		q    string
	}{
		{"sessions", `SELECT COUNT(*) FROM sessions WHERE tenant_id = 't1' AND player_hash = 'alice'`},
		{"attestations", `SELECT COUNT(*) FROM attestations WHERE session_id IN ('s-alice-1','s-alice-2','s-alice-live')`},
		{"session_telemetry", `SELECT COUNT(*) FROM session_telemetry WHERE session_id IN ('s-alice-1','s-alice-2','s-alice-live')`},
		{"evidence", `SELECT COUNT(*) FROM evidence WHERE tenant_id = 't1' AND player_hash = 'alice'`},
		{"gameplay_sessions", `SELECT COUNT(*) FROM gameplay_sessions WHERE tenant_id = 't1' AND player_hash = 'alice'`},
		{"match_replay_players", `SELECT COUNT(*) FROM match_replay_players WHERE tenant_id = 't1' AND player_hash = 'alice'`},
		{"oracle_scores", `SELECT COUNT(*) FROM oracle_scores WHERE tenant_id = 't1' AND player_hash = 'alice'`},
		{"oracle_verdicts", `SELECT COUNT(*) FROM oracle_verdicts WHERE tenant_id = 't1' AND player_hash = 'alice'`},
		{"oracle_cases", `SELECT COUNT(*) FROM oracle_cases WHERE tenant_id = 't1' AND player_hash = 'alice'`},
		{"session_labels", `SELECT COUNT(*) FROM session_labels WHERE tenant_id = 't1' AND player_hash = 'alice'`},
		{"session_drivers", `SELECT COUNT(*) FROM session_drivers WHERE tenant_id = 't1' AND player_hash = 'alice'`},
		{"toxicity_findings", `SELECT COUNT(*) FROM toxicity_findings WHERE tenant_id = 't1' AND player_hash = 'alice'`},
		{"player_reports", `SELECT COUNT(*) FROM player_reports WHERE tenant_id = 't1' AND (reporter = 'alice' OR reported = 'alice')`},
		{"review_cases", `SELECT COUNT(*) FROM review_cases WHERE tenant_id = 't1' AND suspect = 'alice'`},
		{"review_assignments", `SELECT COUNT(*) FROM review_assignments WHERE tenant_id = 't1' AND (reviewer = 'alice' OR suspect = 'alice')`},
		{"review_badges", `SELECT COUNT(*) FROM review_badges WHERE tenant_id = 't1' AND reviewer = 'alice'`},
		{"ban_proposals", `SELECT COUNT(*) FROM ban_proposals WHERE tenant_id = 't1' AND player_hash = 'alice'`},
		{"economy_entries", `SELECT COUNT(*) FROM economy_entries WHERE tenant_id = 't1' AND player_hash = 'alice'`},
		{"economy_flags", `SELECT COUNT(*) FROM economy_flags WHERE tenant_id = 't1' AND player_hash = 'alice'`},
		{"device_only", `SELECT COUNT(*) FROM devices WHERE device_id = 'd-only'`},
	} {
		if n := count(tc.q); n != 0 {
			t.Errorf("%s still has %d rows after erase", tc.name, n)
		}
	}

	// Bob's economy row stays intact, with counterparty and dirty_from scrubbed.
	var cp, df string
	var amt int64
	if err := s.db.QueryRowContext(ctx, `SELECT amount, counterparty, dirty_from FROM economy_entries WHERE tenant_id = 't1' AND event_id = 'e2'`).Scan(&amt, &cp, &df); err != nil {
		t.Fatal(err)
	}
	if amt != 50 || cp != "" || df != "" {
		t.Fatalf("bob economy row not properly scrubbed: amt=%d counterparty=%q dirty_from=%q", amt, cp, df)
	}

	// Devices still referenced by bob (d-shared) or by alice's kept ban (d-banned) stay.
	if count(`SELECT COUNT(*) FROM devices WHERE device_id IN ('d-shared','d-banned','d-other-tenant')`) != 3 {
		t.Fatal("shared, banned, or other-tenant device was unexpectedly deleted")
	}
	// Bob's rows and (t2, alice) stay completely untouched.
	if count(`SELECT COUNT(*) FROM sessions WHERE session_id IN ('s-bob','s-t2-alice')`) != 2 {
		t.Fatal("other player or other tenant sessions were affected")
	}
	if count(`SELECT COUNT(*) FROM evidence WHERE (tenant_id = 't1' AND player_hash = 'bob') OR (tenant_id = 't2' AND player_hash = 'alice')`) != 2 {
		t.Fatal("other player or other tenant evidence was affected")
	}
	if count(`SELECT COUNT(*) FROM oracle_cases WHERE tenant_id = 't1' AND player_hash = 'bob'`) != 1 {
		t.Fatal("other player oracle_cases row was affected")
	}
	if count(`SELECT COUNT(*) FROM player_reports WHERE tenant_id = 't1' AND reporter = 'bob' AND reported = 'carol'`) != 1 {
		t.Fatal("unrelated player report was affected")
	}

	// Preserved records stay and the sealed dashboard audit chain still verifies cleanly.
	if count(`SELECT COUNT(*) FROM bans WHERE tenant_id = 't1' AND player_hash = 'alice'`) != 1 {
		t.Fatal("ban record was not preserved")
	}
	if count(`SELECT COUNT(*) FROM ban_appeals WHERE tenant_id = 't1' AND player_hash = 'alice'`) != 1 {
		t.Fatal("ban appeal record was not preserved")
	}
	if count(`SELECT COUNT(*) FROM session_label_audit WHERE tenant_id = 't1' AND session_id = 's-alice-1'`) != 1 {
		t.Fatal("session_label_audit was not preserved")
	}
	check, err := s.VerifyAudit(ctx, "t1")
	if err != nil {
		t.Fatal(err)
	}
	if check.Problem != "" || check.Entries != 2 {
		t.Fatalf("audit verification failed after erase: %+v", check)
	}
}

// Every table in the schema with a player identifier column must be explicitly accounted
// for by ErasePlayer (erased, scrubbed, or preserved on purpose), so a future migration
// cannot silently leave player data behind.
func TestPlayerEraseCoversTheSchema(t *testing.T) {
	ctx := context.Background()
	s, err := OpenSQLite(filepath.Join(t.TempDir(), "gateway.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	known := map[string]string{
		"sessions":             "erased",
		"evidence":             "erased",
		"gameplay_sessions":    "erased",
		"match_replay_players": "erased",
		"oracle_scores":        "erased",
		"oracle_verdicts":      "erased",
		"oracle_cases":         "erased",
		"session_labels":       "erased",
		"session_drivers":      "erased",
		"toxicity_findings":    "erased",
		"player_reports":       "erased",
		"review_cases":         "erased",
		"review_assignments":   "erased",
		"review_badges":        "erased",
		"ban_proposals":        "erased",
		"economy_entries":      "erased+scrubbed",
		"economy_flags":        "erased",
		"bans":                 "preserved",
		"ban_appeals":          "preserved",
		"session_label_audit":  "preserved (staff reviewer name, no player_hash)",
	}

	rows, err := s.db.QueryContext(ctx, `SELECT m.name, p.name
		FROM sqlite_master m, pragma_table_info(m.name) p
		WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%' AND m.name NOT LIKE 'dashboard_%'
		AND p.name IN ('player_hash', 'reporter', 'reported', 'suspect', 'reviewer', 'counterparty', 'dirty_from')`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var table, col string
		if err := rows.Scan(&table, &col); err != nil {
			t.Fatal(err)
		}
		if _, ok := known[table]; !ok {
			t.Errorf("table %s (column %s) holds player identifiers and is not accounted for in ErasePlayer", table, col)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}

package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// OPS-03. A pruning run removes ended sessions older than the cutoff with everything
// kept per session, and holds what a ban, an open proposal or a label still needs.
func TestPruneBefore(t *testing.T) {
	ctx := context.Background()
	s, err := OpenSQLite(filepath.Join(t.TempDir(), "gateway.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.UnixMilli(1_790_000_000_000).UTC()
	old, cutoff := now.Add(-100*24*time.Hour), now.Add(-90*24*time.Hour)

	device := func(id string, seen time.Time) {
		t.Helper()
		if err := s.UpsertDevice(ctx, &Device{DeviceID: id, TenantID: "t1", KeyAlg: 1, PublicKey: []byte{1}, FirstSeen: seen, LastSeen: seen}); err != nil {
			t.Fatal(err)
		}
	}
	session := func(id, player, dev string, state SessionState, at time.Time) {
		t.Helper()
		x := &Session{SessionID: id, TenantID: "t1", PlayerHash: player, DeviceID: dev, State: state, CreatedAt: at, ExpiresAt: at.Add(time.Hour), LastHeartbeat: at.Add(time.Minute)}
		if err := s.PutSession(ctx, x); err != nil {
			t.Fatal(err)
		}
		if err := s.AddAttestation(ctx, &Attestation{SessionID: id, DeviceID: dev, VerifiedAt: at, CodeIntegrity: "ok"}); err != nil {
			t.Fatal(err)
		}
		if err := s.PutTelemetry(ctx, &Telemetry{SessionID: id, UpdatedAt: at}); err != nil {
			t.Fatal(err)
		}
		if err := s.AddEvidence(ctx, []Evidence{{TenantID: "t1", PlayerHash: player, SessionID: id, Source: "client", Rule: "r", Summary: "s", ObservedAt: at}}); err != nil {
			t.Fatal(err)
		}
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	count := func(q string, args ...any) (n int) {
		t.Helper()
		if err := s.db.QueryRowContext(ctx, q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	for _, d := range []string{"d-gone", "d-banned", "d-live", "d-shared", "d-unused-old", "d-unused-new"} {
		device(d, old)
	}
	device("d-unused-new", now)
	session("gone-1", "p-gone", "d-gone", SessionClosed, old)
	session("gone-2", "p-gone", "d-gone", SessionKicked, old)
	session("shared-old", "p-shared", "d-shared", SessionClosed, old)
	session("shared-new", "p-shared", "d-shared", SessionClosed, now)
	session("still-active", "p-active", "d-live", SessionActive, old)
	session("banned", "p-banned", "d-banned", SessionKicked, old)
	session("expired-ban", "p-expired", "d-gone", SessionKicked, old)
	session("lifted-ban", "p-lifted", "d-gone", SessionKicked, old)
	session("proposed", "p-proposed", "d-gone", SessionKicked, old)
	session("labelled", "p-labelled", "d-gone", SessionClosed, old)
	session("recent", "p-gone", "d-live", SessionClosed, now)
	ban := func(player, dev string, lifted, expires time.Time) {
		var l, e int64
		if !lifted.IsZero() {
			l = ms(lifted)
		}
		if !expires.IsZero() {
			e = ms(expires)
		}
		exec(`INSERT INTO bans (tenant_id, ref, player_hash, device_id, banned_by, banned_ms, effective_ms, lifted_ms, expires_ms) VALUES ('t1', ?, ?, ?, 'automatic', ?, ?, ?, ?)`,
			"ref-"+player, player, dev, ms(old), ms(old), l, e)
	}
	ban("p-banned", "d-banned", time.Time{}, time.Time{})
	ban("p-expired", "", time.Time{}, old.Add(24*time.Hour)) // ended before the cutoff
	ban("p-lifted", "", old.Add(time.Hour), time.Time{})
	exec(`INSERT INTO ban_proposals (tenant_id, player_hash, tier, created_ms) VALUES ('t1', 'p-proposed', 3, ?)`, ms(old))
	exec(`INSERT INTO session_labels (tenant_id, session_id, player_hash, label, labelled_ms) VALUES ('t1', 'labelled', 'p-labelled', 'cleared', ?)`, ms(old))
	exec(`INSERT INTO oracle_scores (tenant_id, session_id, player_hash, model_id, feature_version, score, band, updated_ms) VALUES ('t1', 'gone-1', 'p-gone', 'm', 1, 0.5, 'clear', ?)`, ms(old))
	// Evidence that names no session on record: of a player with nothing held, of a
	// banned player, and a fresh one.
	if err := s.AddEvidence(ctx, []Evidence{
		{TenantID: "t1", PlayerHash: "p-nobody", Source: "gameplay", Rule: "r", Summary: "s", ObservedAt: old},
		{TenantID: "t1", PlayerHash: "p-banned", Source: "gameplay", Rule: "r", Summary: "s", ObservedAt: old},
		{TenantID: "t1", PlayerHash: "p-nobody", Source: "gameplay", Rule: "r", Summary: "s", ObservedAt: now},
	}); err != nil {
		t.Fatal(err)
	}

	// A batch smaller than the work, so the loop runs more than once.
	rep, err := s.PruneBefore(ctx, cutoff, 2)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Sessions != 5 {
		t.Errorf("removed %d sessions, want 5 (gone-1, gone-2, shared-old, expired-ban, lifted-ban): %v", rep.Sessions, rep.Tables())
	}
	for _, id := range []string{"gone-1", "gone-2", "shared-old", "expired-ban", "lifted-ban"} {
		if n := count(`SELECT (SELECT COUNT(*) FROM sessions WHERE session_id = ?1) + (SELECT COUNT(*) FROM attestations WHERE session_id = ?1) +
			(SELECT COUNT(*) FROM session_telemetry WHERE session_id = ?1) + (SELECT COUNT(*) FROM evidence WHERE session_id = ?1) + (SELECT COUNT(*) FROM oracle_scores WHERE session_id = ?1)`, id); n != 0 {
			t.Errorf("%s: %d rows left", id, n)
		}
	}
	for _, id := range []string{"still-active", "banned", "proposed", "labelled", "recent", "shared-new"} {
		if n := count(`SELECT (SELECT COUNT(*) FROM sessions WHERE session_id = ?1) + (SELECT COUNT(*) FROM attestations WHERE session_id = ?1) +
			(SELECT COUNT(*) FROM session_telemetry WHERE session_id = ?1) + (SELECT COUNT(*) FROM evidence WHERE session_id = ?1)`, id); n != 4 {
			t.Errorf("%s: %d of its 4 rows are left", id, n)
		}
	}
	if rep.Held != 3 {
		t.Errorf("Held = %d, want 3 (banned, proposed, labelled)", rep.Held)
	}
	if rep.Evidence != 1 || count(`SELECT COUNT(*) FROM evidence WHERE session_id = ''`) != 2 {
		t.Errorf("evidence without a session: removed %d, %d left; want 1 and 2", rep.Evidence, count(`SELECT COUNT(*) FROM evidence WHERE session_id = ''`))
	}
	// d-unused-old is the only key that nothing names any more; d-gone still has held sessions.
	if rep.Devices != 1 || count(`SELECT COUNT(*) FROM devices WHERE device_id = 'd-unused-old'`) != 0 || count(`SELECT COUNT(*) FROM devices`) != 5 {
		t.Errorf("devices: removed %d, %d left", rep.Devices, count(`SELECT COUNT(*) FROM devices`))
	}
	if got := count(`SELECT COUNT(*) FROM bans`) + count(`SELECT COUNT(*) FROM ban_proposals`) + count(`SELECT COUNT(*) FROM session_labels`); got != 5 {
		t.Errorf("bans, proposals and labels: %d rows left, want all 5", got)
	}
	if rep.Rows["attestations"] != 5 || rep.Rows["session_telemetry"] != 5 || rep.Rows["evidence"] != 6 || rep.Rows["oracle_scores"] != 1 || rep.Total() != 5+5+5+6+1+1 {
		t.Errorf("report: %v (total %d)", rep.Tables(), rep.Total())
	}

	// Nothing more to do the second time, and a cancelled run stops.
	again, err := s.PruneBefore(ctx, cutoff, 2)
	if err != nil || again.Total() != 0 || again.Held != 3 {
		t.Errorf("second run: %v held %d, %v", again.Tables(), again.Held, err)
	}
	// When the ban is lifted its sessions go with the next run.
	exec(`UPDATE bans SET lifted_ms = ? WHERE player_hash = 'p-banned'`, ms(now))
	if rep, err := s.PruneBefore(ctx, cutoff, 100); err != nil || rep.Sessions != 1 || rep.Evidence != 1 || rep.Devices != 1 {
		t.Errorf("after the ban was lifted: %v, %v", rep.Tables(), err)
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.PruneBefore(stopped, now.Add(time.Hour), 1); err == nil {
		t.Error("a cancelled run reported no error")
	}
}

// Every table that names a session is either pruned with it or kept on purpose: a table
// a later migration adds is pruned unless it is put on the list.
func TestPruneCoversTheSchema(t *testing.T) {
	s, err := OpenSQLite(filepath.Join(t.TempDir(), "gateway.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tables, err := s.sessionTables(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"attestations", "evidence", "session_telemetry", "session_drivers", "oracle_scores", "oracle_verdicts"} {
		if _, ok := tables[want]; !ok {
			t.Errorf("%s is not pruned with its session", want)
		}
	}
	for name := range tables {
		if pruneKeep[name] || len(name) > 10 && name[:10] == "dashboard_" {
			t.Errorf("%s must not be pruned", name)
		}
	}
	if tables["attestations"] || !tables["oracle_scores"] {
		t.Errorf("tenant columns: %v", tables)
	}
}

// OPS-01. A backup taken while the store is open is a database of its own with the same
// rows, and an existing file is not overwritten.
func TestBackupTo(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, err := OpenSQLite(filepath.Join(dir, "gateway.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.UnixMilli(1_790_000_000_000).UTC()
	if err := s.UpsertDevice(ctx, &Device{DeviceID: "d1", TenantID: "t1", KeyAlg: 1, PublicKey: []byte{1}, FirstSeen: now, LastSeen: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutSession(ctx, &Session{SessionID: "s1", TenantID: "t1", PlayerHash: "p", DeviceID: "d1", State: SessionActive, CreatedAt: now, ExpiresAt: now, LastHeartbeat: now}); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "backup.db")
	if err := s.BackupTo(ctx, out); err != nil {
		t.Fatal(err)
	}
	if err := s.BackupTo(ctx, out); err == nil {
		t.Error("a second backup overwrote the first")
	}
	if err := s.BackupTo(ctx, " "); err == nil {
		t.Error("a backup without a path was accepted")
	}
	// Written after the backup: not in it.
	if err := s.PutSession(ctx, &Session{SessionID: "s2", TenantID: "t1", PlayerHash: "p", DeviceID: "d1", State: SessionActive, CreatedAt: now, ExpiresAt: now, LastHeartbeat: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(out + "-wal"); err == nil {
		t.Error("the backup has a write-ahead log of its own")
	}
	b, err := OpenSQLite(out)
	if err != nil {
		t.Fatalf("the backup does not open: %v", err)
	}
	defer b.Close()
	got, err := b.ActiveSessions(ctx)
	if err != nil || len(got) != 1 || got[0].SessionID != "s1" {
		t.Fatalf("sessions in the backup: %+v, %v", got, err)
	}
}

// Default-on hygiene: ended sessions that never sent a heartbeat or produced evidence,
// their orphaned device keys, and expired spent_tickets are removed without touching any
// session that ever sent telemetry/evidence or is held by a ban, proposal or label.
func TestPruneEmptySessions(t *testing.T) {
	ctx := context.Background()
	s, err := OpenSQLite(filepath.Join(t.TempDir(), "gateway.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.UnixMilli(1_790_000_000_000).UTC()
	old, cutoff := now.Add(-48*time.Hour), now.Add(-24*time.Hour)

	for _, d := range []string{"d-empty", "d-hb", "d-ev", "d-held", "d-active", "d-recent"} {
		if err := s.UpsertDevice(ctx, &Device{DeviceID: d, TenantID: "t1", KeyAlg: 1, PublicKey: []byte{1}, FirstSeen: old, LastSeen: old}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.UpsertDevice(ctx, &Device{DeviceID: "d-recent", TenantID: "t1", KeyAlg: 1, PublicKey: []byte{1}, FirstSeen: now, LastSeen: now}); err != nil {
		t.Fatal(err)
	}
	put := func(id, player, dev string, state SessionState, at time.Time) {
		t.Helper()
		if err := s.PutSession(ctx, &Session{SessionID: id, TenantID: "t1", PlayerHash: player, DeviceID: dev, State: state, CreatedAt: at, ExpiresAt: at.Add(time.Hour), LastHeartbeat: at}); err != nil {
			t.Fatal(err)
		}
		if err := s.AddAttestation(ctx, &Attestation{SessionID: id, DeviceID: dev, VerifiedAt: at, CodeIntegrity: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	put("s-empty", "p-empty", "d-empty", SessionKicked, old)
	put("s-hb", "p-hb", "d-hb", SessionClosed, old)
	if err := s.PutTelemetry(ctx, &Telemetry{SessionID: "s-hb", UpdatedAt: old}); err != nil {
		t.Fatal(err)
	}
	put("s-ev", "p-ev", "d-ev", SessionClosed, old)
	if err := s.AddEvidence(ctx, []Evidence{{TenantID: "t1", PlayerHash: "p-ev", SessionID: "s-ev", Source: "client", Rule: "r", Summary: "s", ObservedAt: old}}); err != nil {
		t.Fatal(err)
	}
	put("s-held", "p-held", "d-held", SessionKicked, old)
	if _, err := s.db.ExecContext(ctx, `INSERT INTO session_labels (tenant_id, session_id, player_hash, label, labelled_ms) VALUES ('t1', 's-held', 'p-held', 'cleared', ?)`, ms(old)); err != nil {
		t.Fatal(err)
	}
	put("s-active", "p-active", "d-active", SessionActive, old)
	put("s-recent", "p-recent", "d-recent", SessionClosed, now)

	// One expired spent ticket and one still valid.
	if _, err := s.db.ExecContext(ctx, `INSERT INTO spent_tickets (tenant_id, nonce, expires_ms) VALUES ('t1', 'old-nonce', ?), ('t1', 'new-nonce', ?)`, ms(old), ms(now.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}

	rep, err := s.PruneEmptySessions(ctx, cutoff, 10)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Sessions != 1 || rep.Devices != 1 || rep.Rows["attestations"] != 1 || rep.Rows["spent_tickets"] != 1 {
		t.Fatalf("unexpected empty-session prune report: %+v (%v)", rep, rep.Tables())
	}
	var left int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions`).Scan(&left); err != nil || left != 5 {
		t.Fatalf("sessions left = %d (err %v), want 5", left, err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM spent_tickets`).Scan(&left); err != nil || left != 1 {
		t.Fatalf("spent_tickets left = %d (err %v), want 1", left, err)
	}
	// Running again is a no-op.
	again, err := s.PruneEmptySessions(ctx, cutoff, 10)
	if err != nil || again.Total() != 0 {
		t.Fatalf("second empty-session run: %v, %v", again.Tables(), err)
	}
}

// PruneBefore also cleans up unlinked gameplay_sessions, finished old matches, and expired
// spent_tickets so per-match tables do not grow without bound.
func TestPruneBeforeMatchesAndTickets(t *testing.T) {
	ctx := context.Background()
	s, err := OpenSQLite(filepath.Join(t.TempDir(), "gateway.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.UnixMilli(1_790_000_000_000).UTC()
	old, cutoff := now.Add(-100*24*time.Hour), now.Add(-90*24*time.Hour)

	if _, err := s.AdvanceMatch(ctx, "t1", "m-old", 1, old, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AdvanceMatch(ctx, "t1", "m-new", 1, now, true); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertGameplaySummaries(ctx, []GameplaySummary{
		{TenantID: "t1", MatchID: "m-old", Slot: 1, PlayerHash: "bot:1", UpdatedAt: old},
		{TenantID: "t1", MatchID: "m-new", Slot: 1, PlayerHash: "bot:1", UpdatedAt: now},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO spent_tickets (tenant_id, nonce, expires_ms) VALUES ('t1', 'n-old', ?), ('t1', 'n-new', ?)`, ms(old), ms(now)); err != nil {
		t.Fatal(err)
	}
	rep, err := s.PruneBefore(ctx, cutoff, 10)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Rows["gameplay_sessions"] != 1 || rep.Rows["matches"] != 1 || rep.Rows["spent_tickets"] != 1 {
		t.Fatalf("expected 1 each of gameplay_sessions/matches/spent_tickets pruned, got %v", rep.Tables())
	}
}

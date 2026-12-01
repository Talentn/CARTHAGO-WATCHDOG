package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"carthago/backend/internal/store"
	"carthago/backend/internal/store/pgtest"
)

func TestPlayerCLICommands(t *testing.T) {
	ctx := context.Background()
	dsn := pgtest.Schema(t)
	dir := t.TempDir()
	st, err := store.OpenPostgres(ctx, dsn, store.WithKeyDir(dir))
	if err != nil {
		t.Fatal(err)
	}
	now := time.UnixMilli(1_790_000_000_000).UTC()
	if err := st.UpsertDevice(ctx, &store.Device{DeviceID: "d1", TenantID: "t1", KeyAlg: 1, PublicKey: []byte{1, 2}, FirstSeen: now, LastSeen: now}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutSession(ctx, &store.Session{SessionID: "s1", TenantID: "t1", PlayerHash: "p1", DeviceID: "d1", State: store.SessionClosed, Bound: true, CreatedAt: now, ExpiresAt: now, LastHeartbeat: now}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddEvidence(ctx, []store.Evidence{{TenantID: "t1", PlayerHash: "p1", SessionID: "s1", Source: "client", Rule: "r1", Summary: "s", ObservedAt: now}}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddBan(ctx, &store.Ban{TenantID: "t1", Ref: "B-1", PlayerHash: "p1", DeviceID: "", BannedBy: "admin", BannedAt: now, EffectiveAt: now}); err != nil {
		t.Fatal(err)
	}
	seal := func(h string) string { return "seal:" + h }
	st.SetAuditSeal(seal)
	if err := st.AppendAudit(ctx, &store.AuditEntry{TenantID: "t1", At: now, Actor: "admin@t1", Action: "ban.create", Target: "p1", Detail: "banned p1 (B-1)"}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// Export to stdout.
	var out, errBuf bytes.Buffer
	if code := playerCommand([]string{"export", "-data", dir, "-database-url", dsn, "-tenant", "t1", "-player", "p1"}, &out, &errBuf); code != 0 {
		t.Fatalf("export stdout failed (%d): %s", code, errBuf.String())
	}
	var exp store.PlayerExport
	if err := json.Unmarshal(out.Bytes(), &exp); err != nil {
		t.Fatalf("export JSON invalid: %v\n%s", err, out.String())
	}
	if len(exp.Sessions) != 1 || len(exp.Evidence) != 1 || len(exp.Bans) != 1 || len(exp.DashboardAuditMentions) != 1 {
		t.Fatalf("unexpected export contents: %+v", exp)
	}

	// Export to file (mode 0600, refuses overwrite).
	outFile := filepath.Join(dir, "p1.json")
	out.Reset()
	errBuf.Reset()
	if code := playerCommand([]string{"export", "-data", dir, "-database-url", dsn, "-tenant", "t1", "-player", "p1", "-out", outFile}, &out, &errBuf); code != 0 {
		t.Fatalf("export file failed (%d): %s", code, errBuf.String())
	}
	fi, err := os.Stat(outFile)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("export file permissions = %o, want 0600", fi.Mode().Perm())
	}
	if code := playerCommand([]string{"export", "-data", dir, "-database-url", dsn, "-tenant", "t1", "-player", "p1", "-out", outFile}, &out, &errBuf); code == 0 {
		t.Fatal("export overwrote existing file")
	}

	// Erase without -yes is refused.
	out.Reset()
	errBuf.Reset()
	if code := playerCommand([]string{"erase", "-data", dir, "-database-url", dsn, "-tenant", "t1", "-player", "p1"}, &out, &errBuf); code != 2 {
		t.Fatalf("erase without -yes returned %d, want 2", code)
	}

	// Erase -dry-run reports counts and keeps rows.
	out.Reset()
	errBuf.Reset()
	if code := playerCommand([]string{"erase", "-data", dir, "-database-url", dsn, "-tenant", "t1", "-player", "p1", "-dry-run"}, &out, &errBuf); code != 0 {
		t.Fatalf("erase dry-run failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "would erase") || !strings.Contains(out.String(), "bans=1") {
		t.Fatalf("unexpected dry-run output: %s", out.String())
	}

	// Erase -yes performs erasure while preserving ban & audit chain.
	out.Reset()
	errBuf.Reset()
	if code := playerCommand([]string{"erase", "-data", dir, "-database-url", dsn, "-tenant", "t1", "-player", "p1", "-yes"}, &out, &errBuf); code != 0 {
		t.Fatalf("erase -yes failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "erased") || !strings.Contains(out.String(), "sessions=1") || !strings.Contains(out.String(), "bans=1") {
		t.Fatalf("unexpected erase output: %s", out.String())
	}

	// Re-open DB and verify audit chain is still intact and erasable rows are gone.
	st2, err := store.OpenPostgres(ctx, dsn, store.WithKeyDir(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	st2.SetAuditSeal(seal)
	check, err := st2.VerifyAudit(ctx, "t1")
	if err != nil || check.Problem != "" || check.Entries != 1 {
		t.Fatalf("audit verify after erase: %+v err=%v", check, err)
	}
	exp2, err := st2.ExportPlayer(ctx, "t1", "p1")
	if err != nil {
		t.Fatal(err)
	}
	if len(exp2.Sessions) != 0 || len(exp2.Evidence) != 0 || len(exp2.Devices) != 0 || len(exp2.Bans) != 1 {
		t.Fatalf("unexpected post-erase export: sessions=%d ev=%d devices=%d bans=%d",
			len(exp2.Sessions), len(exp2.Evidence), len(exp2.Devices), len(exp2.Bans))
	}
}

package main

import (
	"bytes"
	"context"
	"flag"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"carthago/backend/internal/dashboard"
	"carthago/backend/internal/store"
	"carthago/backend/internal/store/pgtest"
)

func dashAudit(args ...string) (code int, out, errOut string) {
	var o, e bytes.Buffer
	code = dashboardAuditCommand(args, &o, &e)
	return code, o.String(), e.String()
}

// The command line checks the audit log against the seals and the journal, and says when
// either is not there to check.
func TestDashboardAuditCommand(t *testing.T) {
	dsn := pgtest.Schema(t)
	dir := filepath.Join(t.TempDir(), "gateway-data")
	t.Setenv(store.EnvDatabaseURL, "")
	if code, _, errOut := dashAudit("verify", "-data", dir, "-tenant", "demo"); code != 1 || !strings.Contains(errOut, "PostgreSQL connection URL required") {
		t.Fatalf("verify without a database URL: %d %q", code, errOut)
	}
	if _, err := os.Stat(dir); err == nil {
		t.Fatal("the command created the directory")
	}
	if code, _, _ := dashAudit(); code != 2 {
		t.Fatalf("no arguments: %d", code)
	}
	if code, _, _ := dashAudit("erase", "-data", dir); code != 2 {
		t.Fatalf("unknown command: %d", code)
	}
	key, err := loadOrCreateDashboardKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	st, err := store.OpenPostgres(ctx, dsn, store.WithKeyDir(dir))
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"login.ok", "user.invite", "ban.lift"} {
		if err := st.AppendAudit(ctx, &store.AuditEntry{TenantID: "demo", At: time.Now(), Actor: "ala", IP: "127.0.0.1", Action: action, Target: "sam"}); err != nil {
			t.Fatal(err)
		}
	}
	rows, _ := st.AuditAfter(ctx, "demo", 0, 10)
	st.Close()
	if len(rows) != 3 || rows[0].Seal != store.AuditSealFromKey(key)(rows[0].Hash) {
		t.Fatalf("entries written beside the key are sealed with it: %+v", rows)
	}
	if code, _, errOut := dashAudit("verify", "-data", dir, "-database-url", dsn); code != 1 || !strings.Contains(errOut, "-tenant is required") {
		t.Fatalf("verify without a tenant: %d %q", code, errOut)
	}
	code, out, errOut := dashAudit("verify", "-data", dir, "-database-url", dsn, "-tenant", "demo")
	if code != 0 || !strings.Contains(out, "OK: 3 entries checked") || !strings.Contains(out, "carries this gateway's seal") || !strings.Contains(out, "No audit journal was compared") {
		t.Fatalf("verify: %d %q %q", code, out, errOut)
	}

	// With the journal the running gateway writes (here: the dashboard package's own
	// writer, through a dashboard on the same database).
	journal := filepath.Join(dir, auditJournalDir)
	rep, err := dashboard.CheckAudit(ctx, mustOpen(t, dsn, dir), store.AuditSealFromKey(key), journal, "demo", time.Now())
	if err != nil || !rep.OK() || rep.Uncopied != 3 {
		t.Fatalf("check with an empty journal: %+v %v", rep, err)
	}

	// An entry is rewritten in PostgreSQL: the command fails and names it.
	raw := mustOpen(t, dsn, dir)
	if _, err := raw.Pool().Exec(ctx, `DROP TRIGGER dashboard_audit_no_update ON dashboard_audit`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Pool().Exec(ctx, `UPDATE dashboard_audit SET seal = '' WHERE id = $1`, rows[1].ID); err != nil {
		t.Fatal(err)
	}
	code, out, _ = dashAudit("verify", "-data", dir, "-database-url", dsn, "-tenant", "demo", "-journal", "off")
	if code != 1 || !strings.Contains(out, "FAILED: Entry #2 does not carry this gateway's seal") {
		t.Fatalf("verify after stripping a seal: %d %q", code, out)
	}

	// verify-export.
	if code, _, errOut := dashAudit("verify-export", "-data", dir); code != 1 || !strings.Contains(errOut, "-file is required") {
		t.Fatalf("verify-export without a file: %d %q", code, errOut)
	}
	file := filepath.Join(t.TempDir(), "export.jsonl")
	if err := os.WriteFile(file, []byte(`{"id":1,"tenant":"demo"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := dashAudit("verify-export", "-data", dir, "-file", file); code != 1 || !strings.Contains(out, "FAILED") {
		t.Fatalf("verify-export of a made-up file: %d %q", code, out)
	}
}

func mustOpen(t *testing.T, dsn, dir string) *store.Postgres {
	t.Helper()
	st, err := store.OpenPostgres(context.Background(), dsn, store.WithKeyDir(dir))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// The new sign-in flags reach the dashboard, and the journal goes to the data directory
// unless told otherwise.
func TestDashboardHardeningFlags(t *testing.T) {
	saved := *dashAuth
	defer func() { *dashAuth = saved }()
	fs := flag.NewFlagSet("gateway", flag.ContinueOnError)
	o := dashAuthFlagSet(fs)
	if err := fs.Parse(nil); err != nil {
		t.Fatal(err)
	}
	if o.reauthWindow != 15*time.Minute || o.maxSessions != 5 || o.auditRetention != 0 || o.auditJournal != "" {
		t.Fatalf("defaults: %+v", o)
	}
	o.dataDir = "data"
	if got := o.journalDir(); got != filepath.Join("data", "audit-journal") {
		t.Errorf("journal directory by default: %q", got)
	}
	o.memory = true
	if got := o.journalDir(); got != "" {
		t.Errorf("journal directory with the in-memory store: %q", got)
	}
	o.memory = false
	if err := fs.Parse([]string{"-dashboard-audit-journal", "off", "-dashboard-reauth-window", "5m", "-dashboard-max-sessions", "2", "-dashboard-audit-retention", "720h"}); err != nil {
		t.Fatal(err)
	}
	if o.journalDir() != "" || o.reauthWindow != 5*time.Minute || o.maxSessions != 2 || o.auditRetention != 720*time.Hour {
		t.Fatalf("flags: %+v", o)
	}
	if err := fs.Parse([]string{"-dashboard-audit-journal", "/var/log/carthago-audit"}); err != nil || o.journalDir() != "/var/log/carthago-audit" {
		t.Fatalf("journal elsewhere: %q %v", o.journalDir(), err)
	}
}

// A dashboard reachable from other machines does not start without the name it is opened
// under.
func TestDashboardOffLoopbackNeedsAHost(t *testing.T) {
	o := &dashAuthOptions{memory: true}
	open := func(listen, hosts string) error {
		d, err := dashboard.New(dashboard.Config{SecureCookie: true, AllowedHosts: dashboardHosts(listen, hosts)}, store.NewMemory(), slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatal(err)
		}
		return o.configure(d, listen)
	}
	err := open("0.0.0.0:8751", "")
	if err == nil || !strings.Contains(err.Error(), "-dashboard-host") {
		t.Fatalf("off loopback without -dashboard-host: %v", err)
	}
	if err := open("0.0.0.0:8751", "watchdog.studio.example"); err != nil {
		t.Fatalf("off loopback with -dashboard-host: %v", err)
	}
	if err := open("127.0.0.1:8751", ""); err != nil {
		t.Fatalf("on loopback: %v", err)
	}
}

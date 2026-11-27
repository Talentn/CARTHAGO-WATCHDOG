package dashboard

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"carthago/backend/internal/store"
)

var auditKey = []byte(strings.Repeat("k", 32))

// journalFixture is a dashboard on SQLite with a dashboard key and an audit journal, as
// the gateway runs it.
func journalFixture(t *testing.T, c AuthConfig) (f *fixture, st *store.SQLite, dbPath, journalDir string) {
	t.Helper()
	dir := t.TempDir()
	dbPath, journalDir = filepath.Join(dir, "gateway.db"), filepath.Join(dir, "audit-journal")
	st, err := store.OpenSQLite(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	f = newFixtureOn(t, st)
	c.Loopback, c.SecretKey, c.AuditJournalDir = true, auditKey, journalDir
	if err := f.srv.ConfigureAuth(c); err != nil {
		t.Fatal(err)
	}
	f.h = f.srv.Handler()
	return f, st, dbPath, journalDir
}

func journalLines(t *testing.T, dir, tenant string) []journalLine {
	t.Helper()
	var out []journalLine
	j := newAuditJournal(dir, nil)
	if err := j.scan(func(l *journalLine) error {
		if l.Tenant == tenant {
			out = append(out, *l)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func rawDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

var checkResultRE = regexp.MustCompile(`<p class="(alert|notice)">([^<]+)</p>`)

// check runs "check the log" on the audit page and returns whether it passed and what
// the page said.
func (f *fixture) check(t *testing.T, admin string) (bool, string) {
	t.Helper()
	c := f.signIn(t, "demo", admin, goodPW)
	w := f.get(c, "/audit?check=1")
	m := checkResultRE.FindStringSubmatch(w.Body.String())
	if w.Code != 200 || m == nil {
		t.Fatalf("audit check: %d %s", w.Code, w.Body.String())
	}
	return m[1] == "notice", m[2]
}

// Every entry is also written outside the database, sealed, and the check compares the
// two. What someone with the database file can do is found: rewriting an entry and
// recomputing the chain, and removing entries from the end.
func TestAuditJournal(t *testing.T) {
	f, st, dbPath, dir := journalFixture(t, AuthConfig{})
	ctx := context.Background()
	f.addUser(t, "demo", "ala", store.RoleAdmin, goodPW)
	f.addUser(t, "rival", "rex", store.RoleAdmin, goodPW)
	c := f.signIn(t, "demo", "ala", goodPW)
	f.signIn(t, "rival", "rex", goodPW)
	f.post(c, "/users/invite", "name", "sam", "role", "reviewer")
	f.tryLogin(t, "demo", "ala", "wrong")

	log := f.auditLog(t, "demo")
	lines := journalLines(t, dir, "demo")
	if len(lines) != len(log) || len(lines) < 3 {
		t.Fatalf("journal has %d entries of demo, the database %d", len(lines), len(log))
	}
	seal := store.AuditSealFromKey(auditKey)
	for i, l := range lines {
		e := log[len(log)-1-i]
		if l.ID != e.ID || l.Hash != e.Hash || l.Action != e.Action || l.Actor != e.Actor || l.Detail != e.Detail || l.AtMS != e.At.UnixMilli() || l.Seal != seal(l.Hash) || l.Seal == "" {
			t.Fatalf("journal line %d: %+v, database: %+v", i, l, e)
		}
	}
	if rival := journalLines(t, dir, "rival"); len(rival) != 1 || rival[0].Actor != "rex" {
		t.Fatalf("journal of the other studio: %+v", rival)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*"))
	if len(files) != 1 || filepath.Base(files[0]) != "audit-"+f.now.Format("2006-01")+".jsonl" {
		t.Fatalf("journal files: %v", files)
	}
	if info, _ := os.Stat(files[0]); info.Mode().Perm() != 0o600 {
		t.Errorf("journal file mode: %v", info.Mode().Perm())
	}
	if info, _ := os.Stat(dir); info.Mode().Perm() != 0o700 {
		t.Errorf("journal directory mode: %v", info.Mode().Perm())
	}
	raw, _ := os.ReadFile(files[0])
	for _, secret := range []string{goodPW, c.Value, string(auditKey)} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatal("the journal holds a password, a cookie or the key")
		}
	}
	ok, msg := f.check(t, "ala")
	if !ok || !strings.Contains(msg, "carries this gateway&#39;s seal") || !strings.Contains(msg, "match the journal kept outside the database") {
		t.Fatalf("check of an untouched log: %s", msg)
	}
	if body := f.get(c, "/audit").Body.String(); !strings.Contains(body, "A copy of every entry is kept in the audit journal") {
		t.Error("the audit page does not mention the journal")
	}

	// An entry written by another program on the same database (the gateway's command
	// line) reaches the journal with the next entry the dashboard writes.
	cli, err := store.OpenSQLite(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	cli.SetAuditSeal(seal)
	if err := (Bootstrap{Store: cli, Now: func() time.Time { return f.now }}).ResetTwoFactor(ctx, "demo", "ala"); err != nil {
		t.Fatal(err)
	}
	cli.Close()
	if ok, msg := f.check(t, "ala"); !ok {
		t.Fatalf("check after a command-line entry: %s", msg)
	}
	found := false
	for _, l := range journalLines(t, dir, "demo") {
		found = found || l.Action == "totp.reset" && l.Actor == bootstrapActor
	}
	if !found {
		t.Fatal("the command line's entry did not reach the journal")
	}

	// 1. The end of the log is removed (or the database replaced by an older copy). The
	// chain and the seals of what is left are whole; the journal knows better.
	db := rawDB(t, dbPath)
	var last int64
	if err := db.QueryRow(`SELECT MAX(id) FROM dashboard_audit WHERE tenant_id = 'demo'`).Scan(&last); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DROP TRIGGER dashboard_audit_no_delete`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM dashboard_audit WHERE id = ?`, last); err != nil {
		t.Fatal(err)
	}
	if c, _ := st.VerifyAudit(ctx, "demo"); c.Problem != "" {
		t.Fatalf("the database alone should not see a missing tail: %+v", c)
	}
	rep, err := checkAuditLog(ctx, st, f.srv.journal, true, true, "demo", f.now)
	if err != nil || rep.Problem != auditJournalMissing || rep.BrokenID != last || !strings.Contains(rep.Fault(), fmt.Sprintf("Entry #%d is in the audit journal but not in the database", last)) {
		t.Fatalf("missing tail: %+v %v", rep, err)
	}
	// The read-only check the command line runs sees the same.
	if rep, err := CheckAudit(ctx, st, seal, dir, "demo", f.now); err != nil || rep.Problem != auditJournalMissing {
		t.Fatalf("read-only check: %+v %v", rep, err)
	}
	if ok, msg := f.check(t, "ala"); ok {
		t.Fatalf("the page passed a log with entries removed: %s", msg)
	}
}

// Rewriting an entry needs the seal, which needs the key file; recomputing the chain is
// not enough. And the journal's own lines are checked too.
func TestAuditTamperingIsFound(t *testing.T) {
	f, st, dbPath, dir := journalFixture(t, AuthConfig{})
	ctx := context.Background()
	f.addUser(t, "demo", "ala", store.RoleAdmin, goodPW)
	c := f.signIn(t, "demo", "ala", goodPW)
	f.post(c, "/users/invite", "name", "sam", "role", "reviewer")
	f.post(c, "/users/invite", "name", "kim", "role", "reviewer")
	if ok, msg := f.check(t, "ala"); !ok {
		t.Fatalf("before: %s", msg)
	}
	db := rawDB(t, dbPath)
	rows, err := st.AuditAfter(ctx, "demo", 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	target := rows[1]
	if target.Action != "user.invite" {
		t.Fatalf("the test's own setup: %+v", target)
	}
	if _, err := db.Exec(`DROP TRIGGER dashboard_audit_no_update`); err != nil {
		t.Fatal(err)
	}
	// The intruder edits the entry and rebuilds every hash after it, using this very
	// code. They have no key, so the seals stay as they were.
	scratch := store.NewMemory()
	for i := range rows {
		e := rows[i]
		if e.ID == target.ID {
			e.Detail = "nothing to see"
		}
		e.ID = 0
		if err := scratch.AppendAudit(ctx, &e); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`UPDATE dashboard_audit SET detail = ?, prev_hash = ?, hash = ? WHERE id = ?`, e.Detail, e.PrevHash, e.Hash, rows[i].ID); err != nil {
			t.Fatal(err)
		}
	}
	st.SetAuditSeal(nil)
	if c, _ := st.VerifyAudit(ctx, "demo"); c.Problem != "" {
		t.Fatalf("the rebuilt chain should hold on its own: %+v", c)
	}
	st.SetAuditSeal(store.AuditSealFromKey(auditKey))
	rep, err := checkAuditLog(ctx, st, f.srv.journal, true, true, "demo", f.now)
	if err != nil || rep.Problem != store.AuditBrokenSeal || rep.BrokenID != target.ID {
		t.Fatalf("rewritten entry: %+v %v, want the seal broken at #%d", rep, err, target.ID)
	}
	if ok, msg := f.check(t, "ala"); ok || !strings.Contains(msg, "does not carry this gateway&#39;s seal") {
		t.Fatalf("the page on a rewritten entry: %v %s", ok, msg)
	}
	// Nothing written to the database from outside is copied into the journal.
	before := len(journalLines(t, dir, "demo"))
	f.signIn(t, "demo", "ala", goodPW)
	if after := len(journalLines(t, dir, "demo")); after != before {
		t.Errorf("the journal took %d entries from a database that does not check out", after-before)
	}
}

func TestAuditJournalItselfIsChecked(t *testing.T) {
	f, st, _, dir := journalFixture(t, AuthConfig{})
	ctx := context.Background()
	f.addUser(t, "demo", "ala", store.RoleAdmin, goodPW)
	c := f.signIn(t, "demo", "ala", goodPW)
	f.post(c, "/users/invite", "name", "sam", "role", "reviewer")
	f.post(c, "/users/invite", "name", "kim", "role", "reviewer")
	files, _ := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	orig, _ := os.ReadFile(files[0])
	seal := store.AuditSealFromKey(auditKey)
	check := func() AuditReport {
		t.Helper()
		rep, err := CheckAudit(ctx, st, seal, dir, "demo", f.now)
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	if rep := check(); !rep.OK() || rep.JournalEntries != 3 || !rep.Journal {
		t.Fatalf("before: %+v", rep)
	}
	lines := bytes.SplitAfter(orig, []byte("\n"))
	for name, c := range map[string]struct {
		content []byte
		want    string
	}{
		"a line edited":       {bytes.Replace(orig, []byte(`"target":"sam"`), []byte(`"target":"sam2"`), 1), auditJournalBroken},
		"a line removed":      {bytes.Join([][]byte{lines[0], lines[2]}, nil), auditJournalBroken},
		"the journal emptied": {nil, ""},
		"not JSON":            {append([]byte("garbage\n"), orig...), auditJournalNoRead},
	} {
		if err := os.WriteFile(files[0], c.content, 0o600); err != nil {
			t.Fatal(err)
		}
		rep := check()
		if rep.Problem != c.want {
			t.Errorf("%s: %+v, want %q", name, rep, c.want)
		}
		if c.want == "" && rep.Uncopied != 3 {
			t.Errorf("%s: %d entries reported as not yet in the journal, want 3", name, rep.Uncopied)
		}
		if c.want != "" && rep.Fault() == "" {
			t.Errorf("%s: no words for the fault", name)
		}
		// The read-only check never writes to the journal.
		if now, _ := os.ReadFile(files[0]); !bytes.Equal(now, c.content) {
			t.Errorf("%s: the read-only check changed the journal", name)
		}
	}
}

// Retention moves old entries out of the database once they are in the journal, says so
// in the log, and the check still holds. Without a journal it is refused.
func TestAuditRetention(t *testing.T) {
	f, st, _, dir := journalFixture(t, AuthConfig{AuditRetention: 24 * time.Hour})
	ctx := context.Background()
	f.addUser(t, "demo", "ala", store.RoleAdmin, goodPW)
	f.addUser(t, "rival", "rex", store.RoleAdmin, goodPW)
	c := f.signIn(t, "demo", "ala", goodPW)
	f.signIn(t, "rival", "rex", goodPW)
	f.post(c, "/users/invite", "name", "sam", "role", "reviewer")
	old := len(f.auditLog(t, "demo"))
	if old < 2 {
		t.Fatalf("setup: %d entries", old)
	}
	f.now = f.now.Add(25 * time.Hour)
	f.signIn(t, "demo", "ala", goodPW)
	log := f.auditLog(t, "demo")
	if len(log) != 2 || log[0].Action != "audit.prune" || log[0].Actor != journalActor || !strings.Contains(log[0].Detail, fmt.Sprintf("%d entries", old)) || log[1].Action != "login.ok" {
		t.Fatalf("log after retention: %+v", log)
	}
	if n := len(journalLines(t, dir, "demo")); n != old+2 {
		t.Fatalf("journal has %d entries, want all %d", n, old+2)
	}
	if rex := f.auditLog(t, "rival"); len(rex) != 1 {
		t.Fatalf("another studio's log was pruned on this studio's entry: %+v", rex)
	}
	rep, err := checkAuditLog(ctx, st, f.srv.journal, true, true, "demo", f.now)
	if err != nil || !rep.OK() || rep.Floor.ThroughID == 0 || rep.Entries != 2 || !strings.Contains(rep.Summary(), "moved out by retention") {
		t.Fatalf("check after retention: %+v %v", rep, err)
	}
	// It looks again an hour later at the earliest.
	f.now = f.now.Add(30 * time.Minute)
	f.signIn(t, "demo", "ala", goodPW)
	if n := len(f.auditLog(t, "demo")); n != 3 {
		t.Fatalf("entries half an hour later: %d", n)
	}
	if body := f.get(f.signIn(t, "demo", "ala", goodPW), "/audit").Body.String(); !strings.Contains(body, "Entries older than 24 hours are moved out of the database and stay in the journal") {
		t.Error("the audit page does not say what retention does")
	}

	g := newFixture(t)
	if err := g.srv.ConfigureAuth(AuthConfig{Loopback: true, AuditRetention: time.Hour}); err == nil {
		t.Fatal("retention without a journal was accepted")
	}
}

// The export is the whole log with a sealed last line, and a changed, shortened or
// extended file does not check out.
func TestAuditExport(t *testing.T) {
	f, _, _, _ := journalFixture(t, AuthConfig{})
	f.addUser(t, "demo", "ala", store.RoleAdmin, goodPW)
	f.addUser(t, "demo", "sam", store.RoleReviewer, goodPW)
	c := f.signIn(t, "demo", "ala", goodPW)
	f.post(c, "/users/invite", "name", "kim", "role", "reviewer")
	if w := f.post(f.signIn(t, "demo", "sam", goodPW), "/audit/export"); w.Code != 403 {
		t.Fatalf("export by a reviewer: %d", w.Code)
	}
	if w := f.get(c, "/audit/export"); w.Code != 405 && w.Code != 404 {
		t.Fatalf("export with GET: %d", w.Code)
	}
	w := f.post(c, "/audit/export")
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/x-ndjson" || !strings.HasPrefix(w.Header().Get("Content-Disposition"), `attachment; filename="carthago-audit-demo-`) {
		t.Fatalf("export: %d %v", w.Code, w.Header())
	}
	f.wantAudit(t, "demo", "audit.export", "ala", "downloaded")
	file := w.Body.Bytes()
	seal := store.AuditSealFromKey(auditKey)
	n, err := CheckAuditExport(bytes.NewReader(file), seal)
	if err != nil || n != len(f.auditLog(t, "demo")) {
		t.Fatalf("check of the export: %d entries, %v", n, err)
	}
	var lines [][]byte
	sc := bufio.NewScanner(bytes.NewReader(file))
	for sc.Scan() {
		lines = append(lines, bytes.Clone(sc.Bytes()))
	}
	var last struct{ Export map[string]any }
	if err := json.Unmarshal(lines[len(lines)-1], &last); err != nil || last.Export["tenant"] != "demo" || last.Export["seal"] == "" {
		t.Fatalf("last line: %s", lines[len(lines)-1])
	}
	join := func(ls ...[]byte) []byte { return append(bytes.Join(ls, []byte("\n")), '\n') }
	body := lines[:len(lines)-1]
	trailer := lines[len(lines)-1]
	for name, changed := range map[string][]byte{
		"an entry edited":           bytes.Replace(file, []byte(`"target":"kim"`), []byte(`"target":"tim"`), 1),
		"an entry removed":          join(append(append([][]byte{}, body[:1]...), append(body[2:], trailer)...)...),
		"the last entry removed":    join(append(append([][]byte{}, body[:len(body)-1]...), trailer)...),
		"the last line removed":     join(body...),
		"a line after the last":     join(append(append([][]byte{}, lines...), body[0])...),
		"the last line's count set": bytes.Replace(file, []byte(fmt.Sprintf(`"entries":%d`, n)), []byte(fmt.Sprintf(`"entries":%d`, n-1)), 1),
	} {
		if _, err := CheckAuditExport(bytes.NewReader(changed), seal); err == nil {
			t.Errorf("%s: the file checked out", name)
		}
	}
	if _, err := CheckAuditExport(bytes.NewReader(file), store.AuditSealFromKey([]byte(strings.Repeat("z", 32)))); err == nil {
		t.Error("the export checked out under another key")
	}
	if got := exportName("../etc/pass wd", f.now); !regexp.MustCompile(`^carthago-audit-[A-Za-z0-9_-]+-\d{8}-\d{6}\.jsonl$`).MatchString(got) {
		t.Errorf("export file name: %q", got)
	}
}

// Every action the dashboard or the gateway's command line writes shows up under one of
// the audit page's tabs, not only under "All".
func TestAuditTabsCoverEveryAction(t *testing.T) {
	actionRE := regexp.MustCompile(`(?:Audit\(r, |auditAs\([^"\n]*|Action: |audit\(ctx, [^"\n]*|action(?:, why)? :?= )"([a-z_]+\.[a-z_.]*|logout)"`)
	var files []string
	for _, pattern := range []string{"*.go", "../../cmd/carthago-gateway/*.go", "../bans/*.go"} {
		m, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, m...)
	}
	seen := map[string]bool{}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range actionRE.FindAllStringSubmatch(string(src), -1) {
			seen[m[1]] = true
		}
	}
	if len(seen) < 40 {
		t.Fatalf("only %d audit actions found in the source; did the calls change shape?", len(seen))
	}
	for _, must := range []string{"shadow.release", "community.settings", "map.outline", "passkey.add", "audit.export", "session.confirm", "login.ok"} {
		if !seen[must] {
			t.Errorf("this test does not see the action %q in the source", must)
		}
	}
	for action := range seen {
		in := false
		for _, prefixes := range auditTabs {
			for _, p := range prefixes {
				in = in || strings.HasPrefix(action, p)
			}
		}
		if !in {
			t.Errorf("action %q is under no tab of the audit page", action)
		}
	}
}

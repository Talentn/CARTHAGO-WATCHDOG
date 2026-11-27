package store

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var testSeal = AuditSealFromKey([]byte("0123456789abcdef0123456789abcdef"))

// Two-factor state is reached by tenant and user, never by user id alone: a caller that
// has the wrong studio changes nothing.
func TestTwoFactorCallsAreTenantScoped(t *testing.T) {
	ctx := context.Background()
	for name, st := range authBackends(t) {
		t.Run(name, func(t *testing.T) {
			sam := mustUser(t, st, "t1", "sam", RoleAdmin)
			if err := st.SetRecoveryCodes(ctx, "t1", sam.ID, []string{"h1", "h2"}); err != nil {
				t.Fatal(err)
			}
			if ok, _ := st.UseRecoveryCode(ctx, "t2", sam.ID, "h1"); ok {
				t.Error("a recovery code was used through another studio")
			}
			if n, _ := st.CountRecoveryCodes(ctx, "t2", sam.ID); n != 0 {
				t.Errorf("another studio counts %d recovery codes", n)
			}
			_ = st.SetRecoveryCodes(ctx, "t2", sam.ID, nil)
			if n, _ := st.CountRecoveryCodes(ctx, "t1", sam.ID); n != 2 {
				t.Errorf("another studio replaced the recovery codes: %d left", n)
			}
			if ok, _ := st.AdvanceTOTPStep(ctx, "t2", sam.ID, 500); ok {
				t.Error("another studio advanced the code step")
			}
			if ok, _ := st.AdvanceTOTPStep(ctx, "t1", sam.ID, 500); !ok {
				t.Error("the step was moved by the other studio's call")
			}
		})
	}
}

func TestPasskeys(t *testing.T) {
	ctx := context.Background()
	for name, st := range authBackends(t) {
		t.Run(name, func(t *testing.T) {
			sam, ala := mustUser(t, st, "t1", "sam", RoleAdmin), mustUser(t, st, "t1", "ala", RoleReviewer)
			add := func(u *DashUser, cred, label string) *Passkey {
				t.Helper()
				p := &Passkey{TenantID: u.TenantID, UserID: u.ID, CredentialID: []byte(cred), PublicKey: []byte("key-" + cred), Alg: -7, RPID: "watch.example", Name: label, CreatedAt: authNow}
				if err := st.AddPasskey(ctx, p); err != nil {
					t.Fatal(err)
				}
				if p.ID == 0 {
					t.Fatal("no id assigned")
				}
				return p
			}
			a, b := add(sam, "cred-a", "laptop"), add(sam, "cred-b", "key")
			add(ala, "cred-c", "phone")
			if err := st.AddPasskey(ctx, &Passkey{TenantID: "t1", UserID: ala.ID, CredentialID: []byte("cred-a"), PublicKey: []byte("x"), Alg: -7, RPID: "watch.example", Name: "copy", CreatedAt: authNow}); !errors.Is(err, ErrConflict) {
				t.Fatalf("a credential registered twice: %v", err)
			}
			list, err := st.ListPasskeys(ctx, "t1", sam.ID)
			if err != nil || len(list) != 2 || list[0].ID != a.ID || string(list[0].CredentialID) != "cred-a" || string(list[0].PublicKey) != "key-cred-a" ||
				list[0].Alg != -7 || list[0].RPID != "watch.example" || list[0].Name != "laptop" || !list[0].CreatedAt.Equal(authNow) || !list[0].LastUsedAt.IsZero() && list[0].LastUsedAt.UnixMilli() != 0 {
				t.Fatalf("list: %+v %v", list, err)
			}
			if other, _ := st.ListPasskeys(ctx, "t2", sam.ID); len(other) != 0 {
				t.Fatalf("another studio lists the passkeys: %+v", other)
			}
			if counts, err := st.PasskeyCounts(ctx, "t1"); err != nil || counts[sam.ID] != 2 || counts[ala.ID] != 1 {
				t.Fatalf("counts: %v %v", counts, err)
			}
			used := authNow.Add(time.Minute)
			if err := st.UsePasskey(ctx, "t1", sam.ID, a.ID, 7, used); err != nil {
				t.Fatal(err)
			}
			// Somebody else's passkey is not touched through this user.
			if err := st.UsePasskey(ctx, "t1", ala.ID, b.ID, 99, used); err == nil {
				t.Error("a passkey was used through another account")
			}
			list, _ = st.ListPasskeys(ctx, "t1", sam.ID)
			if list[0].SignCount != 7 || !list[0].LastUsedAt.Equal(used) || list[1].SignCount != 0 {
				t.Fatalf("after use: %+v", list)
			}
			if err := st.DeletePasskey(ctx, "t1", ala.ID, a.ID); err == nil {
				t.Error("a passkey was removed through another account")
			}
			if err := st.DeletePasskey(ctx, "t1", sam.ID, a.ID); err != nil {
				t.Fatal(err)
			}
			if n, err := st.DeletePasskeys(ctx, "t1", sam.ID); err != nil || n != 1 {
				t.Fatalf("delete all: %d %v", n, err)
			}
			if counts, _ := st.PasskeyCounts(ctx, "t1"); counts[sam.ID] != 0 || counts[ala.ID] != 1 {
				t.Fatalf("counts after removing: %v", counts)
			}
		})
	}
}

func TestSessionReauthAndChallenge(t *testing.T) {
	ctx := context.Background()
	for name, st := range authBackends(t) {
		t.Run(name, func(t *testing.T) {
			put := func(id string, seen time.Time, ttl time.Duration) {
				t.Helper()
				if err := st.PutDashSession(ctx, &DashSession{IDHash: id, TenantID: "t1", UserID: 1, Kind: DashSessionFull, CreatedAt: authNow, LastSeenAt: seen,
					ExpiresAt: authNow.Add(ttl), ReauthAt: authNow, IP: "127.0.0.1"}); err != nil {
					t.Fatal(err)
				}
			}
			put("s1", authNow, time.Hour)
			if x, err := st.GetDashSession(ctx, "s1"); err != nil || !x.ReauthAt.Equal(authNow) || x.Challenge != "" {
				t.Fatalf("get: %+v %v", x, err)
			}
			later := authNow.Add(20 * time.Minute)
			if err := st.ConfirmDashSession(ctx, "s1", later); err != nil {
				t.Fatal(err)
			}
			if x, _ := st.GetDashSession(ctx, "s1"); !x.ReauthAt.Equal(later) {
				t.Fatalf("confirmed at %v, want %v", x.ReauthAt, later)
			}
			// A challenge is used once, and only the one that was issued.
			if err := st.SetDashChallenge(ctx, "s1", "c1"); err != nil {
				t.Fatal(err)
			}
			if x, _ := st.GetDashSession(ctx, "s1"); x.Challenge != "c1" {
				t.Fatalf("challenge: %q", x.Challenge)
			}
			if ok, _ := st.TakeDashChallenge(ctx, "s1", "other"); ok {
				t.Error("a challenge that was not issued was taken")
			}
			if ok, _ := st.TakeDashChallenge(ctx, "s1", ""); ok {
				t.Error("the empty challenge was taken")
			}
			if ok, err := st.TakeDashChallenge(ctx, "s1", "c1"); err != nil || !ok {
				t.Fatalf("take: %v %v", ok, err)
			}
			if ok, _ := st.TakeDashChallenge(ctx, "s1", "c1"); ok {
				t.Error("a challenge was taken twice")
			}
			// Pruning also drops sessions that sat idle, not only expired ones.
			put("idle", authNow.Add(-2*time.Hour), 12*time.Hour)
			put("busy", authNow, 12*time.Hour)
			if err := st.PruneDashSessions(ctx, authNow, authNow.Add(-30*time.Minute)); err != nil {
				t.Fatal(err)
			}
			if _, err := st.GetDashSession(ctx, "idle"); !errors.Is(err, ErrNotFound) {
				t.Errorf("idle session kept: %v", err)
			}
			if _, err := st.GetDashSession(ctx, "busy"); err != nil {
				t.Errorf("active session dropped: %v", err)
			}
		})
	}
}

func TestRevokeDashResets(t *testing.T) {
	ctx := context.Background()
	for name, st := range authBackends(t) {
		t.Run(name, func(t *testing.T) {
			sam := mustUser(t, st, "t1", "sam", RoleAdmin)
			link := func(hash, kind string, user int64) {
				t.Helper()
				if err := st.CreateDashInvite(ctx, &DashInvite{TokenHash: hash, TenantID: "t1", Kind: kind, Name: "sam", Role: RoleAdmin, UserID: user, CreatedBy: "test", CreatedAt: authNow, ExpiresAt: authNow.Add(time.Hour)}); err != nil {
					t.Fatal(err)
				}
			}
			link("r1", InviteReset, sam.ID)
			link("r2", InviteReset, sam.ID)
			link("other", InviteReset, sam.ID+100)
			if n, _ := st.RevokeDashResets(ctx, "t2", sam.ID); n != 0 {
				t.Fatalf("another studio revoked %d links", n)
			}
			if n, err := st.RevokeDashResets(ctx, "t1", sam.ID); err != nil || n != 2 {
				t.Fatalf("revoke: %d %v", n, err)
			}
			for hash, want := range map[string]bool{"r1": false, "r2": false, "other": true} {
				_, err := st.GetDashInvite(ctx, hash, authNow)
				if (err == nil) != want {
					t.Errorf("link %s usable=%v, want %v (%v)", hash, err == nil, want, err)
				}
			}
		})
	}
}

func appendN(t *testing.T, st AuthStore, tenant string, n int, at time.Time) []*AuditEntry {
	t.Helper()
	var out []*AuditEntry
	for range n {
		e := &AuditEntry{TenantID: tenant, At: at, Actor: "ala", IP: "127.0.0.1", Action: "user.role", Target: "sam", Detail: "d"}
		if err := st.AppendAudit(context.Background(), e); err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	return out
}

// Entries carry a seal made with a key that is not in the database. Entries from before
// sealing are accepted up to the first sealed one, and nothing unsealed after that.
func TestAuditSeal(t *testing.T) {
	ctx := context.Background()
	for name, st := range authBackends(t) {
		t.Run(name, func(t *testing.T) {
			old := appendN(t, st, "t1", 2, authNow)
			if old[0].Seal != "" {
				t.Fatalf("sealed without a key: %q", old[0].Seal)
			}
			st.SetAuditSeal(testSeal)
			sealed := appendN(t, st, "t1", 3, authNow)
			if sealed[0].Seal == "" || sealed[0].Seal != testSeal(sealed[0].Hash) || sealed[0].Seal == sealed[1].Seal {
				t.Fatalf("seal: %+v", sealed[0])
			}
			c, err := st.VerifyAudit(ctx, "t1")
			if err != nil || c.Entries != 5 || c.Problem != "" || c.Unsealed != 2 || c.Sealed != 3 {
				t.Fatalf("verify: %+v %v", c, err)
			}
			if rows, _ := st.AuditAfter(ctx, "t1", old[1].ID, 10); len(rows) != 3 || rows[0].Seal != sealed[0].Seal {
				t.Fatalf("the seal is read back: %+v", rows)
			}
			// A writer without the key (someone with the database only) adds an entry that
			// fits the chain. It has no seal.
			st.SetAuditSeal(nil)
			forged := appendN(t, st, "t1", 1, authNow)[0]
			st.SetAuditSeal(testSeal)
			if c, _ := st.VerifyAudit(ctx, "t1"); c.Problem != AuditBrokenSeal || c.BrokenID != forged.ID {
				t.Fatalf("unsealed entry after sealed ones: %+v, want the seal broken at %d", c, forged.ID)
			}
			// Another key (the key file was replaced) does not vouch for the old entries.
			st.SetAuditSeal(AuditSealFromKey([]byte("another key, 32 bytes or longer.")))
			if c, _ := st.VerifyAudit(ctx, "t1"); c.Problem != AuditBrokenSeal || c.BrokenID != sealed[0].ID {
				t.Fatalf("other key: %+v, want the seal broken at %d", c, sealed[0].ID)
			}
		})
	}
}

// With the database file in hand, the triggers can be dropped and the whole chain
// recomputed after an edit. The seal still gives the edit away.
func TestAuditSealSurvivesARecomputedChain(t *testing.T) {
	ctx := context.Background()
	st, err := OpenSQLite(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.SetAuditSeal(testSeal)
	rows := appendN(t, st, "t1", 4, authNow)
	if _, err := st.db.Exec(`DROP TRIGGER dashboard_audit_no_update`); err != nil {
		t.Fatal(err)
	}
	prev := rows[0].Hash
	for i, e := range rows[1:] {
		if i == 0 {
			e.Action = "nothing.happened"
		}
		e.PrevHash, e.Hash = prev, auditHash(prev, e)
		if _, err := st.db.Exec(`UPDATE dashboard_audit SET action = ?, prev_hash = ?, hash = ? WHERE id = ?`, e.Action, e.PrevHash, e.Hash, e.ID); err != nil {
			t.Fatal(err)
		}
		prev = e.Hash
	}
	// The chain alone is whole again.
	st.SetAuditSeal(nil)
	if c, _ := st.VerifyAudit(ctx, "t1"); c.Problem != "" {
		t.Fatalf("the recomputed chain should hold without the seal: %+v", c)
	}
	st.SetAuditSeal(testSeal)
	if c, _ := st.VerifyAudit(ctx, "t1"); c.Problem != AuditBrokenSeal || c.BrokenID != rows[1].ID {
		t.Fatalf("verify: %+v, want the seal broken at %d", c, rows[1].ID)
	}
}

// Retention removes old entries and leaves a sealed record of where the log now starts.
func TestAuditPrune(t *testing.T) {
	ctx := context.Background()
	for name, st := range authBackends(t) {
		t.Run(name, func(t *testing.T) {
			st.SetAuditSeal(testSeal)
			old := appendN(t, st, "t1", 3, authNow.Add(-48*time.Hour))
			recent := appendN(t, st, "t1", 2, authNow)
			other := appendN(t, st, "t2", 1, authNow.Add(-48*time.Hour))
			// Only entries up to maxID go (those already copied elsewhere).
			n, through, err := st.PruneAudit(ctx, "t1", authNow.Add(-24*time.Hour), old[1].ID, authNow)
			if err != nil || n != 2 || through != old[1].ID {
				t.Fatalf("prune: %d %d %v", n, through, err)
			}
			c, err := st.VerifyAudit(ctx, "t1")
			if err != nil || c.Problem != "" || c.Entries != 3 || c.Floor.ThroughID != old[1].ID || c.Floor.Hash != old[1].Hash || !c.Floor.PrunedAt.Equal(authNow) {
				t.Fatalf("verify after pruning: %+v %v", c, err)
			}
			if n, _, _ := st.PruneAudit(ctx, "t1", authNow.Add(-24*time.Hour), recent[1].ID, authNow); n != 1 {
				t.Fatalf("second prune removed %d, want the one remaining old entry", n)
			}
			if n, _, _ := st.PruneAudit(ctx, "t1", authNow.Add(-24*time.Hour), recent[1].ID, authNow); n != 0 {
				t.Fatalf("nothing old is left, yet %d went", n)
			}
			if c, _ := st.VerifyAudit(ctx, "t2"); c.Entries != 1 || c.Floor.ThroughID != 0 {
				t.Fatalf("another studio's log was touched: %+v (entry %d)", c, other[0].ID)
			}
			// The log goes on from where it stood, and ids are not reused.
			next := appendN(t, st, "t1", 1, authNow)[0]
			if next.ID <= recent[1].ID || next.PrevHash != recent[1].Hash {
				t.Fatalf("entry after pruning: %+v", next)
			}
			// Everything pruned: the next entry chains to the floor.
			if n, _, _ := st.PruneAudit(ctx, "t1", authNow.Add(time.Hour), next.ID, authNow); n != 3 {
				t.Fatalf("prune all: %d", n)
			}
			last := appendN(t, st, "t1", 1, authNow)[0]
			if last.ID <= next.ID || last.PrevHash != next.Hash {
				t.Fatalf("entry after pruning everything: %+v, want it to follow %d", last, next.ID)
			}
			if c, _ := st.VerifyAudit(ctx, "t1"); c.Problem != "" || c.Entries != 1 {
				t.Fatalf("verify: %+v", c)
			}
		})
	}
}

// Entries cannot be deleted by hand even with a retention record in place, the record
// only moves forward, and a record written without the key is found.
func TestAuditPruneCannotBeFaked(t *testing.T) {
	ctx := context.Background()
	st, err := OpenSQLite(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.SetAuditSeal(testSeal)
	rows := appendN(t, st, "t1", 5, authNow.Add(-48*time.Hour))
	if _, _, err := st.PruneAudit(ctx, "t1", authNow, rows[1].ID, authNow); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`DELETE FROM dashboard_audit WHERE id = ?`, rows[3].ID); err == nil {
		t.Fatal("an entry above the retention record was deleted")
	}
	if _, err := st.db.Exec(`UPDATE dashboard_audit_floor SET through_id = ? WHERE tenant_id = 't1'`, rows[0].ID); err == nil {
		t.Fatal("the retention record moved backwards")
	}
	if _, err := st.db.Exec(`DELETE FROM dashboard_audit_floor`); err == nil {
		t.Fatal("the retention record was deleted")
	}
	// Someone with plain SQL access moves the record forward to delete more. They cannot
	// make its seal.
	if _, err := st.db.Exec(`UPDATE dashboard_audit_floor SET through_id = ?, hash = ? WHERE tenant_id = 't1'`, rows[3].ID, rows[3].Hash); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`DELETE FROM dashboard_audit WHERE id <= ?`, rows[3].ID); err != nil {
		t.Fatal(err)
	}
	if c, _ := st.VerifyAudit(ctx, "t1"); c.Problem != AuditBrokenFloor {
		t.Fatalf("verify: %+v, want the retention record refused", c)
	}
}

// A database opened next to the dashboard key seals what it writes, so the gateway's
// command-line tools and the gateway agree.
func TestOpenSQLiteSealsBesideTheKey(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key := []byte("0123456789abcdef0123456789abcdef")
	if err := os.WriteFile(filepath.Join(dir, DashboardKeyFile), []byte(hex.EncodeToString(key)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := OpenSQLite(filepath.Join(dir, "gateway.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	e := appendN(t, st, "t1", 1, authNow)[0]
	if e.Seal == "" || e.Seal != AuditSealFromKey(key)(e.Hash) {
		t.Fatalf("seal: %q", e.Seal)
	}
	if c, _ := st.VerifyAudit(ctx, "t1"); c.Sealed != 1 || c.Problem != "" {
		t.Fatalf("verify: %+v", c)
	}
	if got, err := ReadDashboardKey(t.TempDir()); got != nil || err != nil {
		t.Fatalf("no key file: %v %v", got, err)
	}
	bad := t.TempDir()
	_ = os.WriteFile(filepath.Join(bad, DashboardKeyFile), []byte("short"), 0o600)
	if _, err := OpenSQLite(filepath.Join(bad, "gateway.db")); err == nil {
		t.Fatal("a damaged key file was ignored")
	}
}

func TestLoginLimits(t *testing.T) {
	ctx := context.Background()
	for name, st := range authBackends(t) {
		t.Run(name, func(t *testing.T) {
			put := func(kind, key string, n int, expires time.Time) {
				t.Helper()
				if err := st.PutLoginLimit(ctx, LoginLimit{Kind: kind, Key: key, N: n, Locks: 2, First: authNow, Last: authNow.Add(time.Second), Until: authNow.Add(time.Minute), Expires: expires}); err != nil {
					t.Fatal(err)
				}
			}
			put("acct", "k1", 3, authNow.Add(time.Hour))
			put("acct", "k1", 5, authNow.Add(time.Hour)) // replaces
			put("addr", "k1", 1, authNow.Add(time.Hour)) // same key, another kind
			put("acct", "old", 9, authNow.Add(-time.Second))
			put("acct", "gone", 1, authNow.Add(time.Hour))
			if err := st.DeleteLoginLimit(ctx, "acct", "gone"); err != nil {
				t.Fatal(err)
			}
			rows, err := st.LoginLimits(ctx, authNow)
			if err != nil || len(rows) != 2 || rows[0].Kind != "acct" || rows[0].Key != "k1" || rows[0].N != 5 || rows[0].Locks != 2 ||
				!rows[0].First.Equal(authNow) || !rows[0].Last.Equal(authNow.Add(time.Second)) || !rows[0].Until.Equal(authNow.Add(time.Minute)) || rows[1].Kind != "addr" {
				t.Fatalf("limits: %+v %v", rows, err)
			}
			if rows, _ := st.LoginLimits(ctx, authNow.Add(2*time.Hour)); len(rows) != 0 {
				t.Fatalf("expired limits kept: %+v", rows)
			}
		})
	}
}

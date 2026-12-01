package dashboard

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/bans"
	"carthago/backend/internal/provenance"
	"carthago/backend/internal/store"
)

// strongEvidence puts one strong observation on record for a session's player.
func (f *oracleFixture) strongEvidence(t *testing.T, session, player, rule string) {
	t.Helper()
	if cur, err := f.st.GetSession(context.Background(), session); err == nil {
		cur.Bound = true
		_ = f.st.PutSession(context.Background(), cur)
	} else {
		_ = f.st.PutSession(context.Background(), &store.Session{SessionID: session, TenantID: "demo", PlayerHash: player, DeviceID: "d-" + player, State: store.SessionActive, Bound: true})
	}
	e := store.Evidence{TenantID: "demo", PlayerHash: player, SessionID: session, Source: store.SourceClient, Rule: rule, Severity: 4, Score: 1, Integrity: true,
		Summary: rule + " (test)", ObservedAt: f.now}
	provenance.Stamp(&e, analyzer.TierOf(rule), store.ObserverClient, 1, rule, rule)
	if err := f.st.AddEvidence(context.Background(), []store.Evidence{e}); err != nil {
		t.Fatal(err)
	}
}

// A ban from the dashboard has an end unless the evidence is strong. Without strong
// evidence only an admin can ban without an end, with a written reason that is audited
// as an override.
func TestPermanentBanNeedsEvidenceOrAdminOverride(t *testing.T) {
	f := newOracleFixture(t, testOracle)
	ctx := context.Background()
	f.addUser(t, "demo", "ada", store.RoleAdmin, goodPW)
	f.addUser(t, "demo", "rev", store.RoleReviewer, goodPW)
	ada, rev := f.signIn(t, "demo", "ada", goodPW), f.signIn(t, "demo", "rev", goodPW)

	// carol has one statistical flag. The card says what the evidence amounts to.
	body := f.get(rev, "/sessions/cccc3333").Body.String()
	for _, want := range []string{`name="duration"`, "needs strong evidence", "Statistical, behavioural and advisory flags are not part of it"} {
		if !strings.Contains(body, want) {
			t.Errorf("the ban card lacks %q", want)
		}
	}
	if strings.Contains(body, `name="override"`) {
		t.Error("a reviewer is offered the admin's override")
	}
	for _, form := range [][]string{
		{"duration", "permanent", "reason", "sure of it"},
		{"duration", "permanent", "override", "a reviewer's override"},
	} {
		w := f.post(rev, "/sessions/cccc3333/ban", form...)
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/sessions/cccc3333?refused=evidence#ban" {
			t.Fatalf("a permanent ban on a statistical flag (%v): %d %q", form, w.Code, w.Header().Get("Location"))
		}
	}
	if w := f.post(ada, "/sessions/cccc3333/ban", "duration", "permanent"); w.Header().Get("Location") != "/sessions/cccc3333?refused=evidence#ban" {
		t.Fatalf("an admin's permanent ban without a reason: %d %q", w.Code, w.Header().Get("Location"))
	}
	if w := f.post(rev, "/sessions/cccc3333/ban", "duration", "forever"); w.Code != http.StatusBadRequest {
		t.Fatalf("an unknown duration: %d", w.Code)
	}
	if list, _ := f.st.ListBans(ctx, "demo", 0); len(list) != 0 {
		t.Fatalf("a refused ban was made: %+v", list)
	}
	if body := f.get(rev, "/sessions/cccc3333?refused=evidence").Body.String(); !strings.Contains(body, "needs strong evidence on record") {
		t.Error("the refusal is not explained on the session page")
	}
	if body := f.get(ada, "/sessions/cccc3333").Body.String(); !strings.Contains(body, `name="override"`) {
		t.Error("an admin is not offered the override")
	}

	// The reviewer's ban with an end is made.
	if w := f.post(rev, "/sessions/cccc3333/ban", "duration", "1d", "reason", "seen on video"); w.Header().Get("Location") != "/sessions/cccc3333?banned=1#ban" {
		t.Fatalf("a ban with an end: %d %q", w.Code, w.Header().Get("Location"))
	}
	b, err := f.st.StandingBan(ctx, "demo", "carol", "", f.now)
	if err != nil || !b.Temporary() || !b.ExpiresAt.Equal(f.now.Add(24*time.Hour)) || b.BannedBy != "rev" || b.OverrideReason != "" {
		t.Fatalf("the ban: %+v %v", b, err)
	}
	if body := f.get(rev, "/bans").Body.String(); !strings.Contains(body, b.ExpiresAt.UTC().Format("2006-01-02 15:04")) || !strings.Contains(body, "evidence: below strong") {
		t.Error("the Bans page does not show the ban's end or the evidence it was made on")
	}
	// A day later it stands for nobody and is listed as expired.
	if _, err := f.st.StandingBan(ctx, "demo", "carol", "", f.now.Add(25*time.Hour)); err == nil {
		t.Fatal("the ban outlived its end")
	}

	// The admin's override on bob, whose only evidence is below strong.
	w := f.post(ada, "/sessions/bbbb2222/ban", "duration", "permanent", "override", "caught on stream, case 4711", "reason", "stream")
	if w.Header().Get("Location") != "/sessions/bbbb2222?banned=1#ban" {
		t.Fatalf("the admin's override: %d %q", w.Code, w.Header().Get("Location"))
	}
	bob, err := f.st.StandingBan(ctx, "demo", "bob", "", f.now)
	if err != nil || bob.Temporary() || bob.OverrideReason != "caught on stream, case 4711" || bob.BannedBy != "ada" {
		t.Fatalf("the overriding ban: %+v %v", bob, err)
	}
	f.wantAudit(t, "demo", "ban.override", "ada", "reason: caught on stream, case 4711")
	f.wantAudit(t, "demo", "ban.add", "ada", "no end")
	if body := f.get(rev, "/bans").Body.String(); !strings.Contains(body, "admin override: caught on stream, case 4711") {
		t.Error("the Bans page does not show the override")
	}

	// With strong evidence on record the reviewer's permanent ban needs no override.
	f.strongEvidence(t, "aaaa1111", "alice", "known_cheat")
	if w := f.post(rev, "/sessions/aaaa1111/ban", "duration", "permanent"); w.Header().Get("Location") != "/sessions/aaaa1111?banned=1#ban" {
		t.Fatalf("a permanent ban on strong evidence: %d %q", w.Code, w.Header().Get("Location"))
	}
	if alice, err := f.st.StandingBan(ctx, "demo", "alice", "", f.now); err != nil || alice.Temporary() || alice.OverrideReason != "" || alice.Tier != int(analyzer.TierStrong) {
		t.Fatalf("alice's ban: %+v %v", alice, err)
	}
}

// Under the review policy the gateway's proposals wait on the Bans page: a reviewer bans
// or rejects with a note, a read-only account and another studio can do neither.
func TestBanProposalsByRole(t *testing.T) {
	f := newOracleFixture(t, testOracle)
	ctx := context.Background()
	f.addUser(t, "demo", "rev", store.RoleReviewer, goodPW)
	f.addUser(t, "demo", "ron", store.RoleReadOnly, goodPW)
	f.addUser(t, "rival", "rex", store.RoleAdmin, goodPW)
	rev, ron, rex := f.signIn(t, "demo", "rev", goodPW), f.signIn(t, "demo", "ron", goodPW), f.signIn(t, "rival", "rex", goodPW)
	if body := f.get(rev, "/bans").Body.String(); !strings.Contains(body, "off: nothing is banned or proposed automatically") || strings.Contains(body, "Proposed bans") {
		t.Error("the Bans page of a gateway with the policy off does not say so")
	}
	if err := f.srv.bans.SetPolicy(bans.Policy{Mode: bans.ModeReview, MinTier: analyzer.TierStrong, Duration: bans.DefaultDuration}); err != nil {
		t.Fatal(err)
	}
	propose := func(session, player string) int64 {
		t.Helper()
		f.strongEvidence(t, session, player, "mapped_image")
		out, err := f.srv.bans.Consider(ctx, store.Session{SessionID: session, TenantID: "demo", PlayerHash: player, DeviceID: "d-" + player, Bound: true})
		if err != nil || out.Proposal == nil || out.Ban != nil {
			t.Fatalf("proposal for %s: %+v %v", player, out, err)
		}
		return out.Proposal.ID
	}
	alice, bob := propose("aaaa1111", "alice"), propose("bbbb2222", "bob")
	body := f.get(ron, "/bans").Body.String()
	if !strings.Contains(body, "Proposed bans") || !strings.Contains(body, "2 waiting for a reviewer") || strings.Contains(body, "/approve") {
		t.Error("read-only Bans page: no proposals, or it offers to decide them")
	}
	if body := f.get(rex, "/bans").Body.String(); strings.Contains(body, "Proposed bans") {
		t.Error("the other studio sees this studio's proposals")
	}
	approve, reject := fmt.Sprintf("/bans/proposals/%d/approve", alice), fmt.Sprintf("/bans/proposals/%d/reject", bob)
	for _, path := range []string{approve, reject} {
		if w := f.post(ron, path, "note", "x"); w.Code != http.StatusForbidden {
			t.Errorf("read-only POST %s: %d, want 403", path, w.Code)
		}
		if w := f.post(rex, path, "note", "x"); w.Code != http.StatusNotFound {
			t.Errorf("another studio's POST %s: %d, want 404", path, w.Code)
		}
		if w := f.do("POST", path, rev, nil, sameOriginHdr); w.Code != http.StatusForbidden {
			t.Errorf("POST %s without a CSRF token: %d, want 403", path, w.Code)
		}
	}
	if list, _ := f.st.ListBans(ctx, "demo", 0); len(list) != 0 {
		t.Fatalf("a proposal, or a refused request, banned: %+v", list)
	}
	if w := f.post(rev, reject); w.Code != http.StatusBadRequest {
		t.Errorf("a rejection without a note: %d, want 400", w.Code)
	}
	if w := f.post(rev, reject, "note", "a known mod"); w.Code != http.StatusSeeOther {
		t.Fatalf("reject: %d", w.Code)
	}
	f.wantAudit(t, "demo", "ban.reject", "rev", "note: a known mod")
	if w := f.post(rev, approve, "duration", "30d", "reason", "checked the session"); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/bans?approved=1" {
		t.Fatalf("approve: %d %q", w.Code, w.Header().Get("Location"))
	}
	b, err := f.st.StandingBan(ctx, "demo", "alice", "", f.now)
	if err != nil || b.BannedBy != "rev" || !b.ExpiresAt.Equal(f.now.Add(30*24*time.Hour)) || b.Rule != "mapped_image" {
		t.Fatalf("the approved ban: %+v %v", b, err)
	}
	f.wantAudit(t, "demo", "ban.approve", "rev", "ban "+b.Ref)
	if _, err := f.st.StandingBan(ctx, "demo", "bob", "", f.now); err == nil {
		t.Fatal("the rejected proposal banned bob")
	}
	if w := f.post(rev, approve, "duration", "7d"); w.Code != http.StatusNotFound {
		t.Errorf("a decided proposal approved again: %d", w.Code)
	}
	if open, _ := f.st.ListBanProposals(ctx, "demo", store.ProposalOpen, 0); len(open) != 0 {
		t.Fatalf("open proposals after both were decided: %+v", open)
	}
}

// A reviewer confirms the gateway's own ban, and an appeal is decided with a note by
// somebody other than the person who made or confirmed the ban, or by an admin.
func TestConfirmAndAppealsByRole(t *testing.T) {
	f := newOracleFixture(t, testOracle)
	ctx := context.Background()
	f.addUser(t, "demo", "ada", store.RoleAdmin, goodPW)
	f.addUser(t, "demo", "rev", store.RoleReviewer, goodPW)
	f.addUser(t, "demo", "bea", store.RoleReviewer, goodPW)
	f.addUser(t, "demo", "ron", store.RoleReadOnly, goodPW)
	ada, rev, bea, ron := f.signIn(t, "demo", "ada", goodPW), f.signIn(t, "demo", "rev", goodPW), f.signIn(t, "demo", "bea", goodPW), f.signIn(t, "demo", "ron", goodPW)
	auto := &store.Ban{TenantID: "demo", Ref: "CW-TEST-AUTO", PlayerHash: "bob", DeviceID: "d2", Rule: "renderer_replaced", SessionID: "bbbb2222", Tier: int(analyzer.TierStrong),
		BannedBy: store.BanAutomatic, BannedAt: f.now, EffectiveAt: f.now, ExpiresAt: f.now.Add(7 * 24 * time.Hour)}
	if err := f.st.AddBan(ctx, auto); err != nil {
		t.Fatal(err)
	}
	confirm := fmt.Sprintf("/bans/%d/confirm", auto.ID)
	if body := f.get(rev, "/bans").Body.String(); !strings.Contains(body, "not confirmed by a reviewer") || !strings.Contains(body, confirm) {
		t.Error("the Bans page does not offer to confirm the gateway's ban")
	}
	if w := f.post(ron, confirm); w.Code != http.StatusForbidden {
		t.Fatalf("read-only confirm: %d", w.Code)
	}
	if w := f.post(rev, confirm); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/bans?confirmed=1" {
		t.Fatalf("confirm: %d %q", w.Code, w.Header().Get("Location"))
	}
	got, _ := f.st.GetBan(ctx, "demo", auto.ID)
	if got.ConfirmedBy != "rev" || !got.ExpiresAt.Equal(auto.ExpiresAt) {
		t.Fatalf("confirmed: %+v", got)
	}
	f.wantAudit(t, "demo", "ban.confirm", "rev", "ban CW-TEST-AUTO")
	if body := f.get(rev, "/bans").Body.String(); !strings.Contains(body, "confirmed by rev") {
		t.Error("the Bans page does not say who confirmed the ban")
	}

	// The game server files bob's appeal.
	a, created, err := f.srv.bans.Appeal(ctx, "demo", auto.Ref, "bob", "<b>not me</b>, my brother played")
	if err != nil || !created {
		t.Fatalf("appeal: %+v %v", a, err)
	}
	body := f.get(ron, "/bans").Body.String()
	if !strings.Contains(body, "<h2>Appeals</h2>") || !strings.Contains(body, "&lt;b&gt;not me&lt;/b&gt;") || strings.Contains(body, "<b>not me</b>") || strings.Contains(body, "/decide") {
		t.Error("read-only Bans page: the appeal is missing, unescaped, or offered for a decision")
	}
	decide := fmt.Sprintf("/bans/appeals/%d/decide", a.ID)
	if w := f.post(ron, decide, "decision", "overturn", "note", "x"); w.Code != http.StatusForbidden {
		t.Fatalf("read-only decision: %d", w.Code)
	}
	if w := f.post(rev, decide, "decision", "uphold", "note", "I confirmed it myself"); w.Code != http.StatusForbidden {
		t.Fatalf("the reviewer who confirmed the ban decided its appeal: %d, want 403", w.Code)
	}
	if w := f.post(bea, decide, "decision", "overturn"); w.Code != http.StatusBadRequest {
		t.Fatalf("a decision without a note: %d, want 400", w.Code)
	}
	if w := f.post(bea, decide, "decision", "maybe", "note", "x"); w.Code != http.StatusBadRequest {
		t.Fatalf("an unknown decision: %d, want 400", w.Code)
	}
	if open, _ := f.st.ListBanAppeals(ctx, "demo", store.AppealOpen, 0, 0); len(open) != 1 {
		t.Fatalf("a refused decision closed the appeal: %+v", open)
	}
	if w := f.post(bea, decide, "decision", "overturn", "note", "the session was from another city"); w.Code != http.StatusSeeOther {
		t.Fatalf("overturn: %d", w.Code)
	}
	if _, err := f.st.StandingBan(ctx, "demo", "bob", "", f.now); err == nil {
		t.Fatal("the overturned ban still stands")
	}
	got, _ = f.st.GetBan(ctx, "demo", auto.ID)
	if !got.Lifted() || got.LiftedBy != "bea" || !strings.Contains(got.LiftNote, "the session was from another city") {
		t.Fatalf("the lifted ban: %+v", got)
	}
	f.wantAudit(t, "demo", "appeal.decide", "bea", "overturned")
	f.wantAudit(t, "demo", "ban.lift", "bea", "ban CW-TEST-AUTO")
	if w := f.post(bea, decide, "decision", "uphold", "note", "again"); w.Code != http.StatusNotFound {
		t.Errorf("a decided appeal decided again: %d", w.Code)
	}

	// An admin may decide the appeal against a ban of their own; the audit log says so.
	if w := f.post(ada, "/sessions/cccc3333/ban", "duration", "7d"); w.Code != http.StatusSeeOther {
		t.Fatal(w.Code)
	}
	carol, _ := f.st.StandingBan(ctx, "demo", "carol", "", f.now)
	a2, _, err := f.srv.bans.Appeal(ctx, "demo", carol.Ref, "carol", "please")
	if err != nil {
		t.Fatal(err)
	}
	if w := f.post(ada, fmt.Sprintf("/bans/appeals/%d/decide", a2.ID), "decision", "uphold", "note", "the replay shows it"); w.Code != http.StatusSeeOther {
		t.Fatalf("the admin's decision: %d", w.Code)
	}
	f.wantAudit(t, "demo", "appeal.decide", "ada", "decided by the admin who made or confirmed the ban")
	if _, err := f.st.StandingBan(ctx, "demo", "carol", "", f.now); err != nil {
		t.Fatal("an upheld appeal lifted the ban")
	}
	if body := f.get(ada, "/audit?show=changes").Body.String(); !strings.Contains(body, "appeal.decide") || !strings.Contains(body, "ban.confirm") {
		t.Error("the audit page's changes tab lacks the appeal or the confirmation")
	}
}

package bans

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/provenance"
	"carthago/backend/internal/store"
)

// record puts client evidence of a rule on record without putting the player before the
// policy.
func record(t *testing.T, s *Service, st *store.Memory, sess store.Session, rule, about string) {
	t.Helper()
	sess.Bound = true
	if sess.SessionID != "" {
		if err := st.PutSession(context.Background(), &sess); err != nil {
			t.Fatal(err)
		}
	}
	e := store.Evidence{TenantID: sess.TenantID, PlayerHash: sess.PlayerHash, SessionID: sess.SessionID, Source: store.SourceClient, Rule: rule,
		Severity: int(analyzer.SeverityHigh), Score: 1, Integrity: true, Summary: rule + " " + about, ObservedAt: s.Now()}
	provenance.Stamp(&e, analyzer.TierOf(rule), store.ObserverClient, 1, about, about)
	if err := st.AddEvidence(context.Background(), []store.Evidence{e}); err != nil {
		t.Fatal(err)
	}
}

func withPolicy(t *testing.T, mode Mode, tier analyzer.Tier) (*Service, *store.Memory, *ended, *time.Time) {
	t.Helper()
	s, st, e, now := newService(t)
	if err := s.SetPolicy(Policy{Mode: mode, MinTier: tier, Duration: DefaultDuration}); err != nil {
		t.Fatal(err)
	}
	return s, st, e, now
}

// A service as the gateway starts it: every strong rule on record, from every mechanism,
// and nothing is banned, proposed, ended or refused.
func TestServiceDefaultBansNobody(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemory()
	s := New(st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	e := &ended{}
	s.SetEnder(e)
	if p := s.Policy(); p.Mode != ModeOff {
		t.Fatalf("a new service starts with the policy %s", p)
	}
	for _, rule := range analyzer.Rules() {
		record(t, s, st, sess, rule, "x")
	}
	out, err := s.Consider(ctx, sess)
	if err != nil || out.Ban != nil || out.Proposal != nil || out.Decision.Action != ActionNone || s.Would(sess) {
		t.Fatalf("default policy: %+v %v", out, err)
	}
	list, _ := st.ListBans(ctx, "t1", 0)
	props, _ := st.ListBanProposals(ctx, "t1", "", 0)
	if got, _ := s.Refused(ctx, "t1", "p1", "d1"); got != nil || len(list) != 0 || len(props) != 0 || len(e.calls) != 0 {
		t.Fatalf("bans %v, proposals %v, refused %v, ended %v", list, props, got, e.calls)
	}
}

// Under enforce the gateway's ban always has an end, at most the limit away, whatever the
// evidence; uncertain evidence in any amount makes none; and when the ban's time is over
// the player is no longer refused.
func TestEnforceBansAreTemporary(t *testing.T) {
	ctx := context.Background()
	s, st, e, now := withPolicy(t, ModeEnforce, analyzer.TierCorroborated)
	// Everything uncertain there is, many times.
	for _, rule := range analyzer.Rules() {
		if info := analyzer.InfoOf(rule); info.Tier < analyzer.TierStrong || !info.Class.Enforceable() {
			for _, about := range []string{"a", "b", "c"} {
				record(t, s, st, sess, rule, about)
			}
		}
	}
	if out, err := s.Consider(ctx, sess); err != nil || out.Ban != nil || out.Decision.Action != ActionNone || s.Would(sess) {
		t.Fatalf("uncertain evidence: %+v %v", out, err)
	}
	// One strong observation: below the policy's tier.
	record(t, s, st, sess, "renderer_replaced", "opengl32.dll|abc")
	if out, _ := s.Consider(ctx, sess); out.Ban != nil || out.Decision.Tier != "strong" {
		t.Fatalf("one strong observation under a corroborated policy: %+v", out)
	}
	// The same observation again in another session: still one.
	again := sess
	again.SessionID = "s2"
	record(t, s, st, again, "renderer_replaced", "opengl32.dll|abc")
	if out, _ := s.Consider(ctx, again); out.Ban != nil || len(out.Decision.Counted) != 1 {
		t.Fatalf("a duplicate observation raised the tier: %+v", out.Decision)
	}
	// A second mechanism: corroborated.
	record(t, s, st, again, "code_changed", "hw.dll")
	if !s.Would(again) {
		t.Fatal("Would does not announce the ban Consider is about to make")
	}
	out, err := s.Consider(ctx, again)
	if err != nil || !out.Created || out.Ban == nil {
		t.Fatalf("corroborated evidence: %+v %v", out, err)
	}
	b := out.Ban
	if !b.Automatic() || !b.Temporary() || b.ExpiresAt.Sub(b.EffectiveAt) != DefaultDuration || b.Tier != int(analyzer.TierCorroborated) || b.Decision == "" || b.ConfirmedBy != "" {
		t.Fatalf("the ban: %+v", b)
	}
	if was, replayed, err := Replay(b.Decision); err != nil || !was.Same(replayed) || replayed.Action != ActionBan {
		t.Fatalf("the ban's decision does not replay: %v %+v", err, replayed)
	}
	if got, _ := s.Refused(ctx, "t1", "p1", "d1"); got == nil || len(e.calls) != 1 {
		t.Fatalf("the ban is not in effect: %+v %v", got, e.calls)
	}
	*now = b.ExpiresAt.Add(time.Second)
	if got, _ := s.Refused(ctx, "t1", "p1", "d1"); got != nil {
		t.Fatalf("an expired ban refuses the player: %+v", got)
	}
	if got, _ := st.GetBan(ctx, "t1", b.ID); got == nil || !got.Expired(*now) || got.Lifted() {
		t.Fatalf("the expired ban is not history: %+v", got)
	}
}

// The store itself refuses a ban by the gateway that has no end, whoever asks.
func TestStoreRefusesAutomaticBanWithoutEnd(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemory()
	b := &store.Ban{TenantID: "t1", Ref: "CW-TEST-0001", PlayerHash: "p1", BannedBy: store.BanAutomatic, BannedAt: t0, EffectiveAt: t0}
	if err := st.AddBan(ctx, b); !errors.Is(err, store.ErrAutomaticWithoutEnd) {
		t.Fatalf("an automatic ban without an end: %v", err)
	}
	b.ExpiresAt = t0.Add(store.MaxAutomaticBan + time.Hour)
	if err := st.AddBan(ctx, b); !errors.Is(err, store.ErrAutomaticWithoutEnd) {
		t.Fatalf("an automatic ban beyond the limit: %v", err)
	}
	if _, err := st.ReviewBan(ctx, "t1", 1, store.BanAutomatic, t0, &time.Time{}, ""); err == nil {
		t.Fatal("the gateway confirmed a ban as its own reviewer")
	}
}

// Under review the gateway proposes and bans nobody; a reviewer approves or rejects.
func TestReviewPolicyProposes(t *testing.T) {
	ctx := context.Background()
	s, st, e, _ := withPolicy(t, ModeReview, analyzer.TierStrong)
	record(t, s, st, sess, "mapped_image", "x")
	out, err := s.Consider(ctx, sess)
	if err != nil || out.Ban != nil || out.Proposal == nil || out.Decision.Action != ActionPropose || s.Would(sess) {
		t.Fatalf("review: %+v %v", out, err)
	}
	if got, _ := s.Refused(ctx, "t1", "p1", "d1"); got != nil || len(e.calls) != 0 {
		t.Fatalf("a proposal refused the player or ended a session: %+v %v", got, e.calls)
	}
	// More evidence does not make a second proposal.
	record(t, s, st, sess, "code_changed", "y")
	if _, err := s.Consider(ctx, sess); err != nil {
		t.Fatal(err)
	}
	open, _ := st.ListBanProposals(ctx, "t1", store.ProposalOpen, 0)
	if len(open) != 1 || open[0].PlayerHash != "p1" || open[0].Decision == "" {
		t.Fatalf("proposals: %+v", open)
	}
	if _, err := s.Reject(ctx, "t1", open[0].ID, "rev", ""); !errors.Is(err, ErrNoteRequired) {
		t.Fatalf("a rejection without a note: %v", err)
	}
	if _, _, err := s.Approve(ctx, "other-studio", open[0].ID, Request{By: "rex"}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("another studio approved the proposal: %v", err)
	}
	b, p, err := s.Approve(ctx, "t1", open[0].ID, Request{By: "rev", Duration: 24 * time.Hour})
	if err != nil || b == nil || b.BannedBy != "rev" || !b.Temporary() || p.State != store.ProposalApproved || p.BanRef != b.Ref || len(e.calls) != 1 {
		t.Fatalf("approve: %+v %+v %v", b, p, err)
	}
	if _, _, err := s.Approve(ctx, "t1", open[0].ID, Request{By: "rev"}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a proposal was approved twice: %v", err)
	}

	// A rejected proposal bans nobody.
	other := store.Session{SessionID: "s9", TenantID: "t1", PlayerHash: "p9", DeviceID: "d9", Bound: true}
	record(t, s, st, other, "mapped_image", "z")
	out, _ = s.Consider(ctx, other)
	rej, err := s.Reject(ctx, "t1", out.Proposal.ID, "rev", "a known mod, seen on video")
	if err != nil || rej.State != store.ProposalRejected || rej.Note == "" {
		t.Fatalf("reject: %+v %v", rej, err)
	}
	if got, _ := s.Refused(ctx, "t1", "p9", "d9"); got != nil {
		t.Fatalf("a rejected proposal banned: %+v", got)
	}
}

// A person's ban has an end by default. One without an end needs strong evidence on
// record; without it only an admin can make it, and the reason is kept with the ban.
func TestPermanentBanNeedsEvidenceOrOverride(t *testing.T) {
	ctx := context.Background()
	s, st, _, now := withPolicy(t, ModeOff, analyzer.TierCorroborated)
	// Suspicious and statistical evidence only.
	for _, rule := range []string{"angle_snap", "headshot_rate", "information_leak", "debugger", "overlay_window", "scanner_stalled", "driver_unsigned"} {
		record(t, s, st, sess, rule, "x")
	}
	if _, _, err := s.Ban(ctx, Request{Session: sess, By: "rev", Permanent: true}); !errors.Is(err, ErrNeedsEvidence) {
		t.Fatalf("a permanent ban on uncertain evidence: %v", err)
	}
	if _, _, err := s.Ban(ctx, Request{Session: sess, By: "rev", Permanent: true, Override: "I am sure"}); !errors.Is(err, ErrNeedsEvidence) {
		t.Fatalf("a reviewer overrode: %v", err)
	}
	if _, _, err := s.Ban(ctx, Request{Session: sess, By: "ada", Admin: true, Permanent: true}); !errors.Is(err, ErrNeedsEvidence) {
		t.Fatalf("an admin overrode without a reason: %v", err)
	}
	if list, _ := st.ListBans(ctx, "t1", 0); len(list) != 0 {
		t.Fatalf("a refused ban was stored: %+v", list)
	}
	if _, _, err := s.Ban(ctx, Request{Session: sess, By: store.BanAutomatic}); !errors.Is(err, ErrNoReviewer) {
		t.Fatalf("the gateway banned as a person: %v", err)
	}
	// The same reviewer can ban with an end: a person's judgement, for a time.
	b, created, err := s.Ban(ctx, Request{Session: sess, By: "rev", Reason: "seen on video"})
	if err != nil || !created || !b.Temporary() || b.ExpiresAt.Sub(*now) != DefaultDuration || b.OverrideReason != "" {
		t.Fatalf("a temporary ban: %+v %v", b, err)
	}
	if _, _, err := s.Lift(ctx, "t1", b.ID, "rev", "test"); err != nil {
		t.Fatal(err)
	}
	// The admin's override is made, and says so.
	b, created, err = s.Ban(ctx, Request{Session: sess, By: "ada", Admin: true, Permanent: true, Override: "caught on stream, case 4711"})
	if err != nil || !created || b.Temporary() || b.OverrideReason != "caught on stream, case 4711" || b.Tier >= int(analyzer.TierStrong) {
		t.Fatalf("the override: %+v %v", b, err)
	}

	// With strong evidence on record a reviewer's permanent ban needs no override.
	other := store.Session{SessionID: "s9", TenantID: "t1", PlayerHash: "p9", DeviceID: "d9"}
	record(t, s, st, other, "known_cheat", "x")
	b, _, err = s.Ban(ctx, Request{Session: other, By: "rev", Permanent: true})
	if err != nil || b.Temporary() || b.OverrideReason != "" || b.Tier != int(analyzer.TierStrong) {
		t.Fatalf("a permanent ban on strong evidence: %+v %v", b, err)
	}
}

// A reviewer confirms the gateway's ban; it keeps its end unless the reviewer sets
// another, and it gets none without strong evidence or an override.
func TestConfirm(t *testing.T) {
	ctx := context.Background()
	s, _, _, now := withPolicy(t, ModeEnforce, analyzer.TierStrong)
	b := s.found(sess, "mapped_image", "x").Ban
	if _, err := s.Confirm(ctx, "t1", b.ID, Request{}); !errors.Is(err, ErrNoReviewer) {
		t.Fatalf("confirmed by nobody: %v", err)
	}
	got, err := s.Confirm(ctx, "t1", b.ID, Request{By: "rev"})
	if err != nil || got.ConfirmedBy != "rev" || !got.ExpiresAt.Equal(b.ExpiresAt) || !got.Automatic() {
		t.Fatalf("confirm: %+v %v", got, err)
	}
	got, err = s.Confirm(ctx, "t1", b.ID, Request{By: "rev", Duration: 30 * 24 * time.Hour})
	if err != nil || !got.ExpiresAt.Equal(now.Add(30*24*time.Hour)) {
		t.Fatalf("extend: %+v %v", got, err)
	}
	got, err = s.Confirm(ctx, "t1", b.ID, Request{By: "rev", Permanent: true})
	if err != nil || got.Temporary() {
		t.Fatalf("no end on strong evidence: %+v %v", got, err)
	}
	// A person's ban of a player the gateway banned confirms that ban.
	other := store.Session{SessionID: "s9", TenantID: "t1", PlayerHash: "p9", DeviceID: "d9"}
	auto := s.found(other, "mapped_image", "y").Ban
	same, created, err := s.Ban(ctx, Request{Session: other, By: "rev", Duration: 24 * time.Hour})
	if err != nil || created || same.ID != auto.ID || same.ConfirmedBy != "rev" || !same.ExpiresAt.Equal(now.Add(24*time.Hour)) {
		t.Fatalf("a person's ban over the gateway's: %+v created=%v %v", same, created, err)
	}
	// The evidence is gone (expired) and the ban was made on less: no end without an override.
	third := store.Session{SessionID: "s7", TenantID: "t1", PlayerHash: "p7", DeviceID: "d7"}
	weak, _, _ := s.Ban(ctx, Request{Session: third, By: "rev"})
	if _, err := s.Confirm(ctx, "t1", weak.ID, Request{By: "rev", Permanent: true}); !errors.Is(err, ErrNeedsEvidence) {
		t.Fatalf("a ban on judgement was made permanent: %v", err)
	}
	if got, err := s.Confirm(ctx, "t1", weak.ID, Request{By: "ada", Admin: true, Permanent: true, Override: "case 12"}); err != nil || got.Temporary() || got.OverrideReason != "case 12" {
		t.Fatalf("the admin's override on confirm: %+v %v", got, err)
	}
}

// An appeal is filed for the banned player only, once while it is open, and is decided
// with a note by somebody who did not make or confirm the ban, unless that is an admin.
// Overturning it lifts the ban.
func TestAppeals(t *testing.T) {
	ctx := context.Background()
	s, st, _, now := withPolicy(t, ModeOff, analyzer.TierCorroborated)
	b, _, err := s.Ban(ctx, Request{Session: sess, By: "rev", Reason: "seen on video"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Appeal(ctx, "t1", b.Ref, "somebody-else", "let me in"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("another player appealed the ban: %v", err)
	}
	if _, _, err := s.Appeal(ctx, "other-studio", b.Ref, "p1", "x"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("an appeal through another studio: %v", err)
	}
	a, created, err := s.Appeal(ctx, "t1", b.Ref, "p1", "I was not even playing that day")
	if err != nil || !created || a.State != store.AppealOpen {
		t.Fatalf("appeal: %+v %v", a, err)
	}
	if again, created, err := s.Appeal(ctx, "t1", b.Ref, "p1", "again"); err != nil || created || again.ID != a.ID {
		t.Fatalf("a second appeal while one is open: %+v created=%v %v", again, created, err)
	}
	if got, err := s.AppealOf(ctx, "t1", b.Ref, "p1"); err != nil || got.ID != a.ID {
		t.Fatalf("AppealOf: %+v %v", got, err)
	}
	if _, err := s.AppealOf(ctx, "t1", b.Ref, "somebody-else"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("another player read the appeal: %v", err)
	}
	if _, _, err := s.DecideAppeal(ctx, "t1", a.ID, "rev", false, false, "I stand by it"); !errors.Is(err, ErrSameReviewer) {
		t.Fatalf("the reviewer who banned decided the appeal: %v", err)
	}
	if _, _, err := s.DecideAppeal(ctx, "t1", a.ID, "bea", false, true, ""); !errors.Is(err, ErrNoteRequired) {
		t.Fatalf("an appeal decided without a note: %v", err)
	}
	done, _, err := s.DecideAppeal(ctx, "t1", a.ID, "bea", false, false, "the replay shows it")
	if err != nil || done.State != store.AppealUpheld || done.DecidedBy != "bea" {
		t.Fatalf("uphold: %+v %v", done, err)
	}
	if got, _ := s.Refused(ctx, "t1", "p1", "d1"); got == nil {
		t.Fatal("an upheld appeal lifted the ban")
	}
	// Not again the next minute; after the cooldown, yes.
	if _, _, err := s.Appeal(ctx, "t1", b.Ref, "p1", "again"); !errors.Is(err, ErrAppealTooSoon) {
		t.Fatalf("an appeal right after one was upheld: %v", err)
	}
	// The ban is temporary: make it outlast the cooldown first.
	if _, err := s.Confirm(ctx, "t1", b.ID, Request{By: "rev", Duration: 30 * 24 * time.Hour}); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(AppealCooldown + time.Hour)
	second, created, err := s.Appeal(ctx, "t1", b.Ref, "p1", "new proof")
	if err != nil || !created {
		t.Fatalf("an appeal after the cooldown: %+v %v", second, err)
	}
	// The admin who is also the one who banned may decide; it lifts the ban.
	done, lifted, err := s.DecideAppeal(ctx, "t1", second.ID, "rev", true, true, "the proof holds")
	if err != nil || done.State != store.AppealOverturned || lifted == nil || !lifted.Lifted() {
		t.Fatalf("overturn: %+v %+v %v", done, lifted, err)
	}
	if got, _ := s.Refused(ctx, "t1", "p1", "d1"); got != nil {
		t.Fatalf("an overturned ban still refuses: %+v", got)
	}
	if _, _, err := s.Appeal(ctx, "t1", b.Ref, "p1", "x"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("an appeal against a lifted ban: %v", err)
	}
	_ = st
}

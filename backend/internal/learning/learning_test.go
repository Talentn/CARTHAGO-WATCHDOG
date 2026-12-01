package learning

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"carthago/backend/internal/bans"
	"carthago/backend/internal/bans/banstest"
	"carthago/backend/internal/store"
)

type fixture struct {
	t    *testing.T
	st   *store.Memory
	bans *bans.Service
	now  time.Time
}

func newFixture(t *testing.T) *fixture {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	f := &fixture{t: t, st: store.NewMemory(), now: time.UnixMilli(1_700_000_000_000).UTC()}
	f.bans = bans.New(f.st, log)
	f.bans.Now = func() time.Time { return f.now }
	if err := f.bans.SetPolicy(banstest.EnforceOnStrong()); err != nil {
		t.Fatal(err)
	}
	l := NewLabeler(f.st, log)
	l.Now = func() time.Time { return f.now }
	f.bans.AddHook(l)
	return f
}

func (f *fixture) session(id, player string, age time.Duration) store.Session {
	f.t.Helper()
	s := store.Session{SessionID: id, TenantID: "demo", PlayerHash: player, DeviceID: "dev-" + player, CreatedAt: f.now.Add(-age), ExpiresAt: f.now.Add(time.Hour)}
	if err := f.st.PutSession(context.Background(), &s); err != nil {
		f.t.Fatal(err)
	}
	return s
}

func (f *fixture) label(id string) *store.SessionLabel {
	l, err := f.st.GetSessionLabel(context.Background(), "demo", id)
	if err != nil {
		return nil
	}
	return l
}

// module stores the evidence of one loaded file. bits: signature state, path class << 8.
func (f *fixture) module(session, player, name, sum string, bits int) {
	f.t.Helper()
	raw := fmt.Sprintf(`{"code":"FINDING_CODE_MODULE_SIGNATURE","b":"%#x","detail":%q,"sha256":%q}`, 0x30000|bits, name, sum)
	if err := f.st.AddEvidence(context.Background(), []store.Evidence{{TenantID: "demo", PlayerHash: player, SessionID: session, Source: store.SourceClient,
		Rule: "module", Summary: name, Raw: raw, ObservedAt: f.now}}); err != nil {
		f.t.Fatal(err)
	}
}

// An automatic ban labels the session it was made from and the account's other sessions
// of the last 30 days; a session a reviewer labelled keeps that label; lifting the ban
// removes the ban's labels and nothing else.
func TestBanLabelsFollowTheBan(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.session("old", "max", 40*24*time.Hour)
	f.session("mid", "max", 10*24*time.Hour)
	f.session("reviewed", "max", 5*24*time.Hour)
	now := f.session("now", "max", time.Minute)
	f.session("other", "zed", time.Minute)
	if err := f.st.SetSessionLabel(ctx, &store.SessionLabel{TenantID: "demo", SessionID: "reviewed", PlayerHash: "max", Label: store.LabelCleared, Reviewer: "rev", LabelledAt: f.now}, store.LabelSet, ""); err != nil {
		t.Fatal(err)
	}
	// A known cheat file and rewritten code: two mechanisms, which is what an automatic
	// ban has to rest on before anything is learned from it without a person.
	banstest.Found(t, f.st, f.bans, now, "known_cheat", "code_changed")
	b, err := f.st.StandingBan(ctx, "demo", "max", "", f.now)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"now", "mid"} {
		l := f.label(id)
		if l == nil || l.Label != store.LabelConfirmedCheat || l.Source != store.LabelSourceBan || l.BanRef != b.Ref || l.CheatType != "client_tampering" || l.Reviewer != "ban "+b.Ref || l.PlayerHash != "max" {
			t.Fatalf("session %s: %+v", id, l)
		}
	}
	if f.label("old") != nil || f.label("other") != nil {
		t.Fatal("a session older than 30 days, or another account's, was labelled")
	}
	if l := f.label("reviewed"); l == nil || l.Label != store.LabelCleared || l.Source != "" {
		t.Fatalf("the reviewer's label: %+v", l)
	}
	// A reviewer changes one of the ban's labels: it is the reviewer's from then on.
	if err := f.st.SetSessionLabel(ctx, &store.SessionLabel{TenantID: "demo", SessionID: "mid", PlayerHash: "max", Label: store.LabelConfirmedCheat, Reviewer: "rev", LabelledAt: f.now}, store.LabelSet, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.bans.Lift(ctx, "demo", b.ID, "ada", "false alarm"); err != nil {
		t.Fatal(err)
	}
	if f.label("now") != nil {
		t.Fatal("the ban's label outlived the ban")
	}
	if f.label("mid") == nil || f.label("reviewed") == nil {
		t.Fatal("lifting the ban removed a reviewer's label")
	}
	trail, _ := f.st.ListLabelAudit(ctx, "demo", "now", 10)
	if len(trail) != 2 || trail[0].Action != store.LabelRemove || trail[1].Action != store.LabelSet || trail[1].Reviewer != "ban "+b.Ref {
		t.Fatalf("label history: %+v", trail)
	}
}

// A person's ban labels only when the session holds certain evidence; the label then has
// the category the person chose. A ban on judgement alone labels nothing.
func TestManualBanLabelsOnCertainEvidenceOnly(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	hunch, proven := f.session("hunch", "ann", time.Minute), f.session("proven", "bob", time.Minute)
	if err := f.st.AddEvidence(ctx, []store.Evidence{
		{TenantID: "demo", PlayerHash: "ann", SessionID: "hunch", Source: store.SourceGameplay, Rule: "aim_snap", Severity: 3, Summary: "snaps", ObservedAt: f.now},
		// A certain rule below high severity is not certain evidence.
		{TenantID: "demo", PlayerHash: "ann", SessionID: "hunch", Source: store.SourceClient, Rule: "foreign_module", Severity: 1, Integrity: true, Summary: "low", ObservedAt: f.now},
		{TenantID: "demo", PlayerHash: "bob", SessionID: "proven", Source: store.SourceClient, Rule: "renderer_replaced", Severity: 3, Integrity: true, Summary: "renderer", ObservedAt: f.now},
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.bans.Ban(ctx, bans.Request{Session: hunch, By: "rev", Reason: "looks off", Rule: "aim_assistance"}); err != nil {
		t.Fatal(err)
	}
	if f.label("hunch") != nil {
		t.Fatal("a ban without certain evidence labelled the session")
	}
	if _, _, err := f.bans.Ban(ctx, bans.Request{Session: proven, By: "rev", Rule: "wallhack_information"}); err != nil {
		t.Fatal(err)
	}
	if l := f.label("proven"); l == nil || l.Source != store.LabelSourceBan || l.CheatType != "wallhack_information" {
		t.Fatalf("a ban on certain evidence: %+v", l)
	}
}

// A file is proposed when it is not validly signed, at least the studio's number of
// banned accounts loaded it, and no account that is not banned did. Known and dismissed
// files are not proposed, and a lifted ban no longer counts.
func TestProposals(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	wall, game, signed, solo := strings.Repeat("aa", 32), strings.Repeat("bb", 32), strings.Repeat("cc", 32), strings.Repeat("dd", 32)
	const unsigned, valid, gameDir = 2, 1, 1 << 8
	for _, p := range []string{"max", "nia", "zed"} {
		f.session("s-"+p, p, time.Minute)
	}
	f.module("s-max", "max", "wall.dll", wall, unsigned)
	f.module("s-max2", "max", "wall.dll", wall, unsigned)
	f.module("s-nia", "nia", "d3d9x.dll", wall, unsigned)
	for _, p := range []string{"max", "nia", "zed"} {
		f.module("s-"+p, p, "client.dll", game, unsigned|gameDir)
	}
	f.module("s-max", "max", "overlay.dll", signed, valid)
	f.module("s-nia", "nia", "overlay.dll", signed, valid)
	f.module("s-max", "max", "esp.dll", solo, unsigned)
	list := func() *Proposals {
		t.Helper()
		p, err := FindProposals(ctx, f.st, "demo")
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if p := list(); len(p.List) != 0 || p.MinAccounts != 2 || p.Compared != 3 {
		t.Fatalf("nobody is banned: %+v", p)
	}
	for _, p := range []string{"max", "nia"} {
		banstest.Found(t, f.st, f.bans, store.Session{SessionID: "s-" + p, TenantID: "demo", PlayerHash: p}, "known_cheat")
	}
	p := list()
	if len(p.List) != 1 || p.Compared != 1 {
		t.Fatalf("two banned accounts: %+v", p)
	}
	if got := p.List[0]; got.SHA256 != wall || got.BannedAccounts != 2 || got.Sessions != 3 || got.Signature != "not signed" || strings.Join(got.Names, ",") != "wall.dll,d3d9x.dll" {
		t.Fatalf("proposal: %+v", got)
	}
	if p.Proposed(wall) == nil || p.Proposed(game) != nil {
		t.Fatal("Proposed")
	}
	// One PC, one account: with a threshold of 1 the file only max loaded is proposed too.
	f.st.SetCheatProposalAccounts(ctx, "demo", 1)
	if p := list(); len(p.List) != 2 || p.List[0].SHA256 != wall || p.List[1].SHA256 != solo {
		t.Fatalf("threshold 1: %+v", p.List)
	}
	f.st.DismissCheatProposal(ctx, "demo", solo, "rev", f.now)
	f.st.AddKnownCheat(ctx, &store.KnownCheat{TenantID: "demo", SHA256: wall, Name: "Wall", AddedBy: "rev", AddedAt: f.now})
	if p := list(); len(p.List) != 0 {
		t.Fatalf("known and dismissed files are still proposed: %+v", p.List)
	}
	// Another studio's bans and files are its own.
	if p, _ := FindProposals(ctx, f.st, "rival"); len(p.List) != 0 || p.Compared != 0 {
		t.Fatalf("another studio: %+v", p)
	}
	// With nia's ban lifted the game's file is still everybody's, and wall.dll, were it
	// not known by now, would have an account that is not banned.
	b, _ := f.st.StandingBan(ctx, "demo", "nia", "", f.now)
	f.bans.Lift(ctx, "demo", b.ID, "ada", "")
	known, _ := f.st.ListKnownCheats(ctx, "demo")
	f.st.RemoveKnownCheat(ctx, "demo", known[0].ID)
	if p := list(); len(p.List) != 0 || p.Compared != 2 {
		t.Fatalf("after a lift: %+v", p)
	}
}

// The shadow pool collects from entry: the caught player's recent sessions and every
// session until the end are labelled with the source "shadow", an account that joined
// through the device key is labelled from its joining session on and not back in time,
// the files of both count toward proposals, and a release takes all of it away.
func TestShadowPoolCollects(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if err := f.st.SetShadowPeriod(ctx, "demo", 48*time.Hour); err != nil {
		t.Fatal(err)
	}
	f.st.SetCheatProposalAccounts(ctx, "demo", 2)
	f.session("max-before", "max", 3*24*time.Hour)
	caught := f.session("max-caught", "max", time.Minute)
	f.session("alt-before", "alt", 2*24*time.Hour)
	f.session("zed-1", "zed", time.Minute)
	wall := strings.Repeat("a1", 32)
	const unsigned = 2
	f.module("max-caught", "max", "wall.dll", wall, unsigned)
	f.module("zed-1", "zed", "client.dll", strings.Repeat("c3", 32), unsigned)

	banstest.Found(t, f.st, f.bans, caught, "renderer_replaced", "code_changed")
	entry, err := f.bans.Pooled(ctx, "demo", "max")
	if err != nil || entry == nil {
		t.Fatalf("not in the pool: %v", err)
	}
	for _, id := range []string{"max-caught", "max-before"} {
		l := f.label(id)
		if l == nil || l.Label != store.LabelConfirmedCheat || l.Source != store.LabelSourceShadow || l.BanRef != entry.Ref || l.Reviewer != "shadow pool "+entry.Ref || l.CheatType != "client_tampering" {
			t.Fatalf("session %s: %+v", id, l)
		}
	}
	// A session the player starts while in the pool.
	f.now = f.now.Add(time.Hour)
	later := f.session("max-later", "max", 0)
	f.bans.Connected(ctx, later)
	if l := f.label("max-later"); l == nil || l.Source != store.LabelSourceShadow || l.BanRef != entry.Ref {
		t.Fatalf("a session started in the pool: %+v", l)
	}
	// Another account on the caught player's device key.
	alt := f.session("alt-joins", "alt", 0)
	alt.DeviceID = caught.DeviceID
	f.bans.Connected(ctx, alt)
	member, _ := f.bans.Pooled(ctx, "demo", "alt")
	if member == nil || member.ShadowOf != entry.Ref {
		t.Fatalf("the alternate account: %+v", member)
	}
	if l := f.label("alt-joins"); l == nil || l.Source != store.LabelSourceShadow || l.BanRef != member.Ref || l.CheatType != "" || !strings.Contains(l.Note, entry.Ref) {
		t.Fatalf("the joining session: %+v", l)
	}
	if f.label("alt-before") != nil {
		t.Fatal("the alternate account was labelled back in time")
	}
	next := f.session("alt-next", "alt", 0)
	f.bans.Connected(ctx, next)
	if l := f.label("alt-next"); l == nil || l.BanRef != member.Ref {
		t.Fatalf("the alternate account's next session: %+v", l)
	}
	if f.label("zed-1") != nil {
		t.Fatal("a player outside the pool was labelled")
	}

	// Their files count: two accounts of the pool loaded wall.dll and nobody else did.
	f.module("alt-joins", "alt", "wall.dll", wall, unsigned)
	p, err := FindProposals(ctx, f.st, "demo")
	if err != nil || len(p.List) != 1 || p.List[0].SHA256 != wall || p.List[0].BannedAccounts != 2 {
		t.Fatalf("proposals in the pool: %+v %v", p, err)
	}

	// The end of the period keeps the labels; they are the ban's.
	f.now = entry.EffectiveAt
	if n := f.bans.Sweep(ctx); n != 2 {
		t.Fatalf("landed %d", n)
	}
	if l := f.label("max-caught"); l == nil || l.Source != store.LabelSourceShadow {
		t.Fatalf("after the end: %+v", l)
	}
	// Lifting the ban afterwards removes them, the alternate account's too.
	if _, with, err := f.bans.Lift(ctx, "demo", entry.ID, "ada", "appeal"); err != nil || len(with) != 1 {
		t.Fatalf("lift: %+v %v", with, err)
	}
	for _, id := range []string{"max-caught", "max-before", "max-later", "alt-joins", "alt-next"} {
		if f.label(id) != nil {
			t.Fatalf("the label of %s outlived the release", id)
		}
	}
	if p, _ := FindProposals(ctx, f.st, "demo"); len(p.List) != 0 {
		t.Fatalf("proposals after the release: %+v", p.List)
	}
	history, _ := f.st.ListLabelAudit(ctx, "demo", "max-caught", 0)
	if len(history) != 2 {
		t.Fatalf("label history: %+v", history)
	}
}

// A ban the gateway made by itself on one strong observation teaches nothing until a
// reviewer has confirmed it: one wrong finding cannot write "confirmed cheating" into the
// training data. A reviewer's ban on judgement alone labels nothing either.
func TestUnreviewedBanOnOneObservationLabelsNothing(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.session("before", "max", 24*time.Hour)
	now := f.session("now", "max", time.Minute)
	out := banstest.Found(t, f.st, f.bans, now, "renderer_replaced")
	if out.Ban == nil || !out.Ban.Automatic() || out.Ban.Tier != 2 {
		t.Fatalf("the ban: %+v", out.Ban)
	}
	if f.label("now") != nil || f.label("before") != nil {
		t.Fatal("an unreviewed ban on one observation labelled sessions as confirmed cheating")
	}
	if _, err := f.bans.Confirm(ctx, "demo", out.Ban.ID, bans.Request{By: "rev"}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"now", "before"} {
		if l := f.label(id); l == nil || l.Label != store.LabelConfirmedCheat || l.Source != store.LabelSourceBan || l.BanRef != out.Ban.Ref {
			t.Fatalf("session %s after the reviewer confirmed the ban: %+v", id, l)
		}
	}
	// Lifting it takes the labels away again.
	if _, _, err := f.bans.Lift(ctx, "demo", out.Ban.ID, "rev", "a false alarm after all"); err != nil {
		t.Fatal(err)
	}
	if f.label("now") != nil || f.label("before") != nil {
		t.Fatal("the labels outlived the ban")
	}

	// A person's ban of a player with nothing strong on record.
	zed := f.session("zed-1", "zed", time.Minute)
	if _, _, err := f.bans.Ban(ctx, bans.Request{Session: zed, By: "rev", Reason: "a feeling", Rule: "aimbot"}); err != nil {
		t.Fatal(err)
	}
	if f.label("zed-1") != nil {
		t.Fatal("a ban on a reviewer's judgement alone labelled the session")
	}
}

// One unbanned throwaway account, an unbanned cheater with integrity findings, or a tiny
// share of established clean accounts within the ratio must not block a known-cheat
// proposal, while a real game file loaded by established clean accounts stays excluded.
func TestProposalsUseRatioOverEstablishedCleanAccounts(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	const unsigned = 2
	wall := strings.Repeat("1a", 32)
	common := strings.Repeat("2b", 32)
	borderline := strings.Repeat("3c", 32)

	// 20 established clean accounts (each with EstablishedCleanSessions sessions, no high
	// findings) all load common.dll.
	for i := range 20 {
		p := "clean-" + string(rune('a'+i))
		for s := range EstablishedCleanSessions {
			sid := p + "-" + string(rune('0'+s))
			f.session(sid, p, time.Duration(s+1)*time.Hour)
			f.module(sid, p, "common.dll", common, unsigned)
		}
	}
	// 4 banned accounts load wall.dll, common.dll, and borderline.dll.
	for _, p := range []string{"c1", "c2", "c3", "c4"} {
		sess := f.session("s-"+p, p, time.Minute)
		f.module("s-"+p, p, "wall.dll", wall, unsigned)
		f.module("s-"+p, p, "common.dll", common, unsigned)
		f.module("s-"+p, p, "border.dll", borderline, unsigned)
		banstest.Found(t, f.st, f.bans, sess, "known_cheat")
	}

	// Attack 1: 5 fresh throwaway accounts (1 session each) load wall.dll to try to veto it.
	for i := range 5 {
		p := "throw-" + string(rune('0'+i))
		f.session("s-"+p, p, time.Minute)
		f.module("s-"+p, p, "wall.dll", wall, unsigned)
	}
	// Attack 2: an unbanned cheater with 5 sessions and a high-severity integrity finding
	// also loads wall.dll.
	for s := range EstablishedCleanSessions {
		sid := "unbanned-cheat-" + string(rune('0'+s))
		f.session(sid, "unbanned-cheat", time.Duration(s+1)*time.Hour)
		f.module(sid, "unbanned-cheat", "wall.dll", wall, unsigned)
	}
	_ = f.st.AddEvidence(ctx, []store.Evidence{{
		TenantID: "demo", PlayerHash: "unbanned-cheat", SessionID: "unbanned-cheat-0",
		Source: store.SourceClient, Rule: "code_patch", Severity: 4, Score: 0.9, Integrity: true, ObservedAt: f.now,
	}})

	// 1 established clean account out of 20 (5% prevalence, 4/5 = 80% banned share) loads
	// wall.dll: still within the ratio, so wall.dll is still proposed with CleanAccounts=1.
	f.module("clean-a-0", "clean-a", "wall.dll", wall, unsigned)

	// 2 established clean accounts out of 20 (10% > 5%, and 4/6 = 66.7% < 80%) load
	// border.dll: must NOT be proposed.
	f.module("clean-a-0", "clean-a", "border.dll", borderline, unsigned)
	f.module("clean-b-0", "clean-b", "border.dll", borderline, unsigned)

	props, err := FindProposals(ctx, f.st, "demo")
	if err != nil {
		t.Fatal(err)
	}
	if props.EstablishedClean != 20 {
		t.Fatalf("established clean = %d, want 20", props.EstablishedClean)
	}
	wp := props.Proposed(wall)
	if wp == nil || wp.BannedAccounts != 4 || wp.CleanAccounts != 1 {
		t.Fatalf("wall.dll should be proposed despite throwaways, unbanned cheater, and 1/20 clean: %+v", wp)
	}
	if props.Proposed(common) != nil {
		t.Fatal("common.dll loaded by all 20 established clean accounts must not be proposed")
	}
	if props.Proposed(borderline) != nil {
		t.Fatal("border.dll loaded by 2/20 established clean accounts (66.7% banned) must not be proposed")
	}
}

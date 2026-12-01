package learning_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/bans"
	"carthago/backend/internal/bans/banstest"
	"carthago/backend/internal/learning"
	"carthago/backend/internal/oracle/analyst"
	"carthago/backend/internal/oracle/tune"
	"carthago/backend/internal/store"
)

// trainingFixture is a ban service with the labeler on it, and the two ends a label can
// reach: the export `carthago-oracle export` writes and the rows `train -labelled` reads
// from it.
type trainingFixture struct {
	t    *testing.T
	st   *store.Memory
	bans *bans.Service
	now  time.Time
}

func newTrainingFixture(t *testing.T) *trainingFixture {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	f := &trainingFixture{t: t, st: store.NewMemory(), now: time.UnixMilli(1_700_000_000_000).UTC()}
	f.bans = bans.New(f.st, log)
	f.bans.Now = func() time.Time { return f.now }
	if err := f.bans.SetPolicy(banstest.EnforceOnStrong()); err != nil {
		t.Fatal(err)
	}
	l := learning.NewLabeler(f.st, log)
	l.Now = func() time.Time { return f.now }
	f.bans.AddHook(l)
	return f
}

func (f *trainingFixture) session(id, player string, age time.Duration) store.Session {
	f.t.Helper()
	s := store.Session{SessionID: id, TenantID: "demo", PlayerHash: player, DeviceID: "dev-" + player, State: store.SessionClosed, CreatedAt: f.now.Add(-age), ExpiresAt: f.now.Add(time.Hour)}
	if err := f.st.PutSession(context.Background(), &s); err != nil {
		f.t.Fatal(err)
	}
	return s
}

// training exports the studio's labels and reads the export back the way the trainer
// does. It returns what the export counted and what a retraining run would use.
func (f *trainingFixture) training() (tune.Stats, tune.Used) {
	f.t.Helper()
	rows, _, stats, err := tune.Export(context.Background(), f.st, analyst.NewPseudonymiser([]byte("0123456789abcdef0123456789abcdef")), "demo", nil, analyst.DefaultPrompts())
	if err != nil {
		f.t.Fatal(err)
	}
	var file bytes.Buffer
	if err := tune.WriteJSONL(&file, rows); err != nil {
		f.t.Fatal(err)
	}
	read, used, err := tune.ReadLabelled(&file)
	if err != nil {
		f.t.Fatal(err)
	}
	if len(read) != used.Sessions() || stats.FromBans != used.FromBans {
		f.t.Fatalf("the export and the trainer disagree: %+v, %+v, %d rows", stats, used, len(read))
	}
	return stats, used
}

// No label a ban made reaches an export or a retraining run unless the ban rests on
// corroborated evidence or a reviewer has confirmed it, and lifting the ban takes its
// labels out of both again. The honest sessions of a framed account are what is at
// stake: the ban reaches 30 days back.
func TestBanLabelsReachTrainingOnlyWithCorroborationOrReview(t *testing.T) {
	f := newTrainingFixture(t)
	ctx := context.Background()
	f.session("max-before", "max", 24*time.Hour)
	caught := f.session("max-now", "max", time.Minute)

	// The gateway bans by itself on one strong observation. Nobody has looked at it.
	out := banstest.Found(t, f.st, f.bans, caught, "renderer_replaced")
	if out.Ban == nil || !out.Ban.Automatic() || analyzer.Tier(out.Ban.Tier) != analyzer.TierStrong {
		t.Fatalf("the ban: %+v", out.Ban)
	}
	if stats, used := f.training(); stats.Labels != 0 || used.Sessions() != 0 {
		t.Fatalf("an unreviewed ban on one observation reached the training data: %+v, %+v", stats, used)
	}
	// A label that names this ban and is in the store all the same, as a gateway from
	// before this rule wrote it, is held back by the export itself.
	stale := &store.SessionLabel{TenantID: "demo", SessionID: "max-before", PlayerHash: "max", Label: store.LabelConfirmedCheat, CheatType: "client_tampering",
		Reviewer: "ban " + out.Ban.Ref, LabelledAt: f.now, Source: store.LabelSourceBan, BanRef: out.Ban.Ref}
	if err := f.st.SetSessionLabel(ctx, stale, store.LabelSet, ""); err != nil {
		t.Fatal(err)
	}
	if stats, used := f.training(); stats.Labels != 0 || stats.Held != 1 || used.Sessions() != 0 {
		t.Fatalf("a stale label of an unreviewed ban reached the training data: %+v, %+v", stats, used)
	}

	// A reviewer confirms the ban: its labels are written and exported.
	if _, err := f.bans.Confirm(ctx, "demo", out.Ban.ID, bans.Request{By: "rev"}); err != nil {
		t.Fatal(err)
	}
	if stats, used := f.training(); stats.Labels != 2 || stats.FromBans != 2 || stats.Held != 0 || used.Cheating != 2 || used.FromBans != 2 {
		t.Fatalf("after the reviewer confirmed the ban: %+v, %+v", stats, used)
	}

	// The ban is lifted: nothing of it is left in the export or in what a run reads.
	if _, _, err := f.bans.Lift(ctx, "demo", out.Ban.ID, "rev", "a false alarm after all"); err != nil {
		t.Fatal(err)
	}
	if stats, used := f.training(); stats.Labels != 0 || stats.Held != 0 || used.Sessions() != 0 {
		t.Fatalf("the labels of a lifted ban are still in the training data: %+v, %+v", stats, used)
	}
	// Were the removal of a label to fail, the export still leaves it out.
	if err := f.st.SetSessionLabel(ctx, stale, store.LabelSet, ""); err != nil {
		t.Fatal(err)
	}
	if stats, used := f.training(); stats.Labels != 0 || stats.Held != 1 || used.Sessions() != 0 {
		t.Fatalf("a label left behind by a lifted ban reached the training data: %+v, %+v", stats, used)
	}

	// Corroborated evidence, two independent mechanisms, labels without a person, and
	// lifting that ban removes its labels too.
	f.session("zed-before", "zed", 48*time.Hour)
	second := banstest.Found(t, f.st, f.bans, f.session("zed-now", "zed", time.Minute), "known_cheat", "code_changed")
	if second.Ban == nil || analyzer.Tier(second.Ban.Tier) < analyzer.TierCorroborated || second.Ban.ConfirmedBy != "" {
		t.Fatalf("the corroborated ban: %+v", second.Ban)
	}
	if stats, used := f.training(); stats.FromBans != 2 || used.Cheating != 2 || used.FromBans != 2 {
		t.Fatalf("a ban on corroborated evidence: %+v, %+v", stats, used)
	}
	if _, _, err := f.bans.Lift(ctx, "demo", second.Ban.ID, "rev", "appeal upheld"); err != nil {
		t.Fatal(err)
	}
	if stats, used := f.training(); stats.Labels != 0 || used.Sessions() != 0 {
		t.Fatalf("after the corroborated ban was lifted: %+v, %+v", stats, used)
	}

	// A label that names a ban nobody has on record is not learned from either, while a
	// reviewer's own label always is.
	orphan := &store.SessionLabel{TenantID: "demo", SessionID: "zed-now", PlayerHash: "zed", Label: store.LabelConfirmedCheat, Reviewer: "ban CW-NONE-NONE",
		LabelledAt: f.now, Source: store.LabelSourceBan, BanRef: "CW-NONE-NONE"}
	own := &store.SessionLabel{TenantID: "demo", SessionID: "zed-before", PlayerHash: "zed", Label: store.LabelCleared, Reviewer: "rev", LabelledAt: f.now}
	for _, l := range []*store.SessionLabel{orphan, own} {
		if err := f.st.SetSessionLabel(ctx, l, store.LabelSet, ""); err != nil {
			t.Fatal(err)
		}
	}
	if stats, used := f.training(); stats.Labels != 1 || stats.Held != 2 || used.Clean != 1 || used.Cheating != 0 || used.FromBans != 0 {
		t.Fatalf("an orphaned ban label and a reviewer's label: %+v, %+v", stats, used)
	}
}

// Teaches is the one rule both the labeler and the export go by.
func TestTeaches(t *testing.T) {
	at := time.UnixMilli(1_700_000_000_000).UTC()
	auto := func(tier analyzer.Tier, confirmedBy string) *store.Ban {
		return &store.Ban{BannedBy: store.BanAutomatic, Tier: int(tier), ConfirmedBy: confirmedBy, ExpiresAt: at.Add(time.Hour)}
	}
	lifted := auto(analyzer.TierConclusive, "rev")
	lifted.LiftedAt = at
	for name, c := range map[string]struct {
		ban  *store.Ban
		want bool
	}{
		"no ban":                             {nil, false},
		"automatic, suspicious":              {auto(analyzer.TierSuspicious, ""), false},
		"automatic, strong, unreviewed":      {auto(analyzer.TierStrong, ""), false},
		"automatic, strong, confirmed":       {auto(analyzer.TierStrong, "rev"), true},
		"automatic, suspicious, confirmed":   {auto(analyzer.TierSuspicious, "rev"), false},
		"automatic, corroborated":            {auto(analyzer.TierCorroborated, ""), true},
		"automatic, conclusive":              {auto(analyzer.TierConclusive, ""), true},
		"a reviewer's ban":                   {&store.Ban{BannedBy: "rev"}, true},
		"lifted, once confirmed, conclusive": {lifted, false},
	} {
		if got := learning.Teaches(c.ban); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

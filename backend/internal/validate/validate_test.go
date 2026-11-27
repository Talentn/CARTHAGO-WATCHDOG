package validate

import (
	"math"
	"reflect"
	"testing"

	"google.golang.org/protobuf/proto"

	"carthago/backend/internal/analyzer"
)

func TestTheSameSeedGivesTheSameMatch(t *testing.T) {
	s, _ := ScenarioNamed("connection_stalls")
	a, b := s.Match(7, AimSnap), s.Match(7, AimSnap)
	if len(a) != len(b) || len(a) < 2 {
		t.Fatalf("batches: %d and %d", len(a), len(b))
	}
	for i := range a {
		if !proto.Equal(a[i], b[i]) {
			t.Fatalf("batch %d differs between two builds of one seed", i)
		}
	}
	if proto.Equal(a[1], s.Match(8, AimSnap)[1]) {
		t.Fatal("another seed gave the same match")
	}
}

func TestEveryBatchOfEveryScenarioIsOneTheGatewayAccepts(t *testing.T) {
	names := map[string]bool{}
	for _, s := range Scenarios() {
		if names[s.Name] || s.About == "" {
			t.Fatalf("scenario %q: named twice, or not described", s.Name)
		}
		names[s.Name] = true
		s.Seconds = 90
		for _, c := range append([]Cheat{Honest}, Cheats...) {
			for i, b := range s.Match(3, c) {
				if err := analyzer.CheckBatch(b); err != nil {
					t.Fatalf("%s, %s, batch %d: %v", s.Name, c, i, err)
				}
			}
		}
	}
	for _, c := range Cheats {
		found := false
		for _, r := range analyzer.GameplayRules {
			found = found || r == RuleFor[c]
		}
		if !found {
			t.Fatalf("tell %s has no rule", c)
		}
	}
}

func TestARunCountsTheSameWhateverTheOrder(t *testing.T) {
	s, _ := ScenarioNamed("bots")
	s.Seconds = 120
	a, b := RunHonest(s, analyzer.Defaults(), nil, 12, 5), RunHonest(s, analyzer.Defaults(), nil, 12, 5)
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("two runs of one seed differ:\n%+v\n%+v", a, b)
	}
	if a.Players != 12*4 {
		t.Fatalf("player-matches = %d, want 48: bots are not players", a.Players)
	}
}

func TestBounds(t *testing.T) {
	// No event in n trials: the bound is 1 - 0.05^(1/n), about 3/n.
	for _, n := range []int{10, 300, 3000} {
		want := 1 - math.Pow(0.05, 1/float64(n))
		if got := UpperBound(0, n); math.Abs(got-want) > 1e-9 {
			t.Errorf("UpperBound(0, %d) = %g, want %g", n, got, want)
		}
	}
	// Tabulated Clopper-Pearson one-sided 95% bounds.
	if got := UpperBound(3, 100); math.Abs(got-0.0757) > 5e-4 {
		t.Errorf("UpperBound(3, 100) = %g, want 0.0757", got)
	}
	if got := LowerBound(100, 100); math.Abs(got-math.Pow(0.05, 0.01)) > 1e-9 {
		t.Errorf("LowerBound(100, 100) = %g", got)
	}
	if UpperBound(0, 0) != 1 || LowerBound(0, 50) != 0 {
		t.Error("a run that shows nothing must bound nothing")
	}
	// 2% of players with the tell, all found, 1% of the others flagged: a third of the flags are wrong.
	if got := Precision(0.02, 1, 0.01); math.Abs(got-0.02/(0.02+0.0098)) > 1e-12 {
		t.Errorf("Precision = %g", got)
	}
}

// The suite at a fixed seed, small enough to run with the tests. It pins what the rules do
// with the cases the suite was built for; the full tables are carthago-validate's. A
// change to a rule or a threshold that moves one of these has to be looked at, measured
// with the full run and written into docs/detection-validation.md.
func TestRulesOnTheSuite(t *testing.T) {
	cfg := analyzer.Defaults()
	const seed = 1
	scenario := func(name string) Scenario {
		s, ok := ScenarioNamed(name)
		if !ok {
			t.Fatalf("no scenario %s", name)
		}
		return s
	}

	// Ordinary matches: nobody is flagged in 400 player-matches, and every rule but the
	// macro rule (which needs a player who taps) had enough to judge nearly everybody.
	ref := RunHonest(scenario("reference"), cfg, nil, 40, seed)
	if ref.Players != 400 || ref.Any != 0 {
		t.Errorf("reference: %d of %d honest player-matches flagged", ref.Any, ref.Players)
	}
	for _, r := range []string{"angle_snap", "headshot_rate", "time_to_damage", "command_rate"} {
		if st := ref.Rules[r]; st.Judged < ref.Players*95/100 {
			t.Errorf("reference: %s judged %d of %d", r, st.Judged, ref.Players)
		}
	}
	if st := ref.Rules[analyzer.RuleReactionBaseline]; st.Judged != 0 {
		t.Errorf("judged against a baseline that does not exist: %d", st.Judged)
	}

	// An aim assist that snaps: recorded flag-only, and it adds to nobody's risk.
	assist := RunHonest(scenario("controller_snap_assist"), cfg, nil, 30, seed)
	if st := assist.Rules["angle_snap"]; st.Flagged != 0 || st.FlagOnly < 30 {
		t.Errorf("aim assist: angle_snap flagged %d and flag-only %d of %d", st.Flagged, st.FlagOnly, assist.Players)
	}

	// Bots in the lobby do not make the people in it outliers.
	bots := RunHonest(scenario("bots"), cfg, nil, 60, seed)
	if st := bots.Rules["time_to_damage"]; bots.Players != 240 || st.Flagged != 0 {
		t.Errorf("bots: time_to_damage flagged %d of %d people", st.Flagged, bots.Players)
	}

	// A weapon the rating curve does not know: once the baseline has seen it, far fewer of
	// its users are flagged than before.
	weapons := scenario("headshot_weapons")
	cold := RunHonest(weapons, cfg, nil, 60, seed)
	warm := RunHonest(weapons, cfg, Warm(weapons, cfg, 40, seed), 60, seed)
	if c, w := cold.Rules["headshot_rate"].Flagged, warm.Rules["headshot_rate"].Flagged; c < 8 || w*3 > c {
		t.Errorf("headshot weapon: %d flagged without a baseline, %d with one, of %d", c, w, cold.Players)
	}

	// A view the game sets itself: reported the way the server SDK does it, nobody is
	// flagged. An integration that does not report it has nearly everybody flagged, which
	// is why the integration guide asks for it; the rule cannot tell the two apart.
	if res := RunHonest(scenario("view_resets_reported"), cfg, nil, 20, seed); res.Rules["angle_snap"].Flagged != 0 {
		t.Errorf("reported view changes: angle_snap flagged %d of %d", res.Rules["angle_snap"].Flagged, res.Players)
	}
	if res := RunHonest(scenario("view_resets"), cfg, nil, 20, seed); res.Rules["angle_snap"].Flagged < res.Players/2 {
		t.Errorf("unreported view changes: angle_snap flagged %d of %d; if the rule now tells them apart, say so in docs/detection-validation.md", res.Rules["angle_snap"].Flagged, res.Players)
	}

	// The tells the rules are there for are still found.
	reference := scenario("reference")
	for _, c := range []Cheat{AimSnap, Headshots, Speed, Macro} {
		if res := RunCheat(reference, cfg, nil, c, 30, seed); res.Caught < 28 {
			t.Errorf("%s: %s found %d of %d", c, res.Rule, res.Caught, res.N)
		}
	}
	// Reaction times far below everybody's: the lobby comparison does not find them in an
	// ordinary lobby. The baseline rule does, flag-only; promoted, it counts.
	base := Warm(reference, cfg, 100, seed)
	if res := RunCheat(reference, cfg, base, Reaction, 30, seed); res.Caught > 3 || res.FlagOnly < 18 {
		t.Errorf("reaction: time_to_damage found %d, flag-only %d of %d", res.Caught, res.FlagOnly, res.N)
	}
	promoted := analyzer.Defaults()
	delete(promoted.Trial, analyzer.RuleReactionBaseline)
	if res := RunCheat(reference, promoted, base, Reaction, 30, seed); res.CaughtAny < 18 {
		t.Errorf("reaction, baseline rule promoted: found %d of %d", res.CaughtAny, res.N)
	}
	if h := RunHonest(reference, promoted, base, 40, seed); h.Any > 1 {
		t.Errorf("baseline rule promoted: %d of %d honest player-matches flagged", h.Any, h.Players)
	}
}

func TestWarmIsTheSameEveryTime(t *testing.T) {
	s, _ := ScenarioNamed("reference")
	a, b := Warm(s, analyzer.Defaults(), 6, 3), Warm(s, analyzer.Defaults(), 6, 3)
	ap, ah := a.Size()
	bp, bh := b.Size()
	if ap != bp || ah != bh || ap == 0 || ah == 0 {
		t.Fatalf("baselines of one seed: %d players and %d hits, %d and %d", ap, ah, bp, bh)
	}
}

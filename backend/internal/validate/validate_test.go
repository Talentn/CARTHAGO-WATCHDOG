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
	a, b := RunHonest(s, analyzer.Defaults(), 12, 5), RunHonest(s, analyzer.Defaults(), 12, 5)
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

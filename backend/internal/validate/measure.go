package validate

import (
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"runtime"
	"sort"
	"sync"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/analyzer"
)

// RuleStat is one rule over the honest players of a run.
type RuleStat struct {
	// Judged: the rule had enough to go on at the end of the match (coverage).
	Judged int
	// Flagged: the rule produced evidence that counts.
	Flagged int
	// FlagOnly: the rule produced evidence it marked flag-only itself, because it is not
	// validated for this kind of player. It counts for nothing and is not in Flagged.
	FlagOnly int
}

// HonestResult is a scenario played by honest players only.
type HonestResult struct {
	Scenario Scenario
	Matches  int
	// Players is the number of player-matches: people, not bots.
	Players int
	Rules   map[string]*RuleStat
	// Any is the number of player-matches flagged by at least one rule.
	Any int
}

// CheatResult is a scenario with one player per match who has a tell.
type CheatResult struct {
	Scenario string
	Cheat    Cheat
	// Rule is the rule that is there for this tell.
	Rule string
	// N is the number of player-matches with the tell; Judged those the rule could judge;
	// Caught those it flagged; CaughtAny those any rule flagged; FlagOnly those a rule
	// recorded flag-only and no rule flagged.
	N, Judged, Caught, CaughtAny, FlagOnly int
	// LatencySeconds are the times into the match at which Rule first flagged, sorted.
	LatencySeconds []float64
	// Beside counts the honest players of the same matches, and BesideFlagged those of
	// them a rule flagged: what a cheater in the lobby does to the others.
	Beside, BesideFlagged int
}

// outcome is what the rules made of one match.
type outcome struct {
	flaggedAt map[uint32]map[string]float64 // slot -> rule -> seconds into the match
	flagOnly  map[uint32]map[string]bool
	judged    map[uint32]map[string]bool
	bot       map[uint32]bool
}

// play runs one match through the rules the way the pipeline does: every batch is added
// and the rules are evaluated after each, and a rule's first evidence about a player is
// what is recorded.
func play(cfg analyzer.Config, base *analyzer.Baseline, batches []*pb.GameplayBatch) outcome {
	m := analyzer.NewMatch(cfg)
	m.Baseline = base
	o := outcome{flaggedAt: map[uint32]map[string]float64{}, flagOnly: map[uint32]map[string]bool{}, judged: map[uint32]map[string]bool{}, bot: map[uint32]bool{}}
	for i, b := range batches {
		m.Add(b)
		for slot, evs := range m.Evaluate() {
			for _, e := range evs {
				if e = cfg.Mark(e); e.Trial != "" {
					if o.flagOnly[slot] == nil {
						o.flagOnly[slot] = map[string]bool{}
					}
					o.flagOnly[slot][e.Rule] = true
					continue
				}
				if o.flaggedAt[slot] == nil {
					o.flaggedAt[slot] = map[string]float64{}
				}
				if _, seen := o.flaggedAt[slot][e.Rule]; !seen {
					o.flaggedAt[slot][e.Rule] = float64((i + 1) * batchSeconds)
				}
			}
		}
	}
	for slot, p := range m.Players {
		o.judged[slot], o.bot[slot] = m.Judged(slot), p.Bot
	}
	return o
}

func matchSeed(seed uint64, scenario string, cheat Cheat, i int) uint64 {
	h := fnv.New64a()
	fmt.Fprintf(h, "%d|%s|%s|%d", seed, scenario, cheat, i)
	return h.Sum64()
}

// each plays n matches of a scenario on every processor and hands the outcomes to fn one
// at a time, in no particular order. The counts fn makes do not depend on the order.
func each(s Scenario, cfg analyzer.Config, base *analyzer.Baseline, cheat Cheat, n int, seed uint64, fn func(outcome)) {
	jobs, out := make(chan int), make(chan outcome)
	var wg sync.WaitGroup
	for range runtime.GOMAXPROCS(0) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				out <- play(cfg, base, s.Match(matchSeed(seed, s.Name, cheat, i), cheat))
			}
		}()
	}
	go func() {
		for i := range n {
			jobs <- i
		}
		close(jobs)
		wg.Wait()
		close(out)
	}()
	for o := range out {
		fn(o)
	}
}

// Warm plays honest matches of a scenario one after the other, as a gateway that has
// just started would see them, and returns the cross-match baseline they leave behind
// (analyzer.Baseline). The matches are other ones than a run with the same seed measures.
func Warm(s Scenario, cfg analyzer.Config, matches int, seed uint64) *analyzer.Baseline {
	base := analyzer.NewBaseline()
	for i := range matches {
		m := analyzer.NewMatch(cfg)
		m.Baseline = base
		for _, b := range s.Match(matchSeed(seed, s.Name, "warm", i), Honest) {
			m.Add(b)
		}
		m.Contribute(nil)
	}
	return base
}

// RunHonest plays matches of a scenario with honest players only. base is the cross-match
// baseline the rules compare with, nil for a gateway that has none yet. The matches
// measured are not added to it.
func RunHonest(s Scenario, cfg analyzer.Config, base *analyzer.Baseline, matches int, seed uint64) HonestResult {
	res := HonestResult{Scenario: s.withDefaults(), Matches: matches, Rules: map[string]*RuleStat{}}
	for _, r := range analyzer.GameplayRules {
		res.Rules[r] = &RuleStat{}
	}
	each(s, cfg, base, Honest, matches, seed, func(o outcome) {
		for slot, judged := range o.judged {
			if o.bot[slot] {
				continue
			}
			res.Players++
			if len(o.flaggedAt[slot]) > 0 {
				res.Any++
			}
			for _, r := range analyzer.GameplayRules {
				st := res.Rules[r]
				if judged[r] {
					st.Judged++
				}
				if _, ok := o.flaggedAt[slot][r]; ok {
					st.Flagged++
				}
				if o.flagOnly[slot][r] {
					st.FlagOnly++
				}
			}
		}
	})
	return res
}

// RunCheat plays matches of a scenario in which slot 0 has a tell.
func RunCheat(s Scenario, cfg analyzer.Config, base *analyzer.Baseline, cheat Cheat, matches int, seed uint64) CheatResult {
	res := CheatResult{Scenario: s.Name, Cheat: cheat, Rule: RuleFor[cheat]}
	each(s, cfg, base, cheat, matches, seed, func(o outcome) {
		for slot, judged := range o.judged {
			switch {
			case o.bot[slot]:
			case slot == 0:
				res.N++
				if judged[res.Rule] {
					res.Judged++
				}
				if at, ok := o.flaggedAt[slot][res.Rule]; ok {
					res.Caught++
					res.LatencySeconds = append(res.LatencySeconds, at)
				}
				if len(o.flaggedAt[slot]) > 0 {
					res.CaughtAny++
				} else if len(o.flagOnly[slot]) > 0 {
					res.FlagOnly++
				}
			default:
				res.Beside++
				if len(o.flaggedAt[slot]) > 0 {
					res.BesideFlagged++
				}
			}
		}
	})
	sort.Float64s(res.LatencySeconds)
	return res
}

// binomialCDF is the chance of at most k successes in n trials at rate p.
func binomialCDF(k, n int, p float64) float64 {
	if k >= n {
		return 1
	}
	if p <= 0 {
		return 1
	}
	if p >= 1 {
		return 0
	}
	lg := func(x int) float64 { v, _ := math.Lgamma(float64(x) + 1); return v }
	lp, lq := math.Log(p), math.Log1p(-p)
	sum := 0.0
	for i := 0; i <= k; i++ {
		sum += math.Exp(lg(n) - lg(i) - lg(n-i) + float64(i)*lp + float64(n-i)*lq)
	}
	return math.Min(1, sum)
}

// UpperBound is the exact (Clopper-Pearson) one-sided 95% upper bound on a rate after k
// events in n trials. With no event in n trials it is about 3/n: the bound says how small
// a rate a run of this size is able to show, which is never smaller than that.
func UpperBound(k, n int) float64 {
	if n == 0 || k >= n {
		return 1
	}
	lo, hi := 0.0, 1.0
	for range 60 {
		mid := (lo + hi) / 2
		if binomialCDF(k, n, mid) > 0.05 {
			lo = mid
		} else {
			hi = mid
		}
	}
	return hi
}

// LowerBound is the matching one-sided 95% lower bound.
func LowerBound(k, n int) float64 {
	if n == 0 || k <= 0 {
		return 0
	}
	return 1 - UpperBound(n-k, n)
}

// Precision is the share of flags that are right when prevalence of the players have the
// tell, recall of those are flagged and fpr of the others are.
func Precision(prevalence, recall, fpr float64) float64 {
	tp, fp := prevalence*recall, (1-prevalence)*fpr
	if tp+fp == 0 {
		return 0
	}
	return tp / (tp + fp)
}

func median(sorted []float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	return sorted[len(sorted)/2]
}

func pct(k, n int) string {
	if n == 0 {
		return "-"
	}
	return fmt.Sprintf("%.2f%%", 100*float64(k)/float64(n))
}

// WriteHonest writes the honest runs as a table: per scenario and rule, how many
// player-matches the rule judged, how many it flagged, and the 95% upper bound on the
// rate that goes with that count.
func WriteHonest(w io.Writer, results []HonestResult) {
	fmt.Fprintln(w, "| Scenario | Player-matches | Rule | Judged | Flagged | Rate | 95% upper bound | Flag-only |")
	fmt.Fprintln(w, "| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |")
	for _, res := range results {
		for _, r := range analyzer.GameplayRules {
			st := res.Rules[r]
			fmt.Fprintf(w, "| %s | %d | %s | %s | %d | %s | %.2f%% | %d |\n", res.Scenario.Name, res.Players, r, pct(st.Judged, res.Players), st.Flagged,
				pct(st.Flagged, res.Players), 100*UpperBound(st.Flagged, res.Players), st.FlagOnly)
		}
		fmt.Fprintf(w, "| %s | %d | any rule | | %d | %s | %.2f%% | |\n", res.Scenario.Name, res.Players, res.Any, pct(res.Any, res.Players), 100*UpperBound(res.Any, res.Players))
	}
}

// WriteCheats writes the runs with a tell: recall of the rule that is there for it, with
// its 95% lower bound, how soon it flagged, and what the others in those matches got.
// falseRate is the rule's flag rate over honest players in the same scenario, for the
// precision at the stated prevalence.
func WriteCheats(w io.Writer, results []CheatResult, falseRate func(scenario, rule string) (rate, bound float64), prevalence float64) {
	fmt.Fprintf(w, "| Scenario | Tell | Rule | Players | Judged | Found by the rule | 95%% lower bound | Missed | Found by any rule | Flag-only and nothing else | Median time to flag | Precision at %.0f%% prevalence | Honest players beside, flagged |\n", 100*prevalence)
	fmt.Fprintln(w, "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
	for _, c := range results {
		recall := 0.0
		if c.N > 0 {
			recall = float64(c.Caught) / float64(c.N)
		}
		latency := "-"
		if len(c.LatencySeconds) > 0 {
			latency = fmt.Sprintf("%.0f s", median(c.LatencySeconds))
		}
		precision := "-"
		if rate, bound := falseRate(c.Scenario, c.Rule); c.Caught > 0 {
			precision = fmt.Sprintf("%.0f%% (at least %.0f%%)", 100*Precision(prevalence, recall, rate), 100*Precision(prevalence, LowerBound(c.Caught, c.N), bound))
		}
		fmt.Fprintf(w, "| %s | %s | %s | %d | %s | %s | %.1f%% | %s | %s | %s | %s | %s | %d of %d |\n", c.Scenario, c.Cheat, c.Rule, c.N, pct(c.Judged, c.N), pct(c.Caught, c.N),
			100*LowerBound(c.Caught, c.N), pct(c.N-c.Caught, c.N), pct(c.CaughtAny, c.N), pct(c.FlagOnly, c.N), latency, precision, c.BesideFlagged, c.Beside)
	}
}

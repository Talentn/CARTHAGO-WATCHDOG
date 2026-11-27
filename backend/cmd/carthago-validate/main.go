// carthago-validate measures the gameplay rules on synthetic matches with known ground
// truth (internal/validate): false positives over honest players in each scenario of the
// suite, and recall, time to flag and precision for each tell.
//
// The matches are made up from assumptions written down in internal/validate. The tables
// say how the rules behave under those assumptions. They are not a false-positive rate
// for real players.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/validate"
)

func main() {
	matches := flag.Int("matches", 300, "matches per scenario with honest players only")
	cheatMatches := flag.Int("cheat-matches", 200, "matches per scenario and tell, each with one player who has it")
	warm := flag.Int("warm-matches", 100, "honest matches per scenario played first to fill the cross-match baseline; 0 measures a gateway that has just started and has none")
	seed := flag.Uint64("seed", 1, "seed; the same seed gives the same tables")
	only := flag.String("scenarios", "", "comma-separated scenarios to run (default: the whole suite)")
	cheatIn := flag.String("cheat-scenarios", "reference,tick_128,tick_20", "comma-separated scenarios the tells are measured in")
	prevalence := flag.Float64("prevalence", 0.02, "share of players with a tell that precision is worked out for; an assumption, stated with the result")
	trial := flag.String("trial-rules", "", "comma-separated rules to run flag-only, as the gateway's flag of the same name")
	promote := flag.String("promote-rules", "", "comma-separated rules that are flag-only by default to count instead, as the gateway's flag of the same name")
	reaction := flag.String("reaction-rule", "time_to_damage", "the rule the reaction tells are scored against: time_to_damage (the lobby) or time_to_damage_baseline")
	jsonOut := flag.String("json", "", "also write the counts to this file")
	flag.Parse()

	cfg := analyzer.Defaults()
	for _, r := range strings.Split(*trial, ",") {
		if r = strings.TrimSpace(r); r != "" {
			cfg.Trial[r] = true
		}
	}
	for _, r := range strings.Split(*promote, ",") {
		delete(cfg.Trial, strings.TrimSpace(r))
	}
	validate.RuleFor[validate.Reaction], validate.RuleFor[validate.ReactionSubtle] = *reaction, *reaction
	pick := func(list string, all []validate.Scenario) []validate.Scenario {
		if list == "" {
			return all
		}
		var out []validate.Scenario
		for _, name := range strings.Split(list, ",") {
			s, ok := validate.ScenarioNamed(strings.TrimSpace(name))
			if !ok {
				fmt.Fprintf(os.Stderr, "carthago-validate: no scenario %q\n", name)
				os.Exit(2)
			}
			out = append(out, s)
		}
		return out
	}

	bases := map[string]*analyzer.Baseline{}
	base := func(s validate.Scenario) *analyzer.Baseline {
		if *warm <= 0 {
			return nil
		}
		if bases[s.Name] == nil {
			bases[s.Name] = validate.Warm(s, cfg, *warm, *seed)
		}
		return bases[s.Name]
	}
	var honest []validate.HonestResult
	for _, s := range pick(*only, validate.Scenarios()) {
		honest = append(honest, validate.RunHonest(s, cfg, base(s), *matches, *seed))
	}
	var cheats []validate.CheatResult
	if *cheatMatches > 0 {
		for _, s := range pick(*cheatIn, nil) {
			for _, c := range validate.Cheats {
				cheats = append(cheats, validate.RunCheat(s, cfg, base(s), c, *cheatMatches, *seed))
			}
		}
	}
	falseRate := func(scenario, rule string) (float64, float64) {
		for _, h := range honest {
			if h.Scenario.Name == scenario && h.Players > 0 {
				return float64(h.Rules[rule].Flagged) / float64(h.Players), validate.UpperBound(h.Rules[rule].Flagged, h.Players)
			}
		}
		return 0, 1
	}

	fmt.Printf("Synthetic matches, seed %d. Not a measurement on real players.\n", *seed)
	if *warm > 0 {
		fmt.Printf("Cross-match baseline: filled from %d honest matches of the scenario before measuring.\n\n", *warm)
	} else {
		fmt.Print("Cross-match baseline: none (a gateway that has just started).\n\n")
	}
	fmt.Printf("Honest players, %d matches per scenario:\n\n", *matches)
	validate.WriteHonest(os.Stdout, honest)
	if len(cheats) > 0 {
		fmt.Printf("\nPlayers with a tell, %d matches per scenario and tell, one such player per match:\n\n", *cheatMatches)
		validate.WriteCheats(os.Stdout, cheats, falseRate, *prevalence)
	}
	if *jsonOut != "" {
		b, _ := json.MarshalIndent(struct {
			Seed   uint64                  `json:"seed"`
			Honest []validate.HonestResult `json:"honest"`
			Cheats []validate.CheatResult  `json:"cheats"`
		}{*seed, honest, cheats}, "", "  ")
		if err := os.WriteFile(*jsonOut, append(b, '\n'), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "carthago-validate:", err)
			os.Exit(1)
		}
	}
}

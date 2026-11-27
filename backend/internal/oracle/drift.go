package oracle

import (
	"encoding/json"
	"math"
	"sort"

	"carthago/backend/internal/store"
)

// Drift monitoring. The behaviour model was fitted to one population of sessions. When
// the sessions it scores stop looking like the ones it scored before (a game patch, a new
// mode, a new input device, a changed SDK integration), its scores mean something else
// than they did, and nobody is told. MeasureDrift compares the sessions scored in a
// recent window with those of a reference window before it: the scores, the share of
// sessions in each band, and every input of the model.
//
// The measure is the population stability index over ten bins cut at the reference
// window's deciles, with "unknown" as a bin of its own so that a signal that stops
// arriving shows as well. The levels (0.1 and 0.25) are the usual convention for that
// index. They are not calibrated on this model, and a shift says that the input changed,
// not that the model is wrong: it is a reason to look, to re-evaluate on labelled
// sessions, and if need be to go back to the earlier bundle.

const (
	// DriftMinSessions is how many sessions each window needs before anything is said.
	DriftMinSessions = 200
	DriftShifted     = 0.10
	DriftDrifted     = 0.25

	DriftLevelStable  = "stable"
	DriftLevelShifted = "shifted"
	DriftLevelDrifted = "drifted"
	DriftLevelTooFew  = "too few sessions"
)

// Shift is how one quantity differs between the two windows.
type Shift struct {
	Key   string  `json:"key"`
	Label string  `json:"label"`
	PSI   float64 `json:"psi"`
	Level string  `json:"level"`
	// Median and Known (the share of sessions in which the value is known) are given for
	// the reference window and the recent one, in that order.
	Median [2]float64 `json:"median"`
	Known  [2]float64 `json:"known"`
}

// DriftReport is the comparison of two windows of scored sessions.
type DriftReport struct {
	ModelID string `json:"model_id"`
	// Reference and Recent are the sessions compared; OtherModel those left out because
	// another model or feature version scored them.
	Reference  int `json:"reference"`
	Recent     int `json:"recent"`
	OtherModel int `json:"other_model"`
	// Level is the worst of the score's and the features' levels.
	Level string `json:"level"`
	Score Shift  `json:"score"`
	// Review and Watch are the shares of sessions in those bands, reference then recent.
	Review   [2]float64 `json:"review_share"`
	Watch    [2]float64 `json:"watch_share"`
	Features []Shift    `json:"features"` // largest shift first
}

func driftLevel(psi float64) string {
	switch {
	case psi >= DriftDrifted:
		return DriftLevelDrifted
	case psi >= DriftShifted:
		return DriftLevelShifted
	}
	return DriftLevelStable
}

// PSI is the population stability index of now against ref: the sum over bins of
// (share now - share ref) * ln(share now / share ref). The bins are cut at ref's deciles
// among the known values; NaN (unknown) is a bin of its own. Shares are smoothed by half
// a session so an empty bin does not make the index infinite. It is 0 for identical
// samples and grows with the difference; it is not a probability.
func PSI(ref, now []float64) float64 {
	if len(ref) == 0 || len(now) == 0 {
		return 0
	}
	var known []float64
	for _, x := range ref {
		if !math.IsNaN(x) {
			known = append(known, x)
		}
	}
	sort.Float64s(known)
	var edges []float64
	for i := 1; i < 10 && len(known) > 0; i++ {
		e := known[i*len(known)/10]
		if len(edges) == 0 || e > edges[len(edges)-1] {
			edges = append(edges, e)
		}
	}
	bins := len(edges) + 2 // the last is "unknown"
	count := func(xs []float64) []float64 {
		c := make([]float64, bins)
		for _, x := range xs {
			if math.IsNaN(x) {
				c[bins-1]++
				continue
			}
			c[sort.SearchFloat64s(edges, x)]++
		}
		return c
	}
	a, b := count(ref), count(now)
	used := 0.0
	for i := range a {
		if a[i] > 0 || b[i] > 0 {
			used++
		}
	}
	psi := 0.0
	for i := range a {
		if a[i] == 0 && b[i] == 0 {
			continue
		}
		p := (a[i] + 0.5) / (float64(len(ref)) + 0.5*used)
		q := (b[i] + 0.5) / (float64(len(now)) + 0.5*used)
		psi += (q - p) * math.Log(q/p)
	}
	return psi
}

func shiftOf(key, label string, ref, now []float64) Shift {
	s := Shift{Key: key, Label: label, PSI: math.Round(PSI(ref, now)*1e4) / 1e4}
	s.Level = driftLevel(s.PSI)
	for i, xs := range [2][]float64{ref, now} {
		var known []float64
		for _, x := range xs {
			if !math.IsNaN(x) {
				known = append(known, x)
			}
		}
		sort.Float64s(known)
		if len(known) > 0 {
			s.Median[i] = known[len(known)/2]
		}
		if len(xs) > 0 {
			s.Known[i] = float64(len(known)) / float64(len(xs))
		}
	}
	return s
}

// MeasureDrift compares the sessions of a recent window with those of a reference window.
// Only sessions scored by the model and feature version of the newest recent session are
// compared: scores of two models are not one distribution.
func MeasureDrift(reference, recent []store.OracleScore) DriftReport {
	r := DriftReport{Level: DriftLevelTooFew}
	if len(recent) == 0 {
		r.OtherModel = len(reference)
		return r
	}
	newest := recent[0]
	for _, s := range recent {
		if s.UpdatedAt.After(newest.UpdatedAt) {
			newest = s
		}
	}
	r.ModelID = newest.ModelID
	type window struct {
		score    []float64
		features [NumFeatures][]float64
		review   float64
		watch    float64
	}
	fill := func(rows []store.OracleScore) (w window, n int) {
		for _, s := range rows {
			if s.ModelID != newest.ModelID || s.FeatureVersion != newest.FeatureVersion {
				r.OtherModel++
				continue
			}
			v := Missing()
			_ = json.Unmarshal([]byte(s.Features), &v)
			n++
			w.score = append(w.score, s.Score)
			for i := range v {
				w.features[i] = append(w.features[i], v[i])
			}
			switch s.Band {
			case store.OracleBandReview:
				w.review++
			case store.OracleBandWatch:
				w.watch++
			}
		}
		if n > 0 {
			w.review, w.watch = w.review/float64(n), w.watch/float64(n)
		}
		return w, n
	}
	ref, nRef := fill(reference)
	now, nNow := fill(recent)
	r.Reference, r.Recent = nRef, nNow
	if nRef < DriftMinSessions || nNow < DriftMinSessions {
		return r
	}
	r.Review, r.Watch = [2]float64{ref.review, now.review}, [2]float64{ref.watch, now.watch}
	r.Score = shiftOf("score", "Oracle score", ref.score, now.score)
	worst := r.Score.PSI
	for i, f := range Features {
		s := shiftOf(f.Key, f.Label, ref.features[i], now.features[i])
		r.Features = append(r.Features, s)
		worst = math.Max(worst, s.PSI)
	}
	sort.SliceStable(r.Features, func(i, j int) bool { return r.Features[i].PSI > r.Features[j].PSI })
	r.Level = driftLevel(worst)
	return r
}

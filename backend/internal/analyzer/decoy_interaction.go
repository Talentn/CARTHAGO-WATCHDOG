package analyzer

import (
	"fmt"
	"math"
	"sort"
	"strings"

	pb "carthago/backend/gen/carthago/v1"
)

// DecoyKind identifies how a player interacted with an invisible server-side phantom decoy.
const (
	DecoyKindAimTrack = "aim_track"
	DecoyKindAimSnap  = "aim_snap"
	DecoyKindFire     = "fire"
)

// DecoyEvent is one authenticated game-server observation of a player aiming at,
// snapping to, or firing at an invisible phantom decoy entity placed outside
// legitimate visibility.
type DecoyEvent struct {
	DecoyID     string  `json:"decoy_id"`
	Kind        string  `json:"kind"`
	Tick        uint32  `json:"tick"`
	AimErrorDeg float64 `json:"aim_error_deg"`
	DistanceM   float64 `json:"distance_m"`
}

// ParseDecoyKind normalizes a decoy interaction kind string.
func ParseDecoyKind(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case DecoyKindAimTrack:
		return DecoyKindAimTrack, true
	case DecoyKindAimSnap:
		return DecoyKindAimSnap, true
	case DecoyKindFire:
		return DecoyKindFire, true
	default:
		return "", false
	}
}

// DecoyKindFromProto maps the protobuf DecoyInteractionKind enum to its canonical string.
func DecoyKindFromProto(k pb.DecoyInteractionKind) (string, bool) {
	switch k {
	case pb.DecoyInteractionKind_DECOY_INTERACTION_KIND_AIM_TRACK:
		return DecoyKindAimTrack, true
	case pb.DecoyInteractionKind_DECOY_INTERACTION_KIND_AIM_SNAP:
		return DecoyKindAimSnap, true
	case pb.DecoyInteractionKind_DECOY_INTERACTION_KIND_FIRE:
		return DecoyKindFire, true
	default:
		return "", false
	}
}

// SanitizeDecoyID strips control characters and bounds decoy IDs to 64 ASCII bytes.
func SanitizeDecoyID(raw string) string {
	s := strings.TrimSpace(raw)
	var b strings.Builder
	for _, r := range s {
		if r >= 0x20 && r <= 0x7e {
			b.WriteRune(r)
			if b.Len() >= 64 {
				break
			}
		}
	}
	return b.String()
}

const maxTrackedDecoyEvents = 256

// DecoyTracker accumulates deduplicated phantom decoy interactions for one player in one
// match and evaluates whether repeated corroborated interactions exceed the studio's
// thresholds.
type DecoyTracker struct {
	seen        map[string]bool
	decoys      map[string]bool
	kinds       map[string]int
	count       int
	sumAimError float64
}

// Add records one server-side decoy event if valid, within maxAimErrorDeg, and not a
// duplicate of an already recorded (decoy_id, kind, tick) tuple.
func (t *DecoyTracker) Add(ev DecoyEvent, maxAimErrorDeg float64) bool {
	if t.count >= maxTrackedDecoyEvents {
		return false
	}
	id := SanitizeDecoyID(ev.DecoyID)
	kind, ok := ParseDecoyKind(ev.Kind)
	if !ok || id == "" {
		return false
	}
	if math.IsNaN(ev.AimErrorDeg) || math.IsInf(ev.AimErrorDeg, 0) || ev.AimErrorDeg < 0 {
		return false
	}
	if math.IsNaN(ev.DistanceM) || math.IsInf(ev.DistanceM, 0) || ev.DistanceM < 0 {
		return false
	}
	if maxAimErrorDeg <= 0 {
		maxAimErrorDeg = 6.0
	}
	if ev.AimErrorDeg > maxAimErrorDeg {
		return false
	}
	if t.seen == nil {
		t.seen = map[string]bool{}
		t.decoys = map[string]bool{}
		t.kinds = map[string]int{}
	}
	dedupKey := fmt.Sprintf("%s|%s|%d", id, kind, ev.Tick)
	if t.seen[dedupKey] {
		return false
	}
	t.seen[dedupKey] = true
	t.decoys[id] = true
	t.kinds[kind]++
	t.count++
	t.sumAimError += ev.AimErrorDeg
	return true
}

// Count returns the number of accepted unique decoy interactions.
func (t *DecoyTracker) Count() int { return t.count }

// DistinctDecoys returns how many distinct invisible decoy IDs were interacted with.
func (t *DecoyTracker) DistinctDecoys() int { return len(t.decoys) }

// DecoyIDs returns sorted sanitized decoy IDs (bounded to at most 8 for raw evidence).
func (t *DecoyTracker) DecoyIDs() []string {
	ids := make([]string, 0, len(t.decoys))
	for id := range t.decoys {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if len(ids) > 8 {
		ids = ids[:8]
	}
	return ids
}

// Evaluate returns Evidence once repeated corroborated interactions meet both
// DecoyMinInteractions and DecoyMinDistinctDecoys.
func (t *DecoyTracker) Evaluate(cfg Config) (Evidence, bool) {
	minInteractions := cfg.DecoyMinInteractions
	if minInteractions <= 0 {
		minInteractions = 3
	}
	minDistinct := cfg.DecoyMinDistinctDecoys
	if minDistinct <= 0 {
		minDistinct = 2
	}
	if t.count < minInteractions || len(t.decoys) < minDistinct {
		return Evidence{}, false
	}
	meanErr := t.sumAimError / float64(t.count)
	var parts []string
	for _, k := range []string{DecoyKindAimSnap, DecoyKindFire, DecoyKindAimTrack} {
		if n := t.kinds[k]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s=%d", k, n))
		}
	}
	sc := score(float64(t.count), float64(minInteractions))
	if sc < 0.65 {
		sc = 0.65
	}
	summary := fmt.Sprintf("repeated interaction with %d invisible server decoy(s) (%d events: %s; mean aim error %.2f°)",
		len(t.decoys), t.count, strings.Join(parts, ", "), meanErr)
	return Evidence{
		Rule:      RuleDecoyInteraction,
		Severity:  SeverityMedium,
		Score:     sc,
		Integrity: false,
		Summary:   summary,
	}, true
}

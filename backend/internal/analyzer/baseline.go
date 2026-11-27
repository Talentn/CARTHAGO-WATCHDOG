package analyzer

import (
	"math"
	"sync"
)

// Baseline is what one tenant's finished matches say about ordinary play, by skill tier:
// the players' median reaction times and the share of headshots among hits per weapon.
// The time-to-damage and headshot rules compare a player with it, so that who is "too
// fast" does not depend on who else is in the lobby.
//
// Only people go in, never bots, and never a player a rule had anything to say about in
// that match. It lives in memory, is bounded, and starts empty with the gateway: until a
// tier has enough, the rules fall back on what they used before (the lobby, and the
// rating curve).
//
// It is safe for use from several goroutines.
type Baseline struct {
	mu sync.Mutex
	// reaction: per tier, the natural logarithms of players' median reaction times in ms,
	// the newest baselineReactions of them. Reaction times spread by a factor rather than
	// by a difference, so they are compared on a logarithmic scale.
	reaction map[int]*reactionRing
	// headshots: per weapon and tier, hits and headshots.
	headshots map[weaponTier]*[2]uint64
}

type reactionRing struct {
	ln         []float64
	next       int
	loc, scale float64
	fresh      bool // loc and scale are those of ln
}

type weaponTier struct {
	weapon string
	tier   int
}

const (
	baselineReactions = 2048
	// baselineWeapons bounds the weapon-and-tier pairs a baseline keeps: a game server
	// decides the weapon names, and must not decide how much memory they take.
	baselineWeapons = 512
	// baselineHitsCap: past it both counts are halved, so the share follows the game as
	// it changes instead of averaging over everything ever played.
	baselineHitsCap = 1 << 20
)

func NewBaseline() *Baseline {
	return &Baseline{reaction: map[int]*reactionRing{}, headshots: map[weaponTier]*[2]uint64{}}
}

// SkillTier puts a rating into a band 500 wide; 0 is "no rating".
func SkillTier(mmr int32) int {
	if mmr <= 0 {
		return 0
	}
	return 1 + int(min(mmr, 3499))/500
}

func (b *Baseline) addReaction(tier int, medianMs float64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	r := b.reaction[tier]
	if r == nil {
		r = &reactionRing{}
		b.reaction[tier] = r
	}
	v := math.Log(math.Max(medianMs, 1))
	if len(r.ln) < baselineReactions {
		r.ln = append(r.ln, v)
	} else {
		r.ln[r.next] = v
		r.next = (r.next + 1) % baselineReactions
	}
	r.fresh = false
}

func (b *Baseline) addHits(weapon string, tier int, hits, headshots int) {
	if hits <= 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	k := weaponTier{weapon, tier}
	c := b.headshots[k]
	if c == nil {
		if len(b.headshots) >= baselineWeapons {
			return
		}
		c = &[2]uint64{}
		b.headshots[k] = c
	}
	c[0], c[1] = c[0]+uint64(hits), c[1]+uint64(headshots)
	if c[0] > baselineHitsCap {
		c[0], c[1] = c[0]/2, c[1]/2
	}
}

// reactionZ is how far a player's median reaction time is from the tier's, in robust
// standard deviations of the logarithm, with the tier's median in ms and how many players
// it rests on. ok is false when the tier has fewer than min players or no spread.
func (b *Baseline) reactionZ(tier int, medianMs float64, min int) (z, tierMs float64, n int, ok bool) {
	if b == nil {
		return 0, 0, 0, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	r := b.reaction[tier]
	if r == nil || len(r.ln) < min {
		return 0, 0, 0, false
	}
	if !r.fresh {
		r.loc, r.scale, r.fresh = median(r.ln), mad(r.ln), true
	}
	if r.scale == 0 {
		return 0, 0, len(r.ln), false
	}
	return (math.Log(math.Max(medianMs, 1)) - r.loc) / r.scale, math.Exp(r.loc), len(r.ln), true
}

// headshotRate is the share of headshots among the tier's hits with a weapon. ok is false
// below min hits.
func (b *Baseline) headshotRate(weapon string, tier int, min int) (rate float64, ok bool) {
	if b == nil {
		return 0, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	c := b.headshots[weaponTier{weapon, tier}]
	if c == nil || c[0] < uint64(min) || c[0] == 0 {
		return 0, false
	}
	return float64(c[1]) / float64(c[0]), true
}

// Size reports what the baseline holds: players with a reaction time, and hits.
func (b *Baseline) Size() (players int, hits uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, r := range b.reaction {
		players += len(r.ln)
	}
	for _, c := range b.headshots {
		hits += c[0]
	}
	return players, hits
}

// Contribute adds a finished match's people to its baseline. A bot is left out, and so is
// any player a gameplay rule produced evidence about in this match, flag-only or not, and
// any slot skip names (the caller's own reasons: other evidence about the player).
func (m *Match) Contribute(skip func(slot uint32) bool) {
	if m.Baseline == nil {
		return
	}
	flagged := m.Evaluate()
	for slot, p := range m.Players {
		if p.Bot || len(flagged[slot]) > 0 || (skip != nil && skip(slot)) {
			continue
		}
		tier := SkillTier(p.MMR)
		if len(p.TTDms) >= m.cfg.TTDMinOwn {
			m.Baseline.addReaction(tier, median(p.TTDms))
		}
		for w, c := range p.weapons {
			m.Baseline.addHits(w, tier, c[0], c[1])
		}
	}
}

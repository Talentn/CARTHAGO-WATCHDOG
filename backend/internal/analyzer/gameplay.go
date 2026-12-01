package analyzer

import (
	"errors"
	"fmt"
	"math"
	"sort"

	pb "carthago/backend/gen/carthago/v1"
)

// Match accumulates one match's gameplay telemetry across batches and evaluates the
// behavioural rules over it. Aim samples are folded in incrementally (only counters and the
// last sample are kept), reaction and trigger samples are capped, and slots are limited to
// MaxSlots, so memory per match is bounded no matter how long it runs or what a game server
// sends.
type Match struct {
	cfg      Config
	TickRate uint32
	Players  map[uint32]*Player
	// open exposures: observer<<32|target -> tick the target became visible
	visible map[uint64]uint32
	sight   *sightState
	// Baseline, when set, is the tenant's cross-match baseline the time-to-damage and
	// headshot rules compare with (baseline.go). Without it they use the lobby and the
	// rating curve.
	Baseline *Baseline
}

// Player is the per-slot accumulator.
type Player struct {
	Slot       uint32
	SessionID  string
	PlayerHash string
	MMR        int32
	Bot        bool // the game server says this slot is computer-controlled
	// AimAssist: the game server says the game itself turns this player's view (aim
	// assistance). The snap rule cannot tell that from an aimbot.
	AimAssist bool

	// view holds the last 2w+1 consecutive aim samples, w being the snap window in ticks.
	view       []viewSample
	snapQuiet  int // ticks left in which a lock just counted is not counted again
	AimSamples int
	SnapLocks  int

	Hits, Headshots int
	// weapons: hits and headshots per weapon name, for the headshot baseline. Bounded by
	// maxWeapons; hits with further names go under "".
	weapons map[string]*[2]int
	// headshotLooks is how many times the headshot test has looked at this player, and
	// headshot what it found the first time it found something.
	headshotLooks int
	headshot      *headshotFinding
	TTDms         []float64
	lastShot      uint32 // tick of the player's latest shot, hit or miss
	haveShot      bool

	// FireDelayMs are the times from the crosshair arriving on an enemy to the player's
	// next shot. onTarget is the tick of an arrival no shot has followed yet.
	FireDelayMs []float64
	onTarget    uint32
	haveTarget  bool

	// Sight (sight.go): moments with a close opponent the player could not see, and those
	// of them with the crosshair staying on such an opponent; opponents who came into
	// view after being hidden, and those of them the crosshair was already on.
	HiddenSamples, HiddenTracked int
	Appearances, PreAimed        int

	CmdTicks, Cmds uint64
	cmdTo          uint32 // end of the latest command window
	haveCmd        bool

	triggerUs []uint64

	decoyTracker DecoyTracker
}

const (
	maxTriggerSamples = 512
	maxTTDSamples     = 2048
	maxFireSamples    = 2048
	maxWeapons        = 32
	// MaxSlots bounds the slot numbers a match may use.
	MaxSlots = 256
	// refTickRate is the tick rate the per-tick thresholds are written for.
	refTickRate = 64
)

// CheckBatch rejects a batch the analyzer cannot hold in bounded memory or that would be
// stored and shown as is: slot numbers, identifier lengths and track shapes.
func CheckBatch(b *pb.GameplayBatch) error {
	if b.TickRate > 1000 {
		return errors.New("tick_rate above 1000")
	}
	slot := func(s uint32) bool { return s < MaxSlots }
	for _, p := range b.Players {
		if !slot(p.Slot) {
			return fmt.Errorf("player slot %d: slots are 0-%d", p.Slot, MaxSlots-1)
		}
		if len(p.SessionId) > 128 || !printable(p.PlayerHash, 128) {
			return fmt.Errorf("player slot %d: session_id and player_hash are at most 128 printable ASCII bytes", p.Slot)
		}
	}
	for _, t := range b.Aim {
		if !slot(t.Slot) || len(t.Yaw) != len(t.Pitch) {
			return fmt.Errorf("aim track for slot %d: bad slot, or yaw and pitch differ in length", t.Slot)
		}
	}
	for _, s := range b.Shots {
		if !slot(s.Slot) || s.TargetSlot < -1 || s.TargetSlot >= MaxSlots {
			return fmt.Errorf("shot by slot %d at target %d: slots are 0-%d", s.Slot, s.TargetSlot, MaxSlots-1)
		}
	}
	for _, v := range b.Visibility {
		if !slot(v.ObserverSlot) || !slot(v.TargetSlot) {
			return fmt.Errorf("visibility %d->%d: slots are 0-%d", v.ObserverSlot, v.TargetSlot, MaxSlots-1)
		}
	}
	for _, c := range b.Crosshair {
		if !slot(c.Slot) || !slot(c.TargetSlot) {
			return fmt.Errorf("crosshair %d->%d: slots are 0-%d", c.Slot, c.TargetSlot, MaxSlots-1)
		}
	}
	for _, c := range b.Commands {
		if !slot(c.Slot) || c.TickTo < c.TickFrom {
			return fmt.Errorf("command window for slot %d: bad slot, or it ends before it starts", c.Slot)
		}
	}
	for _, t := range b.Triggers {
		if !slot(t.Slot) {
			return fmt.Errorf("trigger presses for slot %d: slots are 0-%d", t.Slot, MaxSlots-1)
		}
	}
	return nil
}

func printable(s string, max int) bool {
	if len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

func NewMatch(c Config) *Match {
	return &Match{cfg: c, Players: map[uint32]*Player{}, visible: map[uint64]uint32{}}
}

// player returns the accumulator for a slot, or nil for a slot outside 0..MaxSlots-1.
func (m *Match) player(slot uint32) *Player {
	p := m.Players[slot]
	if p == nil {
		if slot >= MaxSlots {
			return nil
		}
		p = &Player{Slot: slot}
		m.Players[slot] = p
	}
	return p
}

func (m *Match) rate() float64 {
	if m.TickRate == 0 {
		return refTickRate
	}
	return float64(m.TickRate)
}

// Add folds one batch into the match. Batches must arrive in batch_seq order (the pipeline
// rejects duplicates before calling Add). Records naming a slot outside 0..MaxSlots-1 are
// ignored; CheckBatch reports them to the sender.
func (m *Match) Add(b *pb.GameplayBatch) {
	if b.TickRate != 0 {
		m.TickRate = b.TickRate
	}
	for _, mp := range b.Players {
		if p := m.player(mp.Slot); p != nil {
			p.SessionID, p.PlayerHash, p.MMR, p.Bot, p.AimAssist = mp.SessionId, mp.PlayerHash, mp.Mmr, mp.Bot, mp.AimAssist
		}
	}
	// The snap threshold is an angular speed. Below the reference tick rate one tick is
	// longer and the same hand movement covers more degrees in it, so the step is scaled
	// up. Above it one tick is shorter, and a jump that takes one reference tick is spread
	// over several: the rule then looks at the movement over that many ticks, so that a
	// faster server sees what a 64 Hz server would. The threshold itself is never scaled
	// down.
	snapDeg, window := m.cfg.SnapDeg*math.Max(1, refTickRate/m.rate()), snapWindow(m.rate())
	for _, t := range b.Aim {
		if p := m.player(t.Slot); p != nil {
			p.addAim(t, snapDeg, m.cfg.SnapSettleDeg, window)
		}
	}
	m.addCombat(b.Shots, b.Visibility, b.Crosshair)
	for _, p := range m.Players {
		m.headshotLook(p)
	}
	m.addSight(b)
	// A stalled client sends nothing and then catches up; the SDK reports no window for the
	// silent stretch. Those ticks still passed, so a short gap between two windows counts as
	// ticks without commands. A long gap is an absence, not a stall.
	maxGap := uint32(4 * m.rate())
	for _, c := range b.Commands {
		p := m.player(c.Slot)
		if p == nil || c.TickTo <= c.TickFrom {
			continue
		}
		if p.haveCmd && c.TickFrom < p.cmdTo {
			continue // overlaps a window already counted
		}
		if p.haveCmd && c.TickFrom-p.cmdTo <= maxGap {
			p.CmdTicks += uint64(c.TickFrom - p.cmdTo)
		}
		p.cmdTo, p.haveCmd = c.TickTo, true
		p.CmdTicks += uint64(c.TickTo - c.TickFrom)
		p.Cmds += uint64(c.Commands)
	}
	for _, t := range b.Triggers {
		p := m.player(t.Slot)
		if p == nil {
			continue
		}
		p.triggerUs = append(p.triggerUs, t.ClientTimeUs...)
		if n := len(p.triggerUs); n > maxTriggerSamples {
			p.triggerUs = append(p.triggerUs[:0], p.triggerUs[n-maxTriggerSamples:]...)
		}
	}
	for _, di := range b.DecoyInteractions {
		p := m.player(di.Slot)
		if p == nil || di.DecoyId == 0 {
			continue
		}
		kind, ok := DecoyKindFromProto(di.Kind)
		if !ok {
			continue
		}
		p.decoyTracker.Add(DecoyEvent{
			DecoyID:     fmt.Sprintf("%d", di.DecoyId),
			Kind:        kind,
			Tick:        di.Tick,
			AimErrorDeg: float64(di.AimErrorDeg),
			DistanceM:   float64(di.DistanceM),
		}, m.cfg.DecoyMaxAimErrorDeg)
	}
}

// angleStep is the angular distance between two view angles in degrees, with yaw wrapped so a
// turn across 0/360 is not mistaken for a full-circle snap.
func angleStep(y0, p0, y1, p1 float64) float64 {
	dy := math.Mod(y1-y0+540, 360) - 180
	dp := p1 - p0
	return math.Hypot(dy, dp)
}

type viewSample struct {
	tick       uint32
	yaw, pitch float64
}

// snapWindow is how many ticks the snap rule's "one tick" is at a tick rate: one up to
// the reference rate, and the number of ticks that last as long as one reference tick
// above it. It is bounded so the samples kept per player are.
func snapWindow(rate float64) int {
	return max(1, min(16, int(math.Round(rate/refTickRate))))
}

// addAim folds samples in as they arrive (snap thresholds are applied here, not at Evaluate),
// keeping only the last 2w+1 samples so a long match costs constant memory.
//
// A snap-and-lock is a movement of more than snapDeg over w ticks followed by less than
// snapSettle over the next w, all on consecutive ticks. With w = 1 that is one step above
// the threshold and the next below the settle limit.
func (p *Player) addAim(t *pb.AimTrack, snapDeg, snapSettle float64, w int) {
	n := min(len(t.Yaw), len(t.Pitch))
	for i := range n {
		s := viewSample{t.FirstTick + uint32(i), float64(t.Yaw[i]), float64(t.Pitch[i])}
		p.AimSamples++
		if k := len(p.view); k > 0 && s.tick != p.view[k-1].tick+1 {
			p.view, p.snapQuiet = p.view[:0], 0
		}
		if len(p.view) == 2*w+1 {
			copy(p.view, p.view[1:])
			p.view = p.view[:2*w]
		} else if len(p.view) > 2*w+1 {
			p.view = p.view[:0] // the tick rate changed mid-match
		}
		p.view = append(p.view, s)
		if p.snapQuiet > 0 {
			p.snapQuiet--
			continue
		}
		if len(p.view) < 2*w+1 {
			continue
		}
		a, b := p.view[0], p.view[w]
		if angleStep(a.yaw, a.pitch, b.yaw, b.pitch) > snapDeg && angleStep(b.yaw, b.pitch, s.yaw, s.pitch) < snapSettle {
			p.SnapLocks++
			// The same jump is inside the next w-1 windows as well.
			p.snapQuiet = w - 1
		}
	}
}

// consumed marks an exposure whose reaction sample was already taken.
const consumed = math.MaxUint32

type combatEvent struct {
	tick  uint32
	vis   *pb.VisibilityEvent
	cross *pb.CrosshairEvent
	shot  *pb.ShotEvent
}

func (m *Match) addCombat(shots []*pb.ShotEvent, vis []*pb.VisibilityEvent, cross []*pb.CrosshairEvent) {
	evs := make([]combatEvent, 0, len(shots)+len(vis)+len(cross))
	for _, v := range vis {
		evs = append(evs, combatEvent{tick: v.Tick, vis: v})
	}
	for _, c := range cross {
		evs = append(evs, combatEvent{tick: c.Tick, cross: c})
	}
	for _, s := range shots {
		evs = append(evs, combatEvent{tick: s.Tick, shot: s})
	}
	// Visibility and the crosshair before shots on the same tick: a target that appears and
	// is hit on one tick is a 0 ms reaction, which is exactly what the TTD rule should see,
	// and a shot on the tick the crosshair arrives is a 0 ms fire delay.
	sort.SliceStable(evs, func(i, j int) bool {
		if evs[i].tick != evs[j].tick {
			return evs[i].tick < evs[j].tick
		}
		return evs[i].shot == nil && evs[j].shot != nil
	})
	rate := m.rate()
	// A player already shooting when the target came into view is spraying or pre-firing a
	// known angle, not reacting: that exposure gives no reaction sample.
	prefire := uint32(rate / 2)
	for _, e := range evs {
		if v := e.vis; v != nil {
			if v.ObserverSlot >= MaxSlots || v.TargetSlot >= MaxSlots {
				continue
			}
			key := uint64(v.ObserverSlot)<<32 | uint64(v.TargetSlot)
			if v.Visible {
				if _, open := m.visible[key]; !open {
					m.visible[key] = v.Tick
				}
			} else {
				delete(m.visible, key)
			}
			continue
		}
		if c := e.cross; c != nil {
			if p := m.player(c.Slot); p != nil {
				p.onTarget, p.haveTarget = c.Tick, true
			}
			continue
		}
		s := e.shot
		p := m.player(s.Slot)
		if p == nil {
			continue
		}
		before, hadShot := p.lastShot, p.haveShot
		if !p.haveShot || s.Tick > p.lastShot {
			p.lastShot, p.haveShot = s.Tick, true
		}
		if p.haveTarget && s.Tick >= p.onTarget {
			// The first shot after the crosshair arrived, hit or miss, within a second. As
			// with reactions, a player who was already shooting gives no sample.
			since := p.onTarget
			if s.Tick-since <= uint32(rate) && !(hadShot && before <= since && since-before <= prefire) && len(p.FireDelayMs) < maxFireSamples {
				p.FireDelayMs = append(p.FireDelayMs, float64(s.Tick-since)*1000/rate)
			}
			p.haveTarget = false
		}
		if !s.Hit {
			continue
		}
		p.Hits++
		if s.Headshot {
			p.Headshots++
		}
		p.countWeapon(s.Weapon, s.Headshot)
		if s.TargetSlot >= 0 && s.TargetSlot < MaxSlots {
			key := uint64(s.Slot)<<32 | uint64(uint32(s.TargetSlot))
			// A shot stamped before the exposure began (events from different batches arriving
			// out of order) says nothing about the reaction and must not be subtracted.
			if since, open := m.visible[key]; open && since != consumed && s.Tick >= since {
				if !(hadShot && before <= since && since-before <= prefire) && len(p.TTDms) < maxTTDSamples {
					p.TTDms = append(p.TTDms, float64(s.Tick-since)*1000/rate)
				}
				// One reaction sample per exposure: follow-up hits are tracking, not reaction.
				m.visible[key] = consumed
			}
		}
	}
}

// expectedHeadshotRate is the baseline headshot fraction of hits for a skill rating. Higher
// MMR players legitimately land more headshots, so the test is against their peers, not the
// population. 0 means unknown and uses the overall average.
func expectedHeadshotRate(mmr int32) float64 {
	if mmr <= 0 {
		return 0.25
	}
	r := 0.18 + 0.12*float64(mmr-1500)/1000
	return math.Max(0.08, math.Min(0.45, r))
}

// headshotOutlier is the headshot test at one moment of a match against the baseline for
// the rating: the chance of at least this many headshots among the hits, and whether that
// is evidence at the significance HeadshotZ.
func (c Config) headshotOutlier(headshots, hits int, mmr int32) (tail float64, ok bool) {
	return c.headshotTest(headshots, hits, expectedHeadshotRate(mmr), normalTail(c.HeadshotZ))
}

// headshotTest is the test against a baseline share exp at significance alpha.
//
// The chance is the exact binomial tail, not its normal approximation: at a low baseline and
// a few dozen hits the approximation understates the chance of a lucky streak several times
// over. The margin keeps a large sample from flagging a small real difference between a
// player and the baseline.
func (c Config) headshotTest(headshots, hits int, exp, alpha float64) (tail float64, ok bool) {
	if hits < c.HeadshotMinShots {
		return 1, false
	}
	if float64(headshots)/float64(hits)-exp < c.HeadshotMinExcess {
		return 1, false
	}
	tail = binomialTail(headshots, hits, exp)
	return tail, tail < alpha
}

// headshotLookEvery is how many hits lie between two looks of the headshot test.
const headshotLookEvery = 20

// headshotFinding is what the headshot test found at the look that found something.
type headshotFinding struct {
	headshots, hits int
	exp, tail       float64
	baseline        bool // exp rests on the cross-match baseline for a weapon used
}

func (p *Player) countWeapon(weapon string, headshot bool) {
	c := p.weapons[weapon]
	if c == nil {
		if p.weapons == nil {
			p.weapons = map[string]*[2]int{}
		}
		if len(p.weapons) >= maxWeapons {
			weapon = ""
		}
		if c = p.weapons[weapon]; c == nil {
			c = &[2]int{}
			p.weapons[weapon] = c
		}
	}
	c[0]++
	if headshot {
		c[1]++
	}
}

// expectedHeadshots is the share of headshots expected among a player's hits: per weapon
// the rating curve, or what the tenant's finished matches show for that weapon at the
// player's skill tier when that is higher and rests on enough hits, weighted by the
// player's hits with each weapon. A weapon that lands more headshots than the curve
// assumes then raises the baseline for those who use it, and only for them.
//
// The headshots are then a sum of trials with different chances. Their upper tail is at
// most that of a binomial with the mean chance (Hoeffding 1956, for counts at least one
// above the mean), so the binomial test at the weighted mean does not understate the
// chance of a lucky streak.
func (m *Match) expectedHeadshots(p *Player) (exp float64, baseline bool) {
	curve := expectedHeadshotRate(p.MMR)
	if m.Baseline == nil || p.Hits == 0 {
		return curve, false
	}
	tier, sum := SkillTier(p.MMR), 0.0
	for w, c := range p.weapons {
		rate := curve
		if r, ok := m.Baseline.headshotRate(w, tier, m.cfg.HeadshotBaselineMinHits); ok && r > rate {
			rate, baseline = math.Min(r, 0.9), true
		}
		sum += rate * float64(c[0])
	}
	return sum / float64(p.Hits), baseline
}

// headshotLook runs the headshot test on a player once a batch is in, if the player's
// hits have reached the next look: HeadshotMinShots, and headshotLookEvery more for every
// look already made. A match that arrives in few batches is looked at few times.
//
// Every look is a chance for a lucky streak to be taken for evidence. Look k (from 0)
// tests at HeadshotZ's significance divided by (k+1)(k+2); those shares add up to one, so
// over a whole match, however long and however it is cut into batches, an honest player
// at the baseline is flagged with at most the chance HeadshotZ stands for. What a look
// finds stays found.
func (m *Match) headshotLook(p *Player) {
	c := m.cfg
	if p.headshot != nil || p.Hits < c.HeadshotMinShots+headshotLookEvery*p.headshotLooks {
		return
	}
	k := float64(p.headshotLooks)
	p.headshotLooks++
	exp, baseline := m.expectedHeadshots(p)
	if tail, ok := c.headshotTest(p.Headshots, p.Hits, exp, normalTail(c.HeadshotZ)/((k+1)*(k+2))); ok {
		p.headshot = &headshotFinding{p.Headshots, p.Hits, exp, tail, baseline}
	}
}

// score maps how far a statistic is past its threshold onto 0.5..0.99.
func score(over, threshold float64) float64 {
	if threshold <= 0 {
		return 0.5
	}
	return math.Max(0.5, math.Min(0.99, 0.5+(over-threshold)/(2*threshold)))
}

// Evaluate runs every behavioural rule and returns evidence by slot. It is idempotent over the
// accumulated state; the pipeline dedupes on (match, slot, rule).
func (m *Match) Evaluate() map[uint32][]Evidence {
	c := m.cfg
	out := map[uint32][]Evidence{}
	add := func(slot uint32, e Evidence) { out[slot] = append(out[slot], e) }

	for slot, p := range m.Players {
		if p.SnapLocks >= c.SnapMin {
			e := Evidence{Rule: "angle_snap", Severity: SeverityLow, Score: score(float64(p.SnapLocks), float64(c.SnapMin)),
				Summary: fmt.Sprintf("%d snap-and-lock aim movements (>%.0f° in one tick, then <%.1f°)", p.SnapLocks, c.SnapDeg, c.SnapSettleDeg)}
			if p.AimAssist {
				// An assist that turns the view onto a target is the same movement. Until the
				// rule is measured on a game's own assist it is recorded and counts for nothing.
				e.Trial = "the game aims for this player (aim assistance), which the rule cannot tell from an aimbot"
			}
			add(slot, e)
		}
		if f := p.headshot; f != nil {
			z, against := binomialZ(f.headshots, f.hits, f.exp), fmt.Sprintf("at MMR %d", p.MMR)
			if f.baseline {
				against += " with the weapons used"
			}
			add(slot, Evidence{Rule: "headshot_rate", Severity: SeverityMedium, Score: score(z, c.HeadshotZ),
				Summary: fmt.Sprintf("headshot rate %.0f%% over %d hits vs %.0f%% expected %s (chance %.1e)",
					100*float64(f.headshots)/float64(f.hits), f.hits, 100*f.exp, against, f.tail)})
		}
		if r, ok := m.lobbyReaction(slot); ok && r.z < -c.TTDZ && r.medianMs < ttdFastMs {
			add(slot, Evidence{Rule: "time_to_damage", Severity: SeverityMedium, Score: score(-r.z, c.TTDZ),
				Summary: fmt.Sprintf("median reaction %.0f ms vs %.0f ms for the lobby (robust z=%.1f, %d samples)", r.medianMs, r.againstMs, r.z, len(p.TTDms))})
		} else if r, n, ok := m.baselineReaction(slot); ok && r.z < -c.TTDZ && r.medianMs < ttdFastMs-m.tickSlackMs() {
			add(slot, Evidence{Rule: RuleReactionBaseline, Severity: SeverityMedium, Score: score(-r.z, c.TTDZ),
				Summary: fmt.Sprintf("median reaction %.0f ms vs %.0f ms for %d players of this skill tier in earlier matches (robust z=%.1f, %d samples)",
					r.medianMs, r.againstMs, n, r.z, len(p.TTDms))})
		}
		if p.CmdTicks >= uint64(c.CmdMinTicks) {
			if r := float64(p.Cmds) / float64(p.CmdTicks); r > c.CmdRatio {
				add(slot, Evidence{Rule: "command_rate", Severity: SeverityHigh, Score: score(r-1, c.CmdRatio-1),
					Summary: fmt.Sprintf("%.3f commands per tick over %d ticks (speedhack threshold %.2f)", r, p.CmdTicks, c.CmdRatio)})
			}
		}
		if cv, n, ok := triggerCV(p.triggerUs, c.TriggerMaxCV); ok && n >= c.TriggerMinPresses && cv < c.TriggerMaxCV {
			add(slot, Evidence{Rule: "macro_interval", Severity: SeverityMedium, Score: score(c.TriggerMaxCV, cv+1e-9) * 0.9,
				Summary: fmt.Sprintf("trigger presses %d with interval CV %.4f (scripted below %.2f)", n, cv, c.TriggerMaxCV)})
		}
		if e, ok := p.decoyTracker.Evaluate(c); ok {
			add(slot, e)
		}
	}
	return out
}

// RuleReactionBaseline is the time-to-damage comparison with the cross-match baseline
// instead of the lobby. It is a rule of its own, and new: it starts flag-only
// (TrialByDefault).
const RuleReactionBaseline = "time_to_damage_baseline"

// ttdFastMs: a median reaction time at or above it is not evidence however far it is from
// everybody else's.
const ttdFastMs = 180

// tickSlackMs is how much longer one tick is than a tick at the reference rate. A reaction
// time is known to within a tick; on a slow server that is enough to carry an ordinary
// median below ttdFastMs.
func (m *Match) tickSlackMs() float64 {
	return math.Max(0, 1000/m.rate()-1000.0/refTickRate)
}

// reactionVerdict is a player's median reaction time against what it is compared with.
type reactionVerdict struct {
	medianMs, againstMs, z float64
}

// lobbyReaction compares a player's median reaction time with the reaction samples of
// the other people in the lobby. ok is false when there is too little to compare. Bots
// are not people: a lobby of them says nothing about how fast a person reacts.
func (m *Match) lobbyReaction(slot uint32) (v reactionVerdict, ok bool) {
	c, p := m.cfg, m.Players[slot]
	if p == nil || len(p.TTDms) < c.TTDMinOwn {
		return v, false
	}
	var others []float64
	players := 0
	for s, o := range m.Players {
		if s != slot && !o.Bot && len(o.TTDms) > 0 {
			others = append(others, o.TTDms...)
			players++
		}
	}
	if len(others) < c.TTDMinSamples || players < c.TTDMinPlayers {
		return v, false
	}
	v.medianMs = median(p.TTDms)
	v.z, v.againstMs = robustZ(v.medianMs, others), median(others)
	return v, true
}

// baselineReaction compares a player's median reaction time with the medians of the
// players of the same skill tier in the tenant's earlier matches, on a logarithmic scale;
// n is how many those are. Who else is in this lobby decides nothing. ok is false without
// a baseline, or while it holds fewer than TTDBaselineMin players of the tier.
func (m *Match) baselineReaction(slot uint32) (v reactionVerdict, n int, ok bool) {
	c, p := m.cfg, m.Players[slot]
	if p == nil || len(p.TTDms) < c.TTDMinOwn {
		return v, 0, false
	}
	v.medianMs = median(p.TTDms)
	v.z, v.againstMs, n, ok = m.Baseline.reactionZ(SkillTier(p.MMR), v.medianMs, c.TTDBaselineMin)
	return v, n, ok
}

// othersTTD is every other player's reaction samples and how many players they come from.
// It is what the per-player summary reports; the time-to-damage rule uses lobbyReaction.
func othersTTD(m *Match, slot uint32) (samples []float64, players int) {
	for s, p := range m.Players {
		if s != slot && len(p.TTDms) > 0 {
			samples = append(samples, p.TTDms...)
			players++
		}
	}
	return samples, players
}

// triggerCV is the coefficient of variation of inter-press intervals, over intervals shorter
// than a second (presses separated by longer gaps are distinct engagements, not a burst).
//
// ok is false when the timestamps cannot support the verdict: if every gap between presses is
// a multiple of one step (the game stamps presses with tick or frame times), a steady human
// rhythm lands on the same few values and looks as regular as a script. The step must be
// small against the spread the rule tests for.
func triggerCV(us []uint64, maxCV float64) (cv float64, presses int, ok bool) {
	var iv []float64
	var step uint64
	for i := 1; i < len(us); i++ {
		if us[i] > us[i-1] {
			d := us[i] - us[i-1]
			step = gcd(step, d)
			if d < 1e6 {
				iv = append(iv, float64(d))
			}
		}
	}
	if len(iv) < 2 {
		return 0, len(iv) + 1, false
	}
	m := mean(iv)
	if m == 0 || float64(step) > maxCV*m {
		return 0, len(iv) + 1, false
	}
	return stddev(iv) / m, len(iv) + 1, true
}

func gcd(a, b uint64) uint64 {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

// GameplayRules are the rules Evaluate runs.
var GameplayRules = []string{"angle_snap", "headshot_rate", "time_to_damage", RuleReactionBaseline, "command_rate", "macro_interval"}

// Judged says, per gameplay rule, whether the match holds enough about a slot for the rule
// to have given a verdict. A rule that was not judged did not clear the player: it had too
// little to go on. It is what detection coverage is measured with.
func (m *Match) Judged(slot uint32) map[string]bool {
	out := map[string]bool{}
	p := m.Players[slot]
	if p == nil {
		return out
	}
	c := m.cfg
	out["angle_snap"] = p.AimSamples > 0
	out["headshot_rate"] = p.Hits >= c.HeadshotMinShots
	_, out["time_to_damage"] = m.lobbyReaction(slot)
	_, _, out[RuleReactionBaseline] = m.baselineReaction(slot)
	out["command_rate"] = p.CmdTicks >= uint64(c.CmdMinTicks)
	_, n, ok := triggerCV(p.triggerUs, c.TriggerMaxCV)
	out["macro_interval"] = ok && n >= c.TriggerMinPresses
	return out
}

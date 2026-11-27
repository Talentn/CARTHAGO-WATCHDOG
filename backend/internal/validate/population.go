// Package validate measures the gameplay rules on synthetic matches whose ground truth is
// known: how often each rule flags an honest player (false positives), how often it finds
// a player with a given tell (recall), how soon, and how often it had enough to go on at
// all (coverage). Nothing here runs in the gateway.
//
// The matches are made up. Every distribution in this file is an assumption written down
// by hand: how fast people flick, how their reaction times spread, what a connection
// stall does to the view angles a server samples, how a snapping aim assist moves the
// view. The honest players' habits follow the ones the Oracle's training data assumes
// (internal/oracle/train), so the two can be compared. What a run shows is how the rules
// behave under these assumptions and where they break when one is changed. It does not
// show a false-positive rate for real players, and no figure from it may be quoted as
// one. The scenarios exist to make each known way an honest player can look like a
// cheater a test that runs, and to notice when a change to a rule or a threshold moves
// the result.
//
// The cheating players are telemetry with a tell laid over it (a view angle that jumps,
// a headshot share, a reaction time). There is no cheat here and nothing that could be
// used as one.
package validate

import (
	"math"
	"sort"

	pb "carthago/backend/gen/carthago/v1"
)

// Cheat is the tell a synthetic player has; Honest for none.
type Cheat string

const (
	Honest Cheat = "honest"
	// AimSnap: the view jumps onto a target within one tick and stays there.
	AimSnap Cheat = "aim_snap"
	// AimSmoothed: the same jump spread over a few ticks, as a "humanised" aimbot does.
	AimSmoothed Cheat = "aim_smoothed"
	// Headshots: 55 to 92% of hits are headshots. HeadshotsSubtle: 10 to 30 points more
	// than the player's own rate.
	Headshots       Cheat = "headshots"
	HeadshotsSubtle Cheat = "headshots_subtle"
	// Reaction: most first hits land 15 to 100 ms after the target appeared.
	// ReactionSubtle: a quarter to a half of them, at 90 to 170 ms.
	Reaction       Cheat = "reaction"
	ReactionSubtle Cheat = "reaction_subtle"
	// Speed: 1.10 to 1.6 commands per tick. SpeedSubtle: 1.025 to 1.085.
	Speed       Cheat = "speed"
	SpeedSubtle Cheat = "speed_subtle"
	// Macro: trigger presses with an interval spread of 0.2 to 1.8%. MacroSubtle: 2 to 7%.
	Macro       Cheat = "macro"
	MacroSubtle Cheat = "macro_subtle"
)

// Cheats in the order reports list them.
var Cheats = []Cheat{AimSnap, AimSmoothed, Headshots, HeadshotsSubtle, Reaction, ReactionSubtle, Speed, SpeedSubtle, Macro, MacroSubtle}

// RuleFor is the rule that is there to find a tell.
var RuleFor = map[Cheat]string{
	AimSnap: "angle_snap", AimSmoothed: "angle_snap", Headshots: "headshot_rate", HeadshotsSubtle: "headshot_rate",
	Reaction: "time_to_damage", ReactionSubtle: "time_to_damage", Speed: "command_rate", SpeedSubtle: "command_rate",
	Macro: "macro_interval", MacroSubtle: "macro_interval",
}

// Weapon is one kind of weapon in a scenario: the share of fights it is used in and how
// its headshot share compares with a rifle's.
type Weapon struct {
	Name  string
	Share float64
	Head  float64
}

// Scenario describes the matches of one run. The zero value of a field means the default
// written next to it.
type Scenario struct {
	Name  string
	About string

	TickRate uint32 // 64
	Seconds  int    // 600
	Players  int    // people in a match: 10
	Bots     int    // computer-controlled slots besides them
	// BotReactMs is a bot's time from seeing a target to hitting it: 700.
	BotReactMs float64

	Device pb.InputDevice // mouse and keyboard
	// AimAssist: the game turns an assisted player's view onto a target by itself, within
	// one tick, in four fights out of ten.
	AimAssist bool
	// Sens bounds how fast the players flick against the median player: 0.7 to 1.4.
	Sens [2]float64
	// PingMs bounds the players' round-trip time: 15 to 80. FirstPingMs, when set, is the
	// first player's.
	PingMs      [2]float64
	FirstPingMs float64
	// Stalls is how often a minute a player's connection holds commands back for 80 to
	// 400 ms and then delivers them at once.
	Stalls float64
	// ViewResets is how often a minute the game itself sets a player's view (a respawn, a
	// teleport). ViewResetReported: the integration reports it as the server SDK's
	// MatchRecorder::view_reset does, by leaving the tick of the new view out of the aim
	// track. Without it the server goes on sampling across the change.
	ViewResets        float64
	ViewResetReported bool

	// MMRMean and MMRSd describe the players' ratings: 1500 and 300. FirstMMR, when set, is
	// the first player's. Unrated: the game server sends no rating.
	MMRMean, MMRSd float64
	FirstMMR       int32
	Unrated        bool
	// Weapons are the kinds in use; one rifle by default.
	Weapons []Weapon
	// TickStamps: trigger presses carry the server tick's time instead of the client's.
	TickStamps bool
}

func (s Scenario) withDefaults() Scenario {
	if s.TickRate == 0 {
		s.TickRate = 64
	}
	if s.Seconds == 0 {
		s.Seconds = 600
	}
	if s.Players == 0 {
		s.Players = 10
	}
	if s.BotReactMs == 0 {
		s.BotReactMs = 700
	}
	if s.Device == pb.InputDevice_INPUT_DEVICE_UNSPECIFIED {
		s.Device = pb.InputDevice_INPUT_DEVICE_MOUSE_KEYBOARD
	}
	if s.Sens == [2]float64{} {
		s.Sens = [2]float64{0.7, 1.4}
	}
	if s.PingMs == [2]float64{} {
		s.PingMs = [2]float64{15, 80}
	}
	if s.MMRMean == 0 {
		s.MMRMean = 1500
	}
	if s.MMRSd == 0 {
		s.MMRSd = 300
	}
	if len(s.Weapons) == 0 {
		s.Weapons = []Weapon{{Name: "rifle", Share: 1, Head: 1}}
	}
	return s
}

// Scenarios is the suite a validation run goes through. The first is the reference: a
// ten-player match of ten minutes on a 64 Hz server, mouse and keyboard, ordinary
// connections. Each of the others changes one thing that the rules do not know about, or
// know little about.
func Scenarios() []Scenario {
	const (
		controller = pb.InputDevice_INPUT_DEVICE_CONTROLLER
		touch      = pb.InputDevice_INPUT_DEVICE_TOUCH
	)
	return []Scenario{
		{Name: "reference", About: "10 players, 10 minutes, 64 Hz, mouse and keyboard, 15-80 ms round trip"},
		{Name: "tick_128", About: "the same on a 128 Hz server", TickRate: 128},
		{Name: "tick_20", About: "the same on a 20 Hz server", TickRate: 20},
		{Name: "high_sensitivity", About: "players who flick 1.6 to 2.5 times as fast as the median", Sens: [2]float64{1.6, 2.5}},
		{Name: "controller", About: "controllers without aim assist", Device: controller},
		{Name: "controller_snap_assist", About: "controllers, and the game snaps an assisted player's view onto a target", Device: controller, AimAssist: true},
		{Name: "touch", About: "touch screens: a swipe ends when the finger lifts", Device: touch},
		{Name: "connection_stalls", About: "80-250 ms round trip and six stalls a minute", PingMs: [2]float64{80, 250}, Stalls: 6},
		{Name: "lan_player", About: "one player at 5 ms among players at 120-200 ms", PingMs: [2]float64{120, 200}, FirstPingMs: 5},
		{Name: "bots", About: "4 people and 6 bots that take 700 ms to hit", Players: 4, Bots: 6},
		{Name: "small_lobby", About: "4 players", Players: 4},
		{Name: "strong_player", About: "one player rated 2500 among players rated about 1000", MMRMean: 1000, MMRSd: 120, FirstMMR: 2500},
		{Name: "unrated", About: "the game server sends no rating", Unrated: true},
		{Name: "headshot_weapons", About: "half the fights with a weapon that lands twice a rifle's share of headshots",
			Weapons: []Weapon{{Name: "rifle", Share: 0.5, Head: 1}, {Name: "marksman", Share: 0.5, Head: 2}}},
		{Name: "view_resets", About: "the game sets a player's view once a minute and the integration does not report it (no view_reset)", ViewResets: 1},
		{Name: "view_resets_reported", About: "the same, reported as the server SDK's view_reset does: a gap of one tick in the aim track", ViewResets: 1, ViewResetReported: true},
		{Name: "tick_stamps", About: "trigger presses stamped with the server tick", TickStamps: true},
		{Name: "long_match", About: "40 minutes", Seconds: 2400},
	}
}

// ScenarioNamed finds a scenario of the suite.
func ScenarioNamed(name string) (Scenario, bool) {
	for _, s := range Scenarios() {
		if s.Name == name {
			return s, true
		}
	}
	return Scenario{}, false
}

// rng is splitmix64: small, fast and identical on every platform.
type rng struct{ s uint64 }

func (r *rng) next() uint64 {
	r.s += 0x9e3779b97f4a7c15
	z := r.s
	z = (z ^ z>>30) * 0xbf58476d1ce4e5b9
	z = (z ^ z>>27) * 0x94d049bb133111eb
	return z ^ z>>31
}
func (r *rng) unit() float64                { return float64(r.next()>>11) / (1 << 53) }
func (r *rng) between(a, b float64) float64 { return a + (b-a)*r.unit() }
func (r *rng) intn(n int) int               { return int(r.next() % uint64(n)) } // #nosec G115 -- n is a positive count of the synthetic match; the remainder is below it
func (r *rng) chance(p float64) bool        { return r.unit() < p }
func (r *rng) normal() float64 {
	return math.Sqrt(-2*math.Log(1-r.unit())) * math.Cos(2*math.Pi*r.unit())
}
func (r *rng) poisson(mean float64) int {
	n, limit, p := 0, math.Exp(-mean), r.unit()
	for p > limit && n < 1000 {
		n++
		p *= r.unit()
	}
	return n
}

func clamp(x, lo, hi float64) float64 { return math.Max(lo, math.Min(hi, x)) }

// ratedHeadshot is the headshot share the gateway expects at a rating
// (analyzer.expectedHeadshotRate). The honest players' own shares are drawn around it.
func ratedHeadshot(mmr int32) float64 {
	return clamp(0.18+0.12*float64(mmr-1500)/1000, 0.08, 0.45)
}

// person is one slot of a synthetic match.
type person struct {
	slot   uint32
	bot    bool
	cheat  Cheat
	mmr    int32
	sens   float64
	pingMs float64

	headshot         float64 // chance a rifle hit is a headshot
	reactMs, reactCV float64
	fastShare        float64 // share of first hits moved close to the moment the target appeared
	fastMs           [2]float64
	cmdFactor        float64
	presses          bool
	pressMs, pressCV float64
	snapShare        float64 // share of fights the tell snaps the view in
	epochUs          uint64  // where this client's clock stands at tick 0
}

// honest draws an honest player's habits, as internal/oracle/train does.
func (s Scenario) honest(r *rng, slot uint32) person {
	p := person{slot: slot, cheat: Honest, mmr: int32(clamp(s.MMRMean+s.MMRSd*r.normal(), 800, 2600))}
	if slot == 0 && s.FirstMMR != 0 {
		p.mmr = s.FirstMMR
	}
	p.sens = r.between(s.Sens[0], s.Sens[1])
	p.pingMs = r.between(s.PingMs[0], s.PingMs[1])
	if slot == 0 && s.FirstPingMs != 0 {
		p.pingMs = s.FirstPingMs
	}
	p.headshot = clamp(ratedHeadshot(p.mmr)+0.035*r.normal(), 0.03, 0.6)
	p.reactMs = clamp(330*math.Exp(0.30*r.normal())*(1-0.10*float64(p.mmr-1500)/1000), 160, 800)
	p.reactCV = r.between(0.15, 0.45)
	p.cmdFactor = 1 + 0.0015*r.normal() - math.Abs(0.004*r.normal())
	if r.chance(0.04) {
		p.cmdFactor = r.between(1.002, 1.02)
	}
	if r.chance(0.65) {
		p.presses, p.pressMs, p.pressCV = true, r.between(110, 420), r.between(0.16, 0.6)
		if r.chance(0.04) {
			p.pressCV = r.between(0.06, 0.16) // a very even hand
		}
	}
	p.epochUs = r.next() % (1 << 40)
	return p
}

// tell lays a cheat's tell over an honest player.
func (p *person) tell(r *rng, c Cheat) {
	p.cheat = c
	switch c {
	case AimSnap, AimSmoothed:
		p.snapShare = r.between(0.4, 0.9)
	case Headshots:
		p.headshot = r.between(0.55, 0.92)
	case HeadshotsSubtle:
		p.headshot = clamp(p.headshot+r.between(0.10, 0.30), 0, 0.9)
	case Reaction:
		p.fastShare, p.fastMs = r.between(0.6, 0.95), [2]float64{15, 100}
	case ReactionSubtle:
		p.fastShare, p.fastMs = r.between(0.25, 0.55), [2]float64{90, 170}
	case Speed:
		p.cmdFactor = r.between(1.10, 1.6)
	case SpeedSubtle:
		p.cmdFactor = r.between(1.025, 1.085)
	case Macro:
		p.presses, p.pressCV, p.pressMs = true, r.between(0.002, 0.018), r.between(60, 160)
	case MacroSubtle:
		p.presses, p.pressCV, p.pressMs = true, r.between(0.02, 0.07), r.between(60, 160)
	}
}

// timed is something a batch carries, with the tick that decides which batch.
type timed struct {
	tick  uint32
	aim   *pb.AimTrack
	vis   *pb.VisibilityEvent
	shot  *pb.ShotEvent
	cmd   *pb.CommandWindow
	press *pb.TriggerPresses
}

// batchSeconds is how much of a match one batch carries.
const batchSeconds = 30

// Match builds one match of the scenario. With a cheat other than Honest, slot 0 has that
// tell and everybody else is honest.
func (s Scenario) Match(seed uint64, cheat Cheat) []*pb.GameplayBatch {
	s = s.withDefaults()
	r := &rng{s: seed}
	rate := float64(s.TickRate)
	var people []person
	for i := range s.Players + s.Bots {
		p := s.honest(r, uint32(i))
		if i >= s.Players {
			p.bot, p.reactMs, p.reactCV, p.headshot, p.presses = true, s.BotReactMs, 0.05, 0.10, false
			p.pingMs, p.cmdFactor = 0, 1
		}
		people = append(people, p)
	}
	if cheat != Honest && cheat != "" {
		people[0].tell(r, cheat)
	}

	var items []timed
	ticks := uint32(s.Seconds) * s.TickRate // #nosec G115 -- the length of a synthetic match in seconds, set by the scenario
	for i := range people {
		p := &people[i]
		items = append(items, s.fights(r, p, len(people), ticks)...)
		items = append(items, s.commands(r, p, ticks)...)
		if s.ViewResets > 0 && !p.bot {
			for range r.poisson(s.ViewResets * float64(s.Seconds) / 60) {
				at := uint32(r.intn(int(ticks))) // #nosec G115 -- a tick below the match's own tick count
				for _, track := range reset(r, p.slot, at, s.ViewResetReported) {
					items = append(items, timed{tick: at, aim: track})
				}
			}
		}
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].tick < items[j].tick })

	per := uint32(batchSeconds * rate)
	n := int(ticks/per) + 1
	batches := make([]*pb.GameplayBatch, n)
	for i := range batches {
		batches[i] = &pb.GameplayBatch{MatchId: "validate", BatchSeq: uint64(i + 1), TickRate: s.TickRate, MatchOver: i == n-1}
	}
	for _, p := range people {
		mp := &pb.MatchPlayer{Slot: p.slot, Mmr: p.mmr, InputDevice: s.Device, AimAssist: s.AimAssist && !p.bot, Bot: p.bot}
		if s.Unrated {
			mp.Mmr = 0
		}
		batches[0].Players = append(batches[0].Players, mp)
	}
	for _, it := range items {
		b := batches[min(int(it.tick/per), n-1)]
		switch {
		case it.aim != nil:
			b.Aim = append(b.Aim, it.aim)
		case it.vis != nil:
			b.Visibility = append(b.Visibility, it.vis)
		case it.shot != nil:
			b.Shots = append(b.Shots, it.shot)
		case it.cmd != nil:
			b.Commands = append(b.Commands, it.cmd)
		case it.press != nil:
			b.Triggers = append(b.Triggers, it.press)
		}
	}
	return batches
}

// fights are a player's engagements over a match: for each, the target coming into view,
// the view turning onto it, the first hit and what follows.
func (s Scenario) fights(r *rng, p *person, slots int, ticks uint32) []timed {
	rate := float64(s.TickRate)
	toTicks := func(ms float64) uint32 { return uint32(math.Round(math.Max(0, ms) * rate / 1000)) }
	var out []timed
	t := r.between(4, 12) // seconds
	for {
		t += 4 + 12*-math.Log(1-r.unit()) // about four fights a minute
		t0 := uint32(t * rate)
		if t0+uint32(4*rate) >= ticks {
			break
		}
		target := uint32(r.intn(slots - 1)) // #nosec G115 -- a player slot of the synthetic match
		if target >= p.slot {
			target++
		}
		w := s.Weapons[0]
		for x, i := r.unit(), 0; i < len(s.Weapons); i++ {
			if w = s.Weapons[i]; x < w.Share {
				break
			}
			x -= w.Share
		}
		gone := t0 + uint32(r.between(1.5, 3)*rate)
		out = append(out, timed{tick: t0, vis: &pb.VisibilityEvent{ObserverSlot: p.slot, TargetSlot: target, Tick: t0, Visible: true}},
			timed{tick: gone, vis: &pb.VisibilityEvent{ObserverSlot: p.slot, TargetSlot: target, Tick: gone}})

		// The time to the first hit: the player's own, shorter when the angle was already
		// held, plus the round trip (the target reaches the screen one way late and the
		// shot reaches the server one way late).
		react := p.reactMs * math.Exp(p.reactCV*r.normal())
		if r.chance(0.25) {
			react *= 0.7
		}
		if p.fastShare > 0 && r.chance(p.fastShare) {
			react = r.between(p.fastMs[0], p.fastMs[1])
		}
		react = math.Min(react+p.pingMs*(1+0.1*r.normal()), 2500)
		first := t0 + toTicks(react)

		out = append(out, timed{tick: t0, aim: s.flick(r, p, t0, toTicks(react))})

		head := clamp(p.headshot*w.Head, 0, 0.97)
		shot := func(tick uint32, hit bool) {
			e := &pb.ShotEvent{Slot: p.slot, Tick: tick, TargetSlot: -1, Weapon: w.Name}
			if hit {
				e.TargetSlot, e.Hit, e.Headshot = int32(target), true, r.chance(head) // #nosec G115 -- a player slot of the synthetic match
			}
			out = append(out, timed{tick: tick, shot: e})
		}
		if !r.chance(0.85) {
			shot(first, false) // the target got away
			continue
		}
		shot(first, true)
		at := first
		for range 1 + r.poisson(1.5) {
			at += toTicks(r.between(90, 160))
			shot(at, r.chance(0.55))
		}
		if p.presses {
			presses := &pb.TriggerPresses{Slot: p.slot}
			us := p.epochUs + uint64(float64(first)*1e6/rate)
			for range 3 + r.intn(4) {
				if s.TickStamps {
					presses.ClientTimeUs = append(presses.ClientTimeUs, uint64(math.Round(float64(us)*rate/1e6))*uint64(1e6/rate))
				} else {
					presses.ClientTimeUs = append(presses.ClientTimeUs, us)
				}
				us += uint64(math.Max(20_000, p.pressMs*1000*(1+p.pressCV*r.normal())))
			}
			out = append(out, timed{tick: first, press: presses})
		}
	}
	return out
}

// minimumJerk is where a hand movement stands at fraction x of its time: it starts and
// ends at rest, which is what makes a human flick differ from a jump.
func minimumJerk(x float64) float64 {
	x = clamp(x, 0, 1)
	return x * x * x * (10 - 15*x + 6*x*x)
}

// flick is the view over one fight as the server samples it, from a few ticks before the
// target appeared: still, then turning onto the target by the player's device, then
// small corrections. arrive is how many ticks after t0 the first hit lands.
func (s Scenario) flick(r *rng, p *person, t0, arrive uint32) *pb.AimTrack {
	rate := float64(s.TickRate)
	lead := uint32(rate / 8)
	n := int(lead+arrive) + int(rate/2)
	amp := clamp(15*math.Exp(0.9*r.normal()), 1, 170)
	// The movement ends shortly before the hit and takes longer for a wider turn (Fitts).
	durMs := (60 + 45*math.Log2(1+amp/4)) / p.sens * math.Exp(0.15*r.normal())
	snap, steps := false, 1
	switch {
	case p.bot:
		durMs = math.Max(durMs, amp/300*1000)
	case p.cheat == AimSnap && r.chance(p.snapShare):
		snap, amp = true, math.Max(amp, r.between(20, 90))
	case p.cheat == AimSmoothed && r.chance(p.snapShare):
		snap, amp, steps = true, math.Max(amp, r.between(20, 90)), 4+r.intn(4)
	case s.AimAssist && r.chance(0.4):
		snap = true
	case s.Device == pb.InputDevice_INPUT_DEVICE_CONTROLLER:
		// A stick turns at a bounded rate.
		durMs = math.Max(durMs, amp/(450*p.sens)*1000)
	case s.Device == pb.InputDevice_INPUT_DEVICE_TOUCH:
		durMs = r.between(50, 200) / p.sens
	default:
		// A hand does not complete a movement in less than about 60 ms.
		durMs = math.Max(durMs, 60)
	}
	dur := durMs * rate / 1000 // ticks, fractional
	end := float64(lead+arrive) - 1
	start := math.Max(float64(lead)*0.5, end-dur)
	touch := s.Device == pb.InputDevice_INPUT_DEVICE_TOUCH && !snap && !p.bot

	base, dirn := r.between(0, 360), 1.0
	if r.chance(0.5) {
		dirn = -1
	}
	track := &pb.AimTrack{Slot: p.slot, FirstTick: t0 - lead, Yaw: make([]float32, n), Pitch: make([]float32, n)}
	// A stall holds the commands back: the server goes on sampling the last view it has
	// and then gets the present one at once.
	stallFrom, stallTo := -1, -1
	if s.Stalls > 0 && r.chance(math.Min(1, s.Stalls*float64(n)/rate/60)) {
		stallFrom = r.intn(n)
		stallTo = stallFrom + int(r.between(80, 400)*rate/1000)
	}
	var tremor, correct float64
	held := 0.0
	for i := range n {
		x := float64(i)
		var turned float64
		switch {
		case snap:
			turned = clamp((x-math.Ceil(start)+1)/float64(steps), 0, 1)
		case touch:
			turned = clamp((x-start)/dur, 0, 1) // a constant swipe that ends when the finger lifts
		default:
			turned = minimumJerk((x - start) / dur)
		}
		switch {
		case snap && p.cheat != Honest:
			// Locked: nothing moves after the jump.
		case snap && turned >= 1:
			tremor += 0.4 * r.normal() // the assist follows the target
		case turned >= 1:
			// One or two small corrections after the movement, then a hand at rest.
			if k := x - start - dur; k < 6 && r.chance(0.5) {
				correct += r.between(-2, 2)
			}
			tremor += 0.05 * r.normal()
		default:
			tremor += 0.05 * r.normal()
		}
		yaw := base + dirn*amp*turned + tremor + correct
		if i >= stallFrom && i < stallTo {
			if i == stallFrom {
				held = yaw
			}
			yaw = held
		}
		track.Yaw[i] = float32(math.Mod(yaw+720, 360))
		track.Pitch[i] = float32(0.15 * (yaw - base))
	}
	return track
}

// reset is the game setting a player's view by itself: still, somewhere else, still.
// Reported, the sample of the tick the new view first shows in is left out and the track
// ends there; another one starts on the next tick.
func reset(r *rng, slot, at uint32, reported bool) []*pb.AimTrack {
	const jump = 12
	tracks := []*pb.AimTrack{{Slot: slot, FirstTick: at}}
	yaw := r.between(0, 360)
	for i := range 40 {
		if i == jump {
			yaw += r.between(40, 180)
			if reported {
				tracks = append(tracks, &pb.AimTrack{Slot: slot, FirstTick: at + jump + 1})
				continue
			}
		}
		yaw += 0.02 * r.normal()
		t := tracks[len(tracks)-1]
		t.Yaw, t.Pitch = append(t.Yaw, float32(math.Mod(yaw+720, 360))), append(t.Pitch, 0)
	}
	return tracks
}

// commands are a player's user commands, one window a second. A stall moves commands
// from one second into the next.
func (s Scenario) commands(r *rng, p *person, ticks uint32) []timed {
	var out []timed
	carry := 0.0
	for from := uint32(0); from+s.TickRate <= ticks; from += s.TickRate {
		n := float64(s.TickRate)*p.cmdFactor + 0.3*r.normal() + carry
		carry = 0
		if s.Stalls > 0 && r.chance(s.Stalls/60) {
			carry = 0.3 * n
			n -= carry
		}
		out = append(out, timed{tick: from, cmd: &pb.CommandWindow{Slot: p.slot, TickFrom: from, TickTo: from + s.TickRate, Commands: uint32(math.Max(0, math.Round(n)))}})
	}
	return out
}

package analyzer

import (
	"fmt"
	"math"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"

	pb "carthago/backend/gen/carthago/v1"
)

// The thresholds of the gameplay rules are written down twice on purpose: a change to one
// is a change to how often honest players are flagged, and has to be made here as well,
// with the validation run that goes with it (docs/detection-validation.md).
func TestDefaultThresholdsArePinned(t *testing.T) {
	c := Defaults()
	got := map[string]float64{
		"SnapDeg": c.SnapDeg, "SnapSettleDeg": c.SnapSettleDeg, "SnapMin": float64(c.SnapMin),
		"HeadshotMinShots": float64(c.HeadshotMinShots), "HeadshotZ": c.HeadshotZ, "HeadshotMinExcess": c.HeadshotMinExcess,
		"HeadshotBaselineMinHits": float64(c.HeadshotBaselineMinHits),
		"TTDMinOwn":               float64(c.TTDMinOwn), "TTDMinSamples": float64(c.TTDMinSamples), "TTDMinPlayers": float64(c.TTDMinPlayers),
		"TTDZ": c.TTDZ, "TTDBaselineMin": float64(c.TTDBaselineMin), "ttdFastMs": ttdFastMs,
		"CmdRatio": c.CmdRatio, "CmdMinTicks": float64(c.CmdMinTicks),
		"TriggerMinPresses": float64(c.TriggerMinPresses), "TriggerMaxCV": c.TriggerMaxCV,
		"headshotLookEvery": headshotLookEvery, "refTickRate": refTickRate,
	}
	want := map[string]float64{
		"SnapDeg": 35, "SnapSettleDeg": 1.5, "SnapMin": 4,
		"HeadshotMinShots": 40, "HeadshotZ": 4.0, "HeadshotMinExcess": 0.15, "HeadshotBaselineMinHits": 2000,
		"TTDMinOwn": 8, "TTDMinSamples": 12, "TTDMinPlayers": 3, "TTDZ": 3.5, "TTDBaselineMin": 200, "ttdFastMs": 180,
		"CmdRatio": 1.08, "CmdMinTicks": 640, "TriggerMinPresses": 16, "TriggerMaxCV": 0.02,
		"headshotLookEvery": 20, "refTickRate": 64,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("thresholds changed:\n got %v\nwant %v", got, want)
	}
}

// track is a view that stands still, turns by deg over `over` ticks, and stands still,
// `times` times, on consecutive ticks.
func track(slot uint32, deg float64, over, times int) *pb.AimTrack {
	tr := &pb.AimTrack{Slot: slot}
	yaw := 10.0
	for range times {
		for range 40 {
			tr.Yaw, tr.Pitch = append(tr.Yaw, float32(yaw)), append(tr.Pitch, 0)
		}
		for range over {
			yaw = math.Mod(yaw+deg/float64(over), 360)
			tr.Yaw, tr.Pitch = append(tr.Yaw, float32(yaw)), append(tr.Pitch, 0)
		}
	}
	for range 40 {
		tr.Yaw, tr.Pitch = append(tr.Yaw, float32(yaw)), append(tr.Pitch, 0)
	}
	return tr
}

func snapLocks(rate uint32, tr *pb.AimTrack) int {
	m := NewMatch(Defaults())
	m.Add(&pb.GameplayBatch{TickRate: rate, Aim: []*pb.AimTrack{tr}})
	return m.Players[tr.Slot].SnapLocks
}

// A jump that takes one tick of a 64 Hz server takes two of a 128 Hz server and four of a
// 256 Hz one. The rule used to look at single ticks at every rate above 64 Hz, so the
// same jump went unseen on a faster server.
func TestAngleSnapSeesTheSameJumpOnAFasterServer(t *testing.T) {
	for _, c := range []struct {
		rate        uint32
		deg         float64
		over, times int
		want        int
	}{
		{64, 40, 1, 6, 6},
		{128, 40, 1, 6, 6},   // one tick of a fast server: counted once, not once per window
		{128, 40, 2, 6, 6},   // 15.6 ms, as one tick at 64 Hz
		{256, 40, 4, 6, 6},   // the same again
		{128, 40, 6, 6, 0},   // 47 ms: three reference ticks, a hand can do that
		{64, 40, 3, 6, 0},    // the same movement on the reference server
		{128, 30, 2, 6, 0},   // below the threshold
		{1000, 40, 16, 6, 6}, // the window is bounded at 16 ticks
	} {
		if got := snapLocks(c.rate, track(1, c.deg, c.over, c.times)); got != c.want {
			t.Errorf("%d Hz, %v° over %d ticks, %d times: %d locks, want %d", c.rate, c.deg, c.over, c.times, got, c.want)
		}
	}
	// The samples kept per player are bounded whatever the rate.
	m := NewMatch(Defaults())
	m.Add(&pb.GameplayBatch{TickRate: 1000, Aim: []*pb.AimTrack{track(1, 40, 16, 50)}})
	if n := cap(m.Players[1].view); n > 64 {
		t.Errorf("%d view samples kept", n)
	}
	// A gap in the ticks starts over: a jump across it is not a movement the server saw.
	m = NewMatch(Defaults())
	m.Add(&pb.GameplayBatch{TickRate: 128, Aim: []*pb.AimTrack{{Slot: 1, FirstTick: 0, Yaw: []float32{0, 0, 0, 0}, Pitch: []float32{0, 0, 0, 0}}}})
	m.Add(&pb.GameplayBatch{TickRate: 128, Aim: []*pb.AimTrack{{Slot: 1, FirstTick: 9, Yaw: []float32{80, 80, 80, 80, 80}, Pitch: []float32{0, 0, 0, 0, 0}}}})
	if m.Players[1].SnapLocks != 0 {
		t.Errorf("snap across a tick gap at 128 Hz: %d", m.Players[1].SnapLocks)
	}
}

// A game that aims for a player moves the view as an aimbot does. The rule's evidence
// about such a player is recorded flag-only; about everybody else it counts as before.
func TestAngleSnapIsFlagOnlyForAimAssistedPlayers(t *testing.T) {
	m := NewMatch(Defaults())
	m.Add(&pb.GameplayBatch{TickRate: 64,
		Players: []*pb.MatchPlayer{{Slot: 1, AimAssist: true, InputDevice: pb.InputDevice_INPUT_DEVICE_CONTROLLER}, {Slot: 2}},
		Aim:     []*pb.AimTrack{track(1, 60, 1, 8), track(2, 60, 1, 8)}})
	got := m.Evaluate()
	assisted, plain := rules(got[1])["angle_snap"], rules(got[2])["angle_snap"]
	if assisted.Rule == "" || assisted.Trial == "" || assisted.Strong() || assisted.Tier() != TierAdvisory {
		t.Errorf("aim-assisted player: %+v", assisted)
	}
	if plain.Rule == "" || plain.Trial != "" {
		t.Errorf("player without assist: %+v", plain)
	}
}

func hits(slot uint32, weapon string, n int, share float64, r *rand.Rand) []*pb.ShotEvent {
	out := make([]*pb.ShotEvent, n)
	for i := range out {
		out[i] = &pb.ShotEvent{Slot: slot, TargetSlot: -1, Hit: true, Weapon: weapon, Headshot: r.Float64() < share}
	}
	return out
}

// The looks of the headshot test share the significance of one test between them, so the
// chance that an honest player at the baseline is flagged in a match does not grow with
// the number of batches a game server cuts the match into, nor with its length.
func TestHeadshotLooksShareOneSignificance(t *testing.T) {
	c := Defaults()
	alpha, sum := normalTail(c.HeadshotZ), 0.0
	for k := range 100000 {
		sum += alpha / (float64(k+1) * float64(k+2))
	}
	if sum > alpha || sum < 0.999*alpha {
		t.Fatalf("the looks spend %g of %g", sum, alpha)
	}

	// 150,000 honest players at the baseline, 400 hits each, one hit per batch: every look
	// the rule can make is made. At most the significance of one test may be flagged;
	// at 1 in 31,600 that is about 5 and has to stay below 15 (a chance of 1 in 10,000 if
	// the bound holds). The same players under the old rule, which tested after every
	// batch at the full significance: several times as many.
	r := rand.New(rand.NewPCG(21, 4))
	const players, n = 150000, 400
	flagged, old := 0, 0
	for i := range players {
		mmr := int32(1300 + 100*(i%5))
		p := &Player{MMR: mmr}
		m := &Match{cfg: c}
		rate, wasOld := expectedHeadshotRate(mmr), false
		for range n {
			p.Hits++
			if r.Float64() < rate {
				p.Headshots++
			}
			m.headshotLook(p)
			if _, ok := c.headshotOutlier(p.Headshots, p.Hits, mmr); ok {
				wasOld = true
			}
		}
		if p.headshot != nil {
			flagged++
		}
		if wasOld {
			old++
		}
	}
	if flagged > 15 {
		t.Errorf("%d of %d honest players flagged over %d hits; the looks together stand for 1 in 31,600", flagged, players, n)
	}
	if old < 3*max(flagged, 1) {
		t.Errorf("old rule flagged %d, new %d: the fixture no longer shows the repeated test", old, flagged)
	}
	t.Logf("honest players flagged over %d hits looked at after every hit: %d of %d with shared significance, %d of %d before", n, flagged, players, old, players)

	// What a look found stays found, whatever comes after, and is reported with the numbers
	// of that look.
	m := NewMatch(c)
	m.Add(&pb.GameplayBatch{Players: []*pb.MatchPlayer{{Slot: 1, Mmr: 1500}}, Shots: shots(1, 40, 30)})
	m.Add(&pb.GameplayBatch{Shots: shots(1, 400, 0)})
	e, ok := rules(m.Evaluate()[1])["headshot_rate"]
	if !ok || !strings.Contains(e.Summary, "75% over 40 hits") {
		t.Errorf("finding of the first look: %+v", e)
	}
}

// A weapon that lands more headshots than the rating curve assumes used to flag the people
// who use it. With a cross-match baseline that has seen the weapon, the expectation for
// the hits made with it is what honest players of the tier land with it.
func TestHeadshotBaselinePerWeapon(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	base := NewBaseline()
	// Earlier matches: rifles at the curve, a marksman's weapon at 45%.
	for i := range 60 {
		m := NewMatch(Defaults())
		m.Baseline = base
		var b pb.GameplayBatch
		for slot := uint32(0); slot < 10; slot++ {
			b.Players = append(b.Players, &pb.MatchPlayer{Slot: slot, Mmr: 1600})
			b.Shots = append(b.Shots, hits(slot, "rifle", 30, 0.19, r)...)
			b.Shots = append(b.Shots, hits(slot, "marksman", 30, 0.45, r)...)
		}
		// One player per match lands 95% with it and is flagged: not part of what is ordinary.
		if i%2 == 0 {
			b.Shots = append(b.Shots, hits(9, "marksman", 200, 0.95, r)...)
		}
		m.Add(&b)
		m.Contribute(nil)
	}
	if rate, ok := base.headshotRate("marksman", SkillTier(1600), 2000); !ok || rate < 0.40 || rate > 0.50 {
		t.Fatalf("baseline for the weapon: %v, %v; the flagged players must not be in it", rate, ok)
	}
	if _, ok := base.headshotRate("marksman", SkillTier(900), 2000); ok {
		t.Fatal("a tier nobody played in has a baseline")
	}

	play := func(base *Baseline, weapon string, share float64) bool {
		m := NewMatch(Defaults())
		m.Baseline = base
		m.Add(&pb.GameplayBatch{Players: []*pb.MatchPlayer{{Slot: 1, Mmr: 1600}}, Shots: hits(1, weapon, 120, share, r)})
		return flagged(m, 1, "headshot_rate")
	}
	if !play(nil, "marksman", 0.45) {
		t.Fatal("fixture: 45% at a 19% curve is flagged without a baseline")
	}
	if play(base, "marksman", 0.45) {
		t.Error("an honest share with the weapon is flagged although the baseline knows the weapon")
	}
	if !play(base, "marksman", 0.85) {
		t.Error("85% with the weapon not flagged")
	}
	// The weapon's share is no excuse for hits made with another one.
	if !play(base, "rifle", 0.45) {
		t.Error("45% with a rifle not flagged")
	}
	// The baseline never lowers the expectation below the curve.
	low := NewBaseline()
	low.addHits("rifle", SkillTier(1600), 100000, 5000)
	m := NewMatch(Defaults())
	m.Baseline = low
	m.Add(&pb.GameplayBatch{Players: []*pb.MatchPlayer{{Slot: 1, Mmr: 1600}}, Shots: hits(1, "rifle", 50, 0.2, r)})
	if exp, used := m.expectedHeadshots(m.Players[1]); used || exp != expectedHeadshotRate(1600) {
		t.Errorf("expectation %v (baseline used: %v), want the curve", exp, used)
	}
}

// A game server decides the weapon names. Neither a player nor a baseline keeps more of
// them than a fixed number.
func TestWeaponNamesAreBounded(t *testing.T) {
	m := NewMatch(Defaults())
	m.Baseline = NewBaseline()
	var b pb.GameplayBatch
	for slot := uint32(0); slot < 40; slot++ {
		b.Players = append(b.Players, &pb.MatchPlayer{Slot: slot, Mmr: int32(100 + 80*slot)})
		for i := range 300 {
			b.Shots = append(b.Shots, &pb.ShotEvent{Slot: slot, TargetSlot: -1, Hit: true, Weapon: fmt.Sprintf("w%d-%d", slot, i)})
		}
	}
	m.Add(&b)
	m.Contribute(nil)
	for slot, p := range m.Players {
		if len(p.weapons) > maxWeapons+1 {
			t.Fatalf("slot %d keeps %d weapons", slot, len(p.weapons))
		}
		if p.Hits != 300 {
			t.Fatalf("slot %d: %d hits", slot, p.Hits)
		}
	}
	if n := len(m.Baseline.headshots); n > baselineWeapons {
		t.Fatalf("the baseline keeps %d weapon-and-tier pairs", n)
	}
	b2 := NewBaseline()
	b2.addHits("rifle", 1, baselineHitsCap, baselineHitsCap/4)
	b2.addHits("rifle", 1, 4, 1)
	if _, hits := b2.Size(); hits > baselineHitsCap {
		t.Fatalf("%d hits kept", hits)
	}
	if rate, _ := b2.headshotRate("rifle", 1, 1); math.Abs(rate-0.25) > 1e-3 {
		t.Fatalf("share after halving: %v", rate)
	}
	for i := range 3 * baselineReactions {
		b2.addReaction(1, float64(200+i%100))
	}
	if players, _ := b2.Size(); players != baselineReactions {
		t.Fatalf("%d reaction medians kept", players)
	}
}

// reactions adds `n` exposures for a slot, each answered by a hit `ms` later.
func reactions(b *pb.GameplayBatch, slot, target uint32, n int, ms func() float64) {
	rate := float64(b.TickRate)
	for i := range n {
		tick := uint32(1000 + 400*i + int(slot))
		b.Visibility = append(b.Visibility, &pb.VisibilityEvent{ObserverSlot: slot, TargetSlot: target, Tick: tick, Visible: true},
			&pb.VisibilityEvent{ObserverSlot: slot, TargetSlot: target, Tick: tick + 300})
		b.Shots = append(b.Shots, &pb.ShotEvent{Slot: slot, Tick: tick + uint32(math.Round(ms()*rate/1000)), TargetSlot: int32(target), Hit: true})
	}
}

// Bots that all react alike used to be the lobby an honest person was measured against:
// six of them at 700 ms made everybody who reacts in 170 ms an outlier.
func TestTimeToDamageLeavesBotsOutOfTheLobby(t *testing.T) {
	r := rand.New(rand.NewPCG(9, 9))
	build := func(bots bool) *Match {
		b := &pb.GameplayBatch{TickRate: 64}
		for slot := uint32(0); slot < 4; slot++ {
			b.Players = append(b.Players, &pb.MatchPlayer{Slot: slot, Mmr: 1500})
		}
		reactions(b, 0, 1, 20, func() float64 { return 165 + 10*r.NormFloat64() })
		for slot := uint32(1); slot < 4; slot++ {
			reactions(b, slot, 0, 20, func() float64 { return 330 * math.Exp(0.35*r.NormFloat64()) })
		}
		for slot := uint32(4); slot < 10; slot++ {
			b.Players = append(b.Players, &pb.MatchPlayer{Slot: slot, Bot: bots})
			reactions(b, slot, 0, 20, func() float64 { return 700 + 20*r.NormFloat64() })
		}
		m := NewMatch(Defaults())
		m.Add(b)
		return m
	}
	if m := build(false); !flagged(m, 0, "time_to_damage") {
		t.Fatal("fixture: with six uniform players at 700 ms the fast player is an outlier")
	}
	m := build(true)
	if flagged(m, 0, "time_to_damage") {
		t.Error("an honest fast player flagged against a lobby of bots")
	}
	if !m.Judged(0)["time_to_damage"] {
		t.Error("three other people are a lobby to be judged against")
	}
	// Bots are not judged against people either way, and never fill the baseline.
	m.Baseline = NewBaseline()
	m.Contribute(nil)
	if players, _ := m.Baseline.Size(); players != 4 {
		t.Errorf("%d players in the baseline, want the 4 people", players)
	}
}

// The comparison with the cross-match baseline: a rule of its own, flag-only by default.
func TestTimeToDamageAgainstTheCrossMatchBaseline(t *testing.T) {
	r := rand.New(rand.NewPCG(31, 7))
	base := NewBaseline()
	for range 250 {
		base.addReaction(SkillTier(1500), 330*math.Exp(0.3*r.NormFloat64()))
	}
	build := func(base *Baseline, rate uint32, ms func() float64) *Match {
		b := &pb.GameplayBatch{TickRate: rate}
		for slot := uint32(0); slot < 10; slot++ {
			b.Players = append(b.Players, &pb.MatchPlayer{Slot: slot, Mmr: 1500})
		}
		reactions(b, 0, 1, 20, ms)
		for slot := uint32(1); slot < 10; slot++ {
			skill := math.Exp(0.3 * r.NormFloat64())
			reactions(b, slot, 0, 20, func() float64 { return 330 * skill * math.Exp(0.3*r.NormFloat64()) })
		}
		m := NewMatch(Defaults())
		m.Baseline = base
		m.Add(b)
		return m
	}
	fast := func() float64 { return 60 + 30*r.Float64() }

	// An ordinary lobby is so spread out that the lobby comparison cannot find a player
	// who reacts in 75 ms: this is what the baseline is for.
	m := build(nil, 64, fast)
	if got := m.Evaluate()[0]; len(got) != 0 {
		t.Fatalf("fixture: the lobby comparison found the fast player: %+v", got)
	}
	if m.Judged(0)[RuleReactionBaseline] {
		t.Error("judged against a baseline that is not there")
	}
	m = build(base, 64, fast)
	e, ok := rules(m.Evaluate()[0])[RuleReactionBaseline]
	if !ok || !strings.Contains(e.Summary, "250 players of this skill tier") {
		t.Fatalf("75 ms against a tier at 330 ms: %+v", m.Evaluate()[0])
	}
	// It is a new rule: flag-only until promoted, never strong, never enforceable.
	c := Defaults()
	if marked := c.Mark(e); marked.Trial == "" || marked.Strong() || ruleTable[e.Rule].Class.Enforceable() || !Triable(e.Rule) {
		t.Errorf("the rule must start on trial: %+v", marked)
	}
	for slot := uint32(1); slot < 10; slot++ {
		if got := m.Evaluate()[slot]; len(got) != 0 {
			t.Errorf("slot %d flagged: %+v", slot, got)
		}
	}
	// A fast honest player: 185 ms is a long way below the tier and is not evidence.
	if m := build(base, 64, func() float64 { return 185 + 3*r.NormFloat64() }); len(m.Evaluate()[0]) != 0 {
		t.Errorf("185 ms flagged: %+v", m.Evaluate()[0])
	}
	// At 20 Hz a reaction time is known to within 50 ms: 170 ms may be 195.
	if m := build(base, 20, func() float64 { return 170 }); len(m.Evaluate()[0]) != 0 {
		t.Errorf("170 ms at 20 Hz flagged: %+v", m.Evaluate()[0])
	}
	// Too few players of the tier: no verdict, and the player is not compared with another tier.
	thin := NewBaseline()
	for range 199 {
		thin.addReaction(SkillTier(1500), 330*math.Exp(0.3*r.NormFloat64()))
	}
	for range 400 {
		thin.addReaction(SkillTier(2600), 330)
	}
	if m := build(thin, 64, fast); len(m.Evaluate()[0]) != 0 || m.Judged(0)[RuleReactionBaseline] {
		t.Errorf("judged against 199 players: %+v", m.Evaluate()[0])
	}
	// A tier where every median is the same has no spread to measure against.
	flat := NewBaseline()
	for range 300 {
		flat.addReaction(SkillTier(1500), 330)
	}
	if m := build(flat, 64, fast); len(m.Evaluate()[0]) != 0 {
		t.Errorf("flagged against a tier without spread: %+v", m.Evaluate()[0])
	}

	// A player a rule has evidence about does not become part of what is ordinary; a
	// tenth of a tier's players reacting in 75 ms unnoticed (the baseline was empty when
	// they played) does not hide the next one.
	poisoned := NewBaseline()
	for i := range 300 {
		v := 330 * math.Exp(0.3*r.NormFloat64())
		if i%10 == 0 {
			v = 75
		}
		poisoned.addReaction(SkillTier(1500), v)
	}
	if m := build(poisoned, 64, fast); !flagged(m, 0, RuleReactionBaseline) {
		t.Error("a baseline with a tenth of fast players in it no longer finds one")
	}
	m = build(base, 64, fast)
	before, _ := base.Size()
	m.Contribute(func(slot uint32) bool { return slot == 3 })
	if after, _ := base.Size(); after-before != 8 {
		t.Errorf("%d players added, want 8: not the flagged one, not the one the caller named", after-before)
	}
}

func TestSkillTier(t *testing.T) {
	for mmr, want := range map[int32]int{-5: 0, 0: 0, 1: 1, 499: 1, 500: 2, 1500: 4, 1999: 4, 2000: 5, 3499: 7, 3500: 7, 90000: 7} {
		if got := SkillTier(mmr); got != want {
			t.Errorf("SkillTier(%d) = %d, want %d", mmr, got, want)
		}
	}
}

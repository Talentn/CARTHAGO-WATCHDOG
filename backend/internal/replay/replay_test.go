package replay

import (
	"strings"
	"testing"
	"time"

	pb "carthago/backend/gen/carthago/v1"
)

// walk is one second (64 ticks) of a player moving 2 cm a tick along +X from x0.
func walk(slot, firstTick uint32, x0 int32) *pb.MotionTrack {
	m := &pb.MotionTrack{Slot: slot, FirstTick: firstTick}
	for i := range 64 {
		dx := int32(2)
		if i == 0 {
			dx = x0
		}
		m.XCm, m.YCm = append(m.XCm, dx), append(m.YCm, 0)
	}
	return m
}

func aim(slot, firstTick uint32, yaw float32) *pb.AimTrack {
	a := &pb.AimTrack{Slot: slot, FirstTick: firstTick}
	for range 64 {
		a.Yaw, a.Pitch = append(a.Yaw, yaw), append(a.Pitch, 0)
	}
	return a
}

func TestRecorderKeepsFourPositionsASecond(t *testing.T) {
	at := time.UnixMilli(1_800_000_000_000)
	r := NewRecorder("m1")
	r.Add(&pb.GameplayBatch{MatchId: "m1", BatchSeq: 1, TickRate: 64,
		Motion: []*pb.MotionTrack{walk(1, 0, 100), walk(2, 0, -500)},
		Aim:    []*pb.AimTrack{aim(1, 0, 90), aim(2, 0, -45)},
		Shots:  []*pb.ShotEvent{{Slot: 1, Tick: 32, TargetSlot: 2, Hit: true, Kill: true}, {Slot: 2, Tick: 40, TargetSlot: -1}},
	}, at)
	r.Add(&pb.GameplayBatch{MatchId: "m1", BatchSeq: 2, TickRate: 64,
		Motion: []*pb.MotionTrack{walk(1, 64, 100+2*63+2)},
		Aim:    []*pb.AimTrack{aim(1, 64, 180)},
	}, at.Add(time.Second))
	r.SetPlayer(1, "alice", "sess-a", 1, false)
	r.SetPlayer(2, "bot:Hawk", "", 2, true)
	if r.Samples() != 12 {
		t.Fatalf("samples = %d, want 4 a second for 2 s of slot 1 and 1 s of slot 2", r.Samples())
	}
	enc, err := r.Encode()
	if err != nil {
		t.Fatal(err)
	}
	d, err := Decode(enc)
	if err != nil {
		t.Fatal(err)
	}
	if d.Match != "m1" || d.StepMs != StepMs || len(d.Players) != 2 || d.Truncated {
		t.Fatalf("recording: %+v", d)
	}
	a := d.Players[0]
	if a.Name != "alice" || a.Session != "sess-a" || a.Team != 1 || len(a.T) != 8 || a.T[0] != 0 || a.T[7] != 7 {
		t.Fatalf("slot 1: %+v", a)
	}
	// Each kept position is the last one of its quarter second: tick 15, 31, 47, 63, ...
	if a.X[0] != 100+2*15 || a.X[3] != 100+2*63 || a.X[7] != 100+2*127 || a.Y[0] != 0 {
		t.Fatalf("slot 1 positions: %v", a.X)
	}
	if a.Yaw[0] != 90 || a.Yaw[3] != 90 || a.Yaw[4] != 180 || a.Yaw[7] != 180 {
		t.Fatalf("slot 1 view: %v", a.Yaw)
	}
	if b := d.Players[1]; !b.Bot || b.X[0] != -500+2*15 || b.Yaw[0] != -45 {
		t.Fatalf("slot 2: %+v", b)
	}
	if d.Bounds != [4]int32{-500 + 2*15, 0, 100 + 2*127, 0} {
		t.Fatalf("bounds: %v", d.Bounds)
	}
	if len(d.Shots) != 2 || d.Shots[0] != (Shot{500, 1, 2, 1, 1}) || d.Shots[1] != (Shot{625, 2, -1, 0, 0}) {
		t.Fatalf("shots: %v", d.Shots)
	}
	if ms, ok := d.BatchMs(2); !ok || ms != 127*1000/64 {
		t.Fatalf("batch 2 ends at %d %v", ms, ok)
	}
	if _, ok := d.BatchMs(3); ok {
		t.Fatal("a batch that was never received has a time")
	}
	if ms, ok := d.WallMs(at.Add(500 * time.Millisecond)); !ok || ms != 63*1000/64 {
		t.Fatalf("wall clock between the batches: %d %v", ms, ok)
	}
	if _, ok := d.WallMs(at.Add(-time.Second)); ok {
		t.Fatal("a time before the match maps into it")
	}
	if _, ok := d.WallMs(at.Add(5 * time.Minute)); ok {
		t.Fatal("a time long after the match maps into it")
	}
	if d.TickMs(128) != 2000 || d.DurationMs != 127*1000/64 {
		t.Fatalf("clock: %d %d", d.TickMs(128), d.DurationMs)
	}
}

func TestRecorderStopsAtItsCaps(t *testing.T) {
	r := NewRecorder("big")
	at := time.UnixMilli(1_800_000_000_000)
	// One slot, one position a tick at one tick a quarter second: every position is kept.
	const n = 50_000
	for batch := range MaxSamples/n + 1 {
		m := &pb.MotionTrack{Slot: 1, FirstTick: uint32(batch * n), XCm: make([]int32, n), YCm: make([]int32, n)}
		r.Add(&pb.GameplayBatch{MatchId: "big", BatchSeq: uint64(batch + 1), TickRate: 4, Motion: []*pb.MotionTrack{m}}, at)
	}
	if r.Samples() != MaxSamples || !r.Truncated() {
		t.Fatalf("samples = %d truncated = %v, want the cap", r.Samples(), r.Truncated())
	}
	for slot := range uint32(MaxPlayers + 10) {
		r.Add(&pb.GameplayBatch{MatchId: "big", BatchSeq: 100 + uint64(slot), TickRate: 4, Motion: []*pb.MotionTrack{{Slot: slot + 2, XCm: []int32{1}, YCm: []int32{1}}}}, at)
	}
	enc, err := r.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if len(enc) > MaxBytes {
		t.Fatalf("encoded size %d is over the cap", len(enc))
	}
	d, err := Decode(enc)
	if err != nil || !d.Truncated || len(d.Players) != 1 {
		t.Fatalf("decoded: players %d truncated %v err %v", len(d.Players), d.Truncated, err)
	}
}

func TestDecodeRefusesGarbage(t *testing.T) {
	if _, err := Decode([]byte("not gzip")); err == nil {
		t.Fatal("garbage decoded")
	}
}

func TestRecorderKeepsTheMapName(t *testing.T) {
	at := time.UnixMilli(1_800_000_000_000)
	batch := func(seq uint64, m *pb.MapRef) *pb.GameplayBatch {
		return &pb.GameplayBatch{MatchId: "m", BatchSeq: seq, TickRate: 64, Map: m, Motion: []*pb.MotionTrack{walk(1, uint32(seq)*64, 0)}}
	}
	// The first name a match gives is its map; a name too long to be one is not kept.
	for name, c := range map[string]struct {
		first, second *pb.MapRef
		want          string
	}{
		"named":             {&pb.MapRef{MapId: "de_test", Version: 3}, &pb.MapRef{MapId: "other"}, "de_test"},
		"no map":            {nil, nil, ""},
		"named later":       {nil, &pb.MapRef{MapId: "de_late"}, "de_late"},
		"too long a name":   {&pb.MapRef{MapId: strings.Repeat("m", MaxMapID+1)}, nil, ""},
		"with the geometry": {nil, nil, "de_geo"},
	} {
		r := NewRecorder("m")
		b := batch(0, c.first)
		if name == "with the geometry" {
			b.MapGeometry = &pb.MapGeometry{MapId: "de_geo", Version: 1}
		}
		r.Add(b, at)
		r.Add(batch(1, c.second), at)
		enc, err := r.Encode()
		if err != nil {
			t.Fatal(err)
		}
		d, err := Decode(enc)
		if err != nil {
			t.Fatal(err)
		}
		if d.Map != c.want {
			t.Errorf("%s: map %q, want %q", name, d.Map, c.want)
		}
	}
}

func TestPose(t *testing.T) {
	d := &Data{StepMs: 250, Players: []Player{{Slot: 7, T: []int32{0, 4, 40}, X: []int32{0, 400, 400}, Y: []int32{100, 100, 900}}}}
	if x, y, ok := d.Pose(7, 500); !ok || x != 200 || y != 100 {
		t.Fatalf("between two positions: %v %v %v", x, y, ok)
	}
	if x, y, ok := d.Pose(7, 1000); !ok || x != 400 || y != 100 {
		t.Fatalf("at a position: %v %v %v", x, y, ok)
	}
	// Past a gap the player is not in play: no position is made up across it.
	if _, _, ok := d.Pose(7, 5000); ok {
		t.Fatal("a position inside a gap")
	}
	if _, _, ok := d.Pose(7, 10_000+2500); ok {
		t.Fatal("a position long after the last one")
	}
	if _, _, ok := d.Pose(8, 500); ok {
		t.Fatal("a position of a slot that is not in the recording")
	}
}

// Found by the gosec triage (G115). A tick so late that its match time does not fit the
// recording's 32-bit times is left out and the recording says it is incomplete; before,
// it wrapped into a time before the start of the match.
func TestATickBeyondTheRecordingIsLeftOut(t *testing.T) {
	r := NewRecorder("late")
	at := time.UnixMilli(1_800_000_000_000)
	// One tick a second: tick 3,000,000 is 3,000,000,000 ms, more than 31 bits hold.
	const late = 3_000_000
	r.Add(&pb.GameplayBatch{TickRate: 1,
		Motion: []*pb.MotionTrack{{Slot: 1, FirstTick: 10, Stride: 1, XCm: []int32{100, 5}, YCm: []int32{200, 5}}},
		Aim:    []*pb.AimTrack{{Slot: 1, FirstTick: 10, Yaw: []float32{90}}},
		Shots:  []*pb.ShotEvent{{Slot: 1, Tick: 11, TargetSlot: 2, Hit: true}},
	}, at)
	if r.Truncated() {
		t.Fatal("an ordinary batch marked the recording truncated")
	}
	r.Add(&pb.GameplayBatch{TickRate: 1,
		Motion: []*pb.MotionTrack{{Slot: 1, FirstTick: late, Stride: 1, XCm: []int32{1, 1}, YCm: []int32{1, 1}}, {Slot: 1, FirstTick: 4_000_000_000, Stride: 1, XCm: []int32{1}, YCm: []int32{1}}},
		Aim:    []*pb.AimTrack{{Slot: 1, FirstTick: late, Yaw: []float32{45}}},
		Shots:  []*pb.ShotEvent{{Slot: 1, Tick: late, TargetSlot: 2}, {Slot: 1, Tick: 4_294_967_295, TargetSlot: 2}},
	}, at)
	if !r.Truncated() {
		t.Error("the recording does not say that something was left out")
	}
	raw, err := r.Encode()
	if err != nil {
		t.Fatal(err)
	}
	d, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if d.DurationMs != 11_000 {
		t.Errorf("duration %d ms, want 11000: the late ticks are not part of the match", d.DurationMs)
	}
	if len(d.Shots) != 1 || d.Shots[0][0] != 11_000 {
		t.Errorf("shots: %v, want the one at 11 s", d.Shots)
	}
	for _, p := range d.Players {
		for i, step := range p.T {
			if step < 0 || int64(step)*StepMs > 11_000 {
				t.Errorf("slot %d sample %d is at step %d", p.Slot, i, step)
			}
		}
		if len(p.T) != 2 {
			t.Errorf("slot %d has %d samples, want the 2 of the first batch", p.Slot, len(p.T))
		}
	}
}

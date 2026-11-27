package bans

import (
	"context"
	"sync"
	"testing"
	"time"
)

// BE-03. After Stop the timer of a ban that has not come due does nothing: it would
// write to a store the shutdown is about to close. The ban is not lost: Sweep lands it
// after the next start.
func TestStopKeepsTimersFromFiring(t *testing.T) {
	ctx := context.Background()
	s, st, e, now := newService(t)
	_ = st.SetShadowPeriod(ctx, "t1", time.Second)
	real := time.Now()
	start := *now
	s.Now = func() time.Time { return start.Add(time.Since(real)) }
	s.found(sess, "renderer_replaced", "x")
	if status(t, s, "p1") != StatusShadow {
		t.Fatal("not in the pool")
	}
	s.Stop()
	time.Sleep(1300 * time.Millisecond) // the period is over; the timer has fired
	list, _ := st.ListBans(ctx, "t1", 0)
	if len(list) != 1 || !list[0].LandedAt.IsZero() || len(e.calls) != 0 {
		t.Fatalf("a timer acted after Stop: bans %+v, sessions ended %v", list, e.calls)
	}
	// The next process finds it due.
	next := New(st, s.log)
	next.Now = s.Now
	next.SetEnder(e)
	if n := next.Sweep(ctx); n != 1 {
		t.Fatalf("Sweep after the restart landed %d bans, want 1", n)
	}
	if list, _ := st.ListBans(ctx, "t1", 0); len(list) != 1 || list[0].LandedAt.IsZero() {
		t.Fatalf("the ban did not land after the restart: %+v", list)
	}
}

// Stop waits for a timer callback that is already running.
func TestStopWaitsForARunningTimer(t *testing.T) {
	s, _, _, _ := newService(t)
	began, release, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
	s.later(time.Millisecond, func() {
		close(began)
		<-release
		close(finished)
	})
	<-began
	stopped := make(chan struct{})
	go func() {
		s.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
		t.Fatal("Stop returned while a timer callback was running")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("Stop did not return after the callback finished")
	}
	<-finished
}

// A ban that was waiting to take effect when the gateway stopped ends its player's
// sessions when it does take effect, also when those sessions began after the restart:
// the next process arms its timer again. A ban that was lifted in the meantime does not.
func TestPendingBansAreArmedAgainAfterARestart(t *testing.T) {
	ctx := context.Background()
	s, st, e, now := newService(t)
	_ = st.SetBanDelay(ctx, "t1", time.Hour)
	s.found(sess, "renderer_replaced", "x")
	other := sess
	other.PlayerHash, other.DeviceID, other.SessionID = "p2", "d2", "s2"
	s.found(other, "renderer_replaced", "x")
	list, _ := st.ListBans(ctx, "t1", 0)
	if len(list) != 2 || !list[0].Pending(*now) || !list[1].Pending(*now) || len(e.calls) != 0 {
		t.Fatalf("want two pending bans and no session ended, got %+v, %v", list, e.calls)
	}
	s.Stop() // the first process is gone, and its timers with it

	// The next process starts 50 ms before the bans take effect; p2's was lifted meanwhile.
	var lifted int64
	for _, b := range list {
		if b.PlayerHash == "p2" {
			lifted = b.ID
		}
	}
	if _, err := st.LiftBan(ctx, "t1", lifted, "admin", "mistake", *now); err != nil {
		t.Fatal(err)
	}
	real, start := time.Now(), now.Add(time.Hour-500*time.Millisecond)
	next := New(st, s.log)
	next.Now = func() time.Time { return start.Add(time.Since(real)) }
	after := &endedLater{}
	next.SetEnder(after)
	n, err := next.Rearm(ctx)
	if err != nil || n != 1 {
		t.Fatalf("Rearm = %d, %v; want the one ban that still stands", n, err)
	}
	if got := after.list(); len(got) != 0 && time.Since(real) < 500*time.Millisecond {
		t.Fatalf("sessions ended before the ban took effect: %v", got)
	}
	for limit := time.Now().Add(10 * time.Second); len(after.list()) == 0 && time.Now().Before(limit); {
		time.Sleep(10 * time.Millisecond)
	}
	next.Stop() // waits for a callback that is running
	if got := after.list(); len(got) != 1 || got[0] != "t1/p1/d1/"+KickReason {
		t.Fatalf("sessions ended when the ban took effect: %v, want those of p1", got)
	}
	// Nothing is pending any more: a third start arms nothing.
	third := New(st, s.log)
	third.Now = next.Now
	if n, err := third.Rearm(ctx); err != nil || n != 0 {
		t.Fatalf("Rearm after the ban took effect = %d, %v", n, err)
	}
}

// endedLater records the sessions a timer ends, which happens on another goroutine than
// the test's.
type endedLater struct {
	mu    sync.Mutex
	calls []string
}

func (e *endedLater) EndSessions(tenant, playerHash, deviceID, reason string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.calls = append(e.calls, tenant+"/"+playerHash+"/"+deviceID+"/"+reason)
	return 1
}

func (e *endedLater) list() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.calls...)
}

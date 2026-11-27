package bans

import (
	"context"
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

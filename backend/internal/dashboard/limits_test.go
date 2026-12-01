package dashboard

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"carthago/backend/internal/store"
	"carthago/backend/internal/store/pgtest"
)

// Failing on purpose locks an account for strangers, not for the address its owner signs
// in from; and that address gets no more guesses than anyone else.
func TestLockoutSparesKnownAddresses(t *testing.T) {
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	var l limiter
	a, home, attacker, elsewhere := accountKey("demo", "ala"), "10.0.0.1", "203.0.113.5", "198.51.100.7"
	l.signedIn(home, a, now)
	for range maxFailures {
		l.failed(attacker, a, now)
	}
	if !l.blocked(attacker, a, now) || !l.blocked(elsewhere, a, now) {
		t.Fatal("the account is not locked for strangers")
	}
	if l.blocked(home, a, now) {
		t.Fatal("the lock reaches the address the owner signs in from")
	}
	// Another account at the same address is not known there.
	if b := accountKey("demo", "sam"); !func() bool {
		for range maxFailures {
			l.failed(elsewhere, b, now)
		}
		return l.blocked(home, b, now)
	}() {
		t.Fatal("an address known for one account is exempt for another")
	}
	// A success at home leaves the strangers' lock in place.
	l.succeeded(home, a, now)
	if !l.blocked(attacker, a, now) {
		t.Fatal("the owner's sign-in lifted the lock for everybody")
	}
	// The known address has the same limit of its own.
	for i := 1; i < maxFailures; i++ {
		if lock := l.failed(home, a, now); lock != 0 || l.blocked(home, a, now) {
			t.Fatalf("known address locked after %d failures", i)
		}
	}
	if lock := l.failed(home, a, now); lock != lockBase || !l.blocked(home, a, now) {
		t.Fatalf("fifth failure from the known address: lock %v", lock)
	}
	if l.blocked(home, a, now.Add(lockBase+time.Second)) {
		t.Fatal("the known address's lock did not end")
	}
	if lock := l.failed(home, a, now.Add(lockBase+time.Second)); lock != 2*lockBase {
		t.Fatalf("the next failure doubles the lock: %v", lock)
	}
	l.succeeded(home, a, now.Add(4*time.Minute))
	if len(l.pair) != 0 {
		t.Fatal("success left the known address's count")
	}
	// An address is forgotten after knownFor without a sign-in.
	late := now.Add(knownFor + time.Hour)
	for range maxFailures {
		l.failed(attacker, a, late)
	}
	if !l.blocked(home, a, late) {
		t.Fatal("an address stays known for ever")
	}
}

// Through the pages: only a complete sign-in makes an address known.
func TestLockoutThroughThePages(t *testing.T) {
	f := newFixture(t)
	f.addUser(t, "demo", "ala", store.RoleAdmin, goodPW)
	f.remote = "10.1.1.1:4000"
	if c := f.signIn(t, "demo", "ala", goodPW); !f.alive(c) {
		t.Fatal("sign in")
	}
	f.remote = "203.0.113.5:4000"
	for range maxFailures {
		f.tryLogin(t, "demo", "ala", "guess")
	}
	if w := f.tryLogin(t, "demo", "ala", goodPW); w.Code != http.StatusTooManyRequests {
		t.Fatalf("the right password from the attacker's address: %d", w.Code)
	}
	f.remote = "198.51.100.7:4000"
	if w := f.tryLogin(t, "demo", "ala", goodPW); w.Code != http.StatusTooManyRequests {
		t.Fatalf("the right password from a new address during the lock: %d", w.Code)
	}
	f.remote = "10.1.1.1:5000"
	if w := f.tryLogin(t, "demo", "ala", goodPW); w.Code != http.StatusSeeOther {
		t.Fatalf("the owner from the usual address during the lock: %d", w.Code)
	}
	f.wantAudit(t, "demo", "login.lock", "ala", "locked")
	// A password alone (second step still open) does not make an address known.
	g := newFixture(t)
	g.addUser(t, "demo", "ala", store.RoleAdmin, goodPW)
	g.enrol(t, g.signIn(t, "demo", "ala", goodPW), goodPW)
	g.remote = "203.0.113.5:4000"
	if w := g.tryLogin(t, "demo", "ala", goodPW); w.Header().Get("Location") != "/login/code" {
		t.Fatalf("password step: %d", w.Code)
	}
	if g.srv.lim.knownLocked(pairKey("203.0.113.5", accountKey("demo", "ala")), g.now) {
		t.Fatal("an address became known by the password alone")
	}
}

// A flood on a full table does not lift the limits that are in force.
func TestFullLimiterTablesKeepTheirLocks(t *testing.T) {
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	var l limiter
	for range addrMaxFailures {
		l.addrFailed("bad", now)
	}
	for i := range maxAddrSlots + 500 {
		l.addrFailed(fmt.Sprintf("a%d", i), now)
	}
	if !l.addrBlocked("bad", now) || len(l.addr) > maxAddrSlots {
		t.Fatalf("after a flood of addresses: blocked %v, %d slots", l.addrBlocked("bad", now), len(l.addr))
	}
	a := accountKey("demo", "ala")
	for range maxFailures {
		l.failed("x", a, now)
	}
	for i := range maxAcctSlots + 500 {
		l.failed("x", accountKey("demo", fmt.Sprintf("u%d", i)), now)
	}
	if !l.blocked("y", a, now) || len(l.acct) > maxAcctSlots {
		t.Fatalf("after a flood of names: locked %v, %d slots", l.blocked("y", a, now), len(l.acct))
	}
}

// A restart does not lift a lock or forget the known addresses.
func TestLimitsSurviveARestart(t *testing.T) {
	ctx := context.Background()
	dsn := pgtest.Schema(t)
	key := []byte("0123456789abcdef0123456789abcdef")
	open := func() (*fixture, *store.Postgres) {
		st, err := store.OpenPostgres(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		f := newFixtureOn(t, st)
		if err := f.srv.ConfigureAuth(AuthConfig{Loopback: true, SecretKey: key}); err != nil {
			t.Fatal(err)
		}
		f.h = f.srv.Handler()
		return f, st
	}
	f, st := open()
	f.addUser(t, "demo", "ala", store.RoleAdmin, goodPW)
	f.remote = "10.1.1.1:4000"
	f.signIn(t, "demo", "ala", goodPW)
	f.remote = "203.0.113.5:4000"
	for range maxFailures {
		f.tryLogin(t, "demo", "ala", "guess")
	}
	for range addrMaxFailures {
		f.tryLogin(t, "demo", fmt.Sprintf("nobody-%d", time.Now().UnixNano()), "guess")
	}
	now := f.now
	st.Close()

	g, st2 := open()
	defer st2.Close()
	g.now = now
	g.remote = "198.51.100.7:4000"
	if w := g.tryLogin(t, "demo", "ala", goodPW); w.Code != http.StatusTooManyRequests {
		t.Fatalf("the right password after a restart, account locked before it: %d", w.Code)
	}
	g.remote = "203.0.113.5:4000"
	if w := g.tryLogin(t, "demo", "sam", goodPW); w.Code != http.StatusTooManyRequests {
		t.Fatalf("an address blocked before the restart: %d", w.Code)
	}
	g.remote = "10.1.1.1:4000"
	if w := g.tryLogin(t, "demo", "ala", goodPW); w.Code != http.StatusSeeOther {
		t.Fatalf("the owner's usual address after a restart: %d", w.Code)
	}
	// What is over is not kept.
	rows, err := st2.LoginLimits(context.Background(), now.Add(acctForget+time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Kind != limitKnown {
			t.Errorf("a limit kept past its time: %+v", r)
		}
	}
	if len(rows) == 0 {
		t.Error("the known address was dropped with the limits")
	}
}

// Off loopback the dashboard must be told its own name.
func TestOffLoopbackNeedsAllowedHosts(t *testing.T) {
	st := store.NewMemory()
	srv, err := New(Config{SecureCookie: true}, st, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.ConfigureAuth(AuthConfig{}); !errors.Is(err, ErrNoAllowedHosts) {
		t.Fatalf("off loopback without host names: %v", err)
	}
	if err := srv.ConfigureAuth(AuthConfig{Loopback: true}); err != nil {
		t.Fatalf("on loopback: %v", err)
	}
	named, err := New(Config{SecureCookie: true, AllowedHosts: []string{"watch.studio.example"}}, st, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	if err := named.ConfigureAuth(AuthConfig{}); err != nil {
		t.Fatalf("off loopback with a host name: %v", err)
	}
	g := &fixture{srv: named, h: named.Handler(), remote: "203.0.113.9:4000", host: "evil.example"}
	if w := g.get(nil, "/login"); w.Code == http.StatusOK {
		t.Fatalf("a request under another host name was served: %d", w.Code)
	}
	g.host = "watch.studio.example"
	if w := g.get(nil, "/login"); w.Code != http.StatusOK {
		t.Fatalf("a request under the dashboard's name: %d", w.Code)
	}
}

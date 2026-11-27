package dashboard

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"carthago/backend/internal/store"
)

const confirmTitle = "<h1>Confirm it is you</h1>"

var hiddenFieldRE = regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`)

// stale moves the clock past the window in which a sign-in still counts as a proof.
func (f *fixture) stale() { f.now = f.now.Add(defaultReauthWindow + time.Minute) }

// A session that proved its password a while ago can read, but a change is held until
// the password is given again; the held form then goes through as it was.
func TestChangesNeedARecentPassword(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.addUser(t, "demo", "ala", store.RoleAdmin, goodPW)
	c := f.signIn(t, "demo", "ala", goodPW)

	// Just signed in: nothing is asked.
	if w := f.post(c, "/users/invite", "name", "early", "role", "reviewer"); w.Code != 200 || inviteLinkRE.FindString(w.Body.String()) == "" {
		t.Fatalf("invite right after signing in: %d", w.Code)
	}
	f.stale()
	for _, p := range []string{"/", "/users", "/audit", "/account", "/bans"} {
		if w := f.get(c, p); w.Code != 200 {
			t.Errorf("GET %s with an older sign-in: %d", p, w.Code)
		}
	}
	// The change is held.
	w := f.post(c, "/users/invite", "name", "sam", "role", "reviewer")
	body := w.Body.String()
	if w.Code != http.StatusUnauthorized || !strings.Contains(body, confirmTitle) || !strings.Contains(body, `action="/users/invite"`) {
		t.Fatalf("invite with an older sign-in: %d %s", w.Code, body)
	}
	held := map[string]string{}
	for _, m := range hiddenFieldRE.FindAllStringSubmatch(body, -1) {
		held[m[1]] = m[2]
	}
	if held["name"] != "sam" || held["role"] != "reviewer" || held["reauth"] != "1" || held["csrf"] != csrfFor(c.Value) || len(held) != 4 {
		t.Fatalf("fields the confirmation carries: %v", held)
	}
	if strings.Contains(body, "<script") || w.Header().Get("Content-Security-Policy") == passkeyCSP {
		t.Error("the confirmation of an account without a passkey loads a script")
	}
	if inv, _ := f.srv.au.ListDashInvites(ctx, "demo", f.now); len(inv) != 1 {
		t.Fatalf("invites after a held request: %d, want only the early one", len(inv))
	}
	// A wrong password is a failed sign-in, and holds the request again.
	w = f.post(c, "/users/invite", "name", "sam", "role", "reviewer", "reauth", "1", "reauth_password", "not it")
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "password is wrong") || !strings.Contains(w.Body.String(), `name="name" value="sam"`) {
		t.Fatalf("wrong password on the confirmation: %d", w.Code)
	}
	f.wantAudit(t, "demo", "login.fail", "ala", "wrong current password")
	// Without the marker the password field alone does nothing.
	if w := f.post(c, "/users/invite", "name", "sam", "role", "reviewer", "reauth_password", goodPW); w.Code != http.StatusUnauthorized {
		t.Fatalf("password without the confirmation marker: %d", w.Code)
	}
	// The right one lets the held request through, and is recorded.
	w = f.post(c, "/users/invite", "name", "sam", "role", "reviewer", "reauth", "1", "reauth_password", goodPW)
	if w.Code != 200 || inviteLinkRE.FindString(w.Body.String()) == "" {
		t.Fatalf("confirmed invite: %d %s", w.Code, w.Body.String())
	}
	f.wantAudit(t, "demo", "session.confirm", "ala", "confirmed with password")
	f.wantAudit(t, "demo", "user.invite", "ala", "sam")
	for _, e := range f.auditLog(t, "demo") {
		if strings.Contains(e.Target+e.Detail, goodPW) {
			t.Fatalf("the audit log holds the password: %+v", e)
		}
	}
	// For the next while nothing is asked, in this browser only.
	if w := f.post(c, "/users/require-two-factor", "require", "0"); w.Code != http.StatusSeeOther {
		t.Fatalf("a change right after confirming: %d", w.Code)
	}
	other := f.signIn(t, "demo", "ala", goodPW)
	f.stale()
	if w := f.post(c, "/account/confirm", "next", "/users", "reauth_password", goodPW); w.Code != http.StatusSeeOther {
		t.Fatalf("confirm: %d", w.Code)
	}
	if w := f.post(other, "/users/require-two-factor", "require", "0"); w.Code != http.StatusUnauthorized {
		t.Fatalf("another browser of the same account rides on the confirmation: %d", w.Code)
	}

	// The limiter counts wrong confirmations like wrong sign-ins.
	f.stale()
	f.srv.lim = limiter{}
	for range maxFailures {
		f.post(c, "/users/invite", "name", "x", "role", "reviewer", "reauth", "1", "reauth_password", "guess")
	}
	if w := f.post(c, "/users/invite", "name", "x", "role", "reviewer", "reauth", "1", "reauth_password", goodPW); w.Code != http.StatusUnauthorized {
		t.Fatalf("the right password after %d wrong ones: %d", maxFailures, w.Code)
	}
}

// With a second factor the confirmation asks for it too.
func TestConfirmationAsksForTheSecondFactor(t *testing.T) {
	f := newFixture(t)
	f.host = "localhost:8751"
	ala := f.addUser(t, "demo", "ala", store.RoleAdmin, goodPW)
	c, secret, codes := f.enrol(t, f.signIn(t, "demo", "ala", goodPW), goodPW)
	f.stale()
	post := func(kv ...string) int {
		t.Helper()
		return f.post(c, "/users/require-two-factor", append([]string{"require", "0", "reauth", "1"}, kv...)...).Code
	}
	if body := f.post(c, "/users/require-two-factor", "require", "0").Body.String(); !strings.Contains(body, `name="reauth_code"`) || strings.Contains(body, "data-passkey-options") {
		t.Fatalf("confirmation of an account with an authenticator app: %s", body)
	}
	if got := post("reauth_password", goodPW); got != http.StatusUnauthorized {
		t.Fatalf("password without the code: %d", got)
	}
	if got := post("reauth_password", goodPW, "reauth_code", "000000"); got != http.StatusUnauthorized {
		t.Fatalf("password with a wrong code: %d", got)
	}
	f.wantAudit(t, "demo", "login.fail", "ala", "wrong two-factor code on a confirmation")
	if got := post("reauth_password", "not it", "reauth_code", totpCode(secret, totpStep(f.now))); got != http.StatusUnauthorized {
		t.Fatalf("code with a wrong password: %d", got)
	}
	code := totpCode(secret, totpStep(f.now))
	if got := post("reauth_password", goodPW, "reauth_code", code); got != http.StatusSeeOther {
		t.Fatalf("password and code: %d", got)
	}
	f.wantAudit(t, "demo", "session.confirm", "ala", "password and authenticator code")
	// The code is spent, here as at sign-in.
	f.stale()
	f.now = f.now.Truncate(totpPeriod * time.Second)
	fresh := totpCode(secret, totpStep(f.now))
	if got := post("reauth_password", goodPW, "reauth_code", fresh); got != http.StatusSeeOther {
		t.Fatalf("a new code: %d", got)
	}
	if err := f.srv.au.ConfirmDashSession(context.Background(), hashToken(c.Value), f.now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := post("reauth_password", goodPW, "reauth_code", fresh); got != http.StatusUnauthorized {
		t.Fatalf("the same code a second time: %d", got)
	}
	// A recovery code works, once.
	f.srv.lim = limiter{}
	if got := post("reauth_password", goodPW, "reauth_code", codes[0]); got != http.StatusSeeOther {
		t.Fatalf("password and recovery code: %d", got)
	}
	f.wantAudit(t, "demo", "session.confirm", "ala", "password and recovery code")

	// With a passkey, the confirmation offers it, and takes it with the password.
	k := newSoftKey(t, coseES256, localOrigin, localRP)
	c = f.addPasskey(t, c, k, "laptop")
	f.stale()
	w := f.post(c, "/users/require-two-factor", "require", "0")
	if w.Header().Get("Content-Security-Policy") != passkeyCSP || !strings.Contains(w.Body.String(), `name="reauth_passkey"`) || !strings.Contains(w.Body.String(), `<script src="/static/passkey.js" defer></script>`) {
		t.Fatalf("confirmation of an account with a passkey: %s", w.Body.String())
	}
	req := passkeyOptions(t, w.Body.String())
	if got := post("reauth_password", "not it", "reauth_passkey", k.assert(t, req["challenge"].(string))); got != http.StatusUnauthorized {
		t.Fatalf("passkey with a wrong password: %d", got)
	}
	w = f.post(c, "/users/require-two-factor", "require", "0")
	req = passkeyOptions(t, w.Body.String())
	evil := *k
	evil.origin = "http://localhost.evil.test:8751"
	if got := post("reauth_password", goodPW, "reauth_passkey", evil.assert(t, req["challenge"].(string))); got != http.StatusUnauthorized {
		t.Fatalf("passkey answer from another origin: %d", got)
	}
	w = f.post(c, "/users/require-two-factor", "require", "0")
	req = passkeyOptions(t, w.Body.String())
	if got := post("reauth_password", goodPW, "reauth_passkey", k.assert(t, req["challenge"].(string))); got != http.StatusSeeOther {
		t.Fatalf("password and passkey: %d", got)
	}
	f.wantAudit(t, "demo", "session.confirm", "ala", "password and passkey")

	// A passkey as the only second factor: the password alone is not enough.
	var none []byte
	if err := f.srv.au.UpdateDashUser(context.Background(), "demo", ala.ID, store.DashUserChange{TOTPSecret: &none}); err != nil {
		t.Fatal(err)
	}
	f.stale()
	if got := post("reauth_password", goodPW); got != http.StatusUnauthorized {
		t.Fatalf("password alone for an account with a passkey: %d", got)
	}
}

var postRouteRE = regexp.MustCompile(`mux\.HandleFunc\("POST (/[^"]*)"`)

// Every route that changes something asks, unless it is on the short list of those that
// do not need to. A route added later is covered without anyone remembering to.
func TestEveryChangeIsHeldOrExempt(t *testing.T) {
	f := newFixture(t)
	u := f.addUser(t, "demo", "ala", store.RoleAdmin, goodPW)
	f.addUser(t, "demo", "sam", store.RoleReviewer, goodPW)
	c := f.signIn(t, "demo", "ala", goodPW)
	f.stale()
	signedOut := map[string]bool{"/login": true, "/logout": true, "/invite/{token}": true}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	held, exempt := 0, 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range postRouteRE.FindAllStringSubmatch(string(src), -1) {
			pattern := m[1]
			if signedOut[pattern] {
				continue
			}
			path := strings.NewReplacer("{id}", fmt.Sprint(u.ID+1), "{action}", "sign-out", "{token}", "x").Replace(pattern)
			if noReauth["POST "+pattern] {
				exempt++
				continue
			}
			held++
			w := f.post(c, path, "name", "zed", "role", "reviewer", "id", "1")
			if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), confirmTitle) {
				t.Errorf("POST %s with an older sign-in: %d, not held", pattern, w.Code)
			}
		}
	}
	if held < 25 || exempt != len(noReauth)-1 { // POST /logout is signed-out handling
		t.Errorf("%d routes held, %d exempt of %d listed; did the registrations move?", held, exempt, len(noReauth))
	}
	// Nothing happened behind the confirmation pages.
	for _, e := range f.auditLog(t, "demo") {
		if e.Action != "login.ok" {
			t.Errorf("a held request left a trace of having run: %+v", e)
		}
	}
	// The exempt ones still do their work with an older sign-in. Those that take the
	// password themselves take it: changing it, here.
	w := f.post(c, "/account/password", "current", goodPW, "password", goodPW+"-2", "repeat", goodPW+"-2")
	nc := cookieNamed(w, f.srv.cookie())
	if w.Code != http.StatusSeeOther || nc == nil {
		t.Fatalf("password change with an older sign-in: %d %s", w.Code, w.Body.String())
	}
	// The new session id does not come with a new proof: the form did not ask for the
	// second factor.
	if w := f.post(nc, "/users/invite", "name", "zed", "role", "reviewer"); w.Code != http.StatusUnauthorized {
		t.Errorf("a change after a password change with an older sign-in: %d", w.Code)
	}
	// Signing out other browsers only takes access away.
	other := f.signIn(t, "demo", "ala", goodPW+"-2")
	if w := f.post(nc, "/logout/everywhere"); w.Code != http.StatusSeeOther || f.alive(other) {
		t.Errorf("sign out everywhere with an older sign-in: %d", w.Code)
	}
}

// The demo login has no password to ask for, and keeps working.
func TestDemoLoginIsNotAskedToConfirm(t *testing.T) {
	f := newFixture(t)
	c := f.login(t, "demo", "demo-key")
	f.stale()
	w := f.post(c, "/cheats", "name", "aimware", "sha256", strings.Repeat("ab", 32))
	if w.Code == http.StatusUnauthorized || strings.Contains(w.Body.String(), confirmTitle) {
		t.Fatalf("the demo login was asked to confirm: %d", w.Code)
	}
	if w := f.get(c, "/account/confirm?next=/bans"); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/bans" {
		t.Errorf("confirmation page for the demo login: %d", w.Code)
	}
}

// The confirmation on its own page, for a page that must not open without it and for a
// held upload. It only ever sends the browser to a page of this dashboard.
func TestConfirmPage(t *testing.T) {
	f := newFixture(t)
	f.host = "localhost:8751"
	f.addUser(t, "demo", "ala", store.RoleAdmin, goodPW)
	c := f.signIn(t, "demo", "ala", goodPW)
	if w := f.get(c, "/account/confirm?next=/users"); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/users" {
		t.Fatalf("confirmation page right after signing in: %d", w.Code)
	}
	f.stale()
	// Adding a passkey is adding a way in.
	if w := f.get(c, "/account/passkeys/new"); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/account/confirm?next=/account/passkeys/new" {
		t.Fatalf("add a passkey with an older sign-in: %d -> %q", w.Code, w.Header().Get("Location"))
	}
	w := f.get(c, "/account/confirm?next=/account/passkeys/new")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `action="/account/confirm"`) || !strings.Contains(w.Body.String(), `name="next" value="/account/passkeys/new"`) {
		t.Fatalf("confirmation page: %d %s", w.Code, w.Body.String())
	}
	if w := f.post(c, "/account/confirm", "next", "/account/passkeys/new", "reauth_password", "not it"); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password: %d", w.Code)
	}
	if w := f.post(c, "/account/confirm", "next", "/account/passkeys/new", "reauth_password", goodPW); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/account/passkeys/new" {
		t.Fatalf("right password: %d -> %q", w.Code, w.Header().Get("Location"))
	}
	if w := f.get(c, "/account/passkeys/new"); w.Code != 200 {
		t.Fatalf("add a passkey after confirming: %d", w.Code)
	}
	for _, next := range []string{"https://evil.test/", "//evil.test/", `/\evil.test`, "javascript:alert(1)", "", "users", "/a\r\nSet-Cookie: x=1", "/" + strings.Repeat("a", 300)} {
		f.stale()
		w := f.post(c, "/account/confirm", "next", next, "reauth_password", goodPW)
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/account" {
			t.Errorf("next=%q: %d -> %q", next, w.Code, w.Header().Get("Location"))
		}
	}
	// A held upload: the file cannot ride along, so the form leads to the page it came
	// from and the picture is not stored.
	f.host = ""
	c = f.signIn(t, "demo", "ala", goodPW)
	f.stale()
	w = f.upload(t, c, "/maps/picture", csrfFor(c.Value), []byte("not a picture"), "map", "arena")
	body := w.Body.String()
	if w.Code != http.StatusUnauthorized || !strings.Contains(body, `action="/account/confirm"`) || !strings.Contains(body, `name="next" value="/maps"`) || !strings.Contains(body, "choose it again") || strings.Contains(body, "not a picture") {
		t.Fatalf("held upload: %d %s", w.Code, body)
	}
}

// One account, a limited number of browsers: one more sign-in ends the one that was idle
// longest, and says so in the audit log.
func TestSessionCap(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	u := f.addUser(t, "demo", "ala", store.RoleAdmin, goodPW)
	f.addUser(t, "demo", "sam", store.RoleReviewer, goodPW)
	sam := f.signIn(t, "demo", "sam", goodPW)
	var cs []*http.Cookie
	for range defaultMaxSessions {
		cs = append(cs, f.signIn(t, "demo", "ala", goodPW))
		f.now = f.now.Add(time.Minute)
	}
	// The first one is used again, so the second is now the idle one.
	if !f.alive(cs[0]) {
		t.Fatal("a session within the cap ended")
	}
	f.now = f.now.Add(time.Minute)
	extra := f.signIn(t, "demo", "ala", goodPW)
	for i, c := range cs {
		if alive := f.alive(c); alive == (i == 1) {
			t.Errorf("browser %d alive=%v after one sign-in over the cap", i, alive)
		}
	}
	if !f.alive(extra) || !f.alive(sam) {
		t.Error("the new session, or another account's, ended")
	}
	if rows, _ := f.srv.au.ListDashSessions(ctx, "demo", u.ID, f.now); len(rows) != defaultMaxSessions {
		t.Errorf("%d sessions, want %d", len(rows), defaultMaxSessions)
	}
	f.wantAudit(t, "demo", "session.evict", "ala", "more than 5 browsers signed in")
	// A half-finished sign-in (password given, second step open) is not a signed-in
	// browser and pushes nobody out.
	g := newFixture(t)
	g.addUser(t, "demo", "ala", store.RoleAdmin, goodPW)
	if err := g.srv.ConfigureAuth(AuthConfig{Loopback: true, MaxSessions: 1}); err != nil {
		t.Fatal(err)
	}
	g.h = g.srv.Handler()
	c, _, _ := g.enrol(t, g.signIn(t, "demo", "ala", goodPW), goodPW)
	if w := g.tryLogin(t, "demo", "ala", goodPW); w.Header().Get("Location") != "/login/code" {
		t.Fatalf("password step: %d", w.Code)
	}
	if !g.alive(c) {
		t.Error("an open second step ended the signed-in browser")
	}
}

// Sessions that sat idle past the limit are removed from the store, not only refused.
func TestIdleSessionsArePruned(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.addUser(t, "demo", "ala", store.RoleAdmin, goodPW)
	idle := f.signIn(t, "demo", "ala", goodPW)
	f.now = f.now.Add(defaultIdleTTL + time.Minute)
	if f.alive(idle) {
		t.Fatal("an idle session still opens pages")
	}
	if _, err := f.srv.au.GetDashSession(ctx, hashToken(idle.Value)); err != nil {
		// Refusing it may already have removed it; either way it must be gone below.
		t.Logf("idle session after being refused: %v", err)
	}
	f.now = f.now.Add(11 * time.Minute) // past the pruning interval
	c := f.signIn(t, "demo", "ala", goodPW)
	if !f.alive(c) {
		t.Fatal("new session")
	}
	if _, err := f.srv.au.GetDashSession(ctx, hashToken(idle.Value)); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the idle session's row is still in the store: %v", err)
	}
	if _, err := f.srv.au.GetDashSession(ctx, hashToken(c.Value)); err != nil {
		t.Errorf("the active session was pruned: %v", err)
	}
}

// The right password does not buy a fresh run of guesses at the code: a stolen session
// whose holder also knows the password gets five tries, like anybody at the sign-in page.
func TestWrongCodesOnAConfirmationAddUp(t *testing.T) {
	f := newFixture(t)
	f.addUser(t, "demo", "ala", store.RoleAdmin, goodPW)
	c, secret, _ := f.enrol(t, f.signIn(t, "demo", "ala", goodPW), goodPW)
	f.stale()
	for i := range maxFailures {
		if w := f.post(c, "/users/require-two-factor", "require", "0", "reauth", "1", "reauth_password", goodPW, "reauth_code", "000000"); w.Code != http.StatusUnauthorized {
			t.Fatalf("wrong code %d: %d", i+1, w.Code)
		}
	}
	good := totpCode(secret, totpStep(f.now))
	if w := f.post(c, "/users/require-two-factor", "require", "0", "reauth", "1", "reauth_password", goodPW, "reauth_code", good); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), msgTooMany) {
		t.Fatalf("the right answers during the lock: %d", w.Code)
	}
	// The same on the form that turns two-factor off.
	f.srv.lim = limiter{}
	for range maxFailures {
		f.post(c, "/account/two-factor/disable", "password", goodPW, "code", "000000")
	}
	if w := f.post(c, "/account/two-factor/disable", "password", goodPW, "code", good); w.Code == http.StatusSeeOther {
		t.Fatal("two-factor was turned off during the lock")
	}
	f.now = f.now.Add(lockBase + time.Second)
	if w := f.post(c, "/users/require-two-factor", "require", "0", "reauth", "1", "reauth_password", goodPW, "reauth_code", totpCode(secret, totpStep(f.now))); w.Code != http.StatusSeeOther {
		t.Fatalf("after the lock: %d", w.Code)
	}
}

// The address to go on to after a confirmation stays on the dashboard.
func TestConfirmationLeadsNowhereElse(t *testing.T) {
	for next, want := range map[string]string{
		"/users":                       "/users",
		"/account/passkeys/new":        "/account/passkeys/new",
		"/bans?tab=appeals":            "/bans?tab=appeals",
		"":                             "/account",
		"users":                        "/account",
		"https://evil.example/":        "/account",
		"//evil.example/":              "/account",
		"/\\evil.example/":             "/account",
		"/\t/evil.example/":            "/account",
		"/\n/evil.example/":            "/account",
		"/x//evil.example":             "/account",
		"/" + strings.Repeat("a", 200): "/account",
	} {
		if got := safeNext(next); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", next, got, want)
		}
	}
	f := newFixture(t)
	f.addUser(t, "demo", "ala", store.RoleAdmin, goodPW)
	c := f.signIn(t, "demo", "ala", goodPW)
	if w := f.get(c, "/account/confirm?next=%2F%09%2Fevil.example"); w.Header().Get("Location") != "/account" {
		t.Errorf("confirmation page sent the browser to %q", w.Header().Get("Location"))
	}
}

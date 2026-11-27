package dashboard

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"carthago/backend/internal/store"
)

// usable reports whether a reset or invite link still opens its form.
func (f *fixture) linkUsable(token string) bool {
	return f.get(nil, "/invite/"+token).Code == http.StatusOK
}

// Only the newest password reset link of an account works, whoever made the older ones,
// and using one voids the rest.
func TestOnlyTheNewestResetLinkWorks(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.addUser(t, "demo", "ala", store.RoleAdmin, goodPW)
	sam := f.addUser(t, "demo", "sam", store.RoleReviewer, goodPW)
	kim := f.addUser(t, "demo", "kim", store.RoleReviewer, goodPW)
	admin := f.signIn(t, "demo", "ala", goodPW)
	reset := func(u *store.DashUser) string {
		t.Helper()
		w := f.post(admin, fmt.Sprintf("/users/%d/reset-password", u.ID))
		m := inviteLinkRE.FindStringSubmatch(w.Body.String())
		if w.Code != 200 || m == nil {
			t.Fatalf("reset link for %s: %d", u.Name, w.Code)
		}
		return m[1]
	}
	first, kims := reset(sam), reset(kim)
	second := reset(sam)
	if f.linkUsable(first) || !f.linkUsable(second) || !f.linkUsable(kims) {
		t.Fatalf("after a second link for sam: first usable=%v, second=%v, kim's=%v", f.linkUsable(first), f.linkUsable(second), f.linkUsable(kims))
	}
	f.wantAudit(t, "demo", "user.reset_link", "ala", "1 earlier link no longer work")
	// The command line's link replaces the dashboard's, and the other way round.
	b := Bootstrap{Store: f.srv.au, Now: func() time.Time { return f.now }}
	third, _, err := b.ResetPassword(ctx, "demo", "sam")
	if err != nil {
		t.Fatal(err)
	}
	if f.linkUsable(second) || !f.linkUsable(third) {
		t.Fatal("the command line's link did not replace the dashboard's")
	}
	fourth := reset(sam)
	if f.linkUsable(third) || !f.linkUsable(fourth) {
		t.Fatal("the dashboard's link did not replace the command line's")
	}
	// An invite for a new user is not a reset link and stays.
	w := f.post(admin, "/users/invite", "name", "zed", "role", "reviewer")
	invite := inviteLinkRE.FindStringSubmatch(w.Body.String())[1]
	reset(sam)
	if !f.linkUsable(invite) {
		t.Fatal("an invite was voided by a reset link")
	}
	// Two links exist side by side only if something wrote them past the dashboard;
	// using one still voids the other.
	for _, hash := range []string{"left", "right"} {
		token := hash + strings.Repeat("x", 43-len(hash))
		if err := f.srv.au.CreateDashInvite(ctx, &store.DashInvite{TokenHash: hashToken(token), TenantID: "demo", Kind: store.InviteReset, Name: "kim", Role: store.RoleReviewer,
			UserID: kim.ID, CreatedBy: "test", CreatedAt: f.now, ExpiresAt: f.now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	left, right := "left"+strings.Repeat("x", 39), "right"+strings.Repeat("x", 38)
	page := f.get(nil, "/invite/"+left)
	pre, tok := cookieNamed(page, f.srv.preCookie()), formTokenRE.FindStringSubmatch(page.Body.String())
	if page.Code != 200 || tok == nil {
		t.Fatalf("reset form: %d", page.Code)
	}
	if w := f.do("POST", "/invite/"+left, pre, url.Values{"csrf": {tok[1]}, "password": {goodPW + "-new"}, "repeat": {goodPW + "-new"}}, sameOriginHdr); w.Code != http.StatusSeeOther {
		t.Fatalf("redeem: %d %s", w.Code, w.Body.String())
	}
	if f.linkUsable(right) || f.linkUsable(kims) || f.linkUsable(left) {
		t.Fatal("after a reset another reset link of the account still works")
	}
}

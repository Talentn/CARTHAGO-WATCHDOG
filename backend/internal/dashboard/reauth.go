package dashboard

import (
	"net/http"
	"sort"
	"strings"

	"carthago/backend/internal/store"
)

// Asking again. A session that is signed in may read for as long as it lives, but a
// request that changes something needs a proof of the password that is at most
// reauthWindow old: the sign-in itself, or a confirmation since. Someone who finds a
// signed-in browser, or steals a session cookie, can therefore look but not ban, lift,
// invite or change settings.
//
// The confirmation asks for what a sign-in asks for: the password, and the account's
// second factor when it has one (an authenticator code, a recovery code or a passkey).
// Wrong answers count as failed sign-ins.

// noReauth are the routes that change something and are not asked for a confirmation:
// those that check the password themselves, those that only end sessions, the steps of a
// sign-in, and two reviewer notes that do nothing to a player.
var noReauth = map[string]bool{
	"POST /login/code":                 true,
	"POST /logout":                     true,
	"POST /account/confirm":            true,
	"POST /account/password":           true,
	"POST /account/two-factor/setup":   true,
	"POST /account/two-factor/disable": true,
	"POST /account/recovery-codes":     true,
	"POST /account/sessions/revoke":    true,
	"POST /logout/everywhere":          true,
	"POST /sessions/{id}/label":        true,
	"POST /reports/{id}/state":         true,
}

// fresh reports whether the session proved its password recently enough to change
// something. The demo login has no password to ask for; it is fenced in elsewhere (this
// PC only, and only while the studio has no account).
func (s *Server) fresh(st *reqState) bool {
	if st.user == nil {
		return true
	}
	at := st.sess.ReauthAt
	return !at.IsZero() && !s.now().Before(at) && s.now().Sub(at) <= s.reauthWindow
}

type formField struct{ Name, Value string }

type confirmData struct {
	Error string
	User  string
	// Action is where the form goes: back to the request that was held (its fields ride
	// along in Fields), or to /account/confirm, which then sends the browser to Next.
	Action string
	Next   string
	Fields []formField
	// Upload: the held request carried a file, which a page cannot hand back to the
	// browser, so it has to be chosen again after confirming.
	Upload bool
	// Code: the account has an authenticator app. Passkey holds the request for the
	// browser when the account has a passkey that works under this address.
	Code    bool
	Passkey string
	Back    string
	Window  string
}

// sectionOf is the page a held request most likely came from: the first part of its path.
func sectionOf(path string) string {
	seg, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	if seg == "" {
		return "/"
	}
	return "/" + seg
}

// safeNext keeps a redirect target on this dashboard.
func safeNext(next string) string {
	if !strings.HasPrefix(next, "/") || len(next) > 200 {
		return "/account"
	}
	// Browsers drop tabs and line breaks from an address and read "\" as "/", so
	// "/\t/host" or "/\host" would lead to another site.
	for i := 0; i < len(next); i++ {
		if c := next[i]; c < 0x20 || c == 0x7f || c == '\\' || (c == '/' && i > 0 && next[i-1] == '/') {
			return "/account"
		}
	}
	return next
}

// renderConfirm shows the confirmation form. With held, the form repeats the request that
// was stopped; without, it leads to next.
func (s *Server) renderConfirm(w http.ResponseWriter, r *http.Request, st *reqState, status int, errMsg string, held bool, next string) {
	u := st.user
	d := confirmData{Error: errMsg, User: u.Name, Action: "/account/confirm", Next: safeNext(next), Back: safeNext(next), Window: spanText(s.reauthWindow)}
	if held {
		d.Back = sectionOf(r.URL.Path)
		if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/") {
			d.Upload, d.Next = true, d.Back
		} else {
			d.Action, d.Next = r.URL.Path, ""
			names := make([]string, 0, len(r.PostForm))
			for name := range r.PostForm {
				if name != "csrf" && !strings.HasPrefix(name, "reauth") {
					names = append(names, name)
				}
			}
			sort.Strings(names)
			for _, name := range names {
				for _, v := range r.PostForm[name] {
					d.Fields = append(d.Fields, formField{name, v})
				}
			}
		}
	}
	f, err := s.factorsOf(r, u)
	if err != nil {
		s.fail(w, err)
		return
	}
	d.Code = f.TOTP
	if d.Passkey, err = s.passkeyRequest(r, st, f); err != nil {
		s.fail(w, err)
		return
	}
	if d.Passkey != "" {
		w.Header().Set("Content-Security-Policy", passkeyCSP)
	}
	s.render(w, status, "confirm", page{Title: "Confirm it is you", Nav: "account", Tenant: st.viewer.Tenant, Data: d})
}

// checkReauth checks the confirmation fields of a form and, when they hold, marks the
// session as freshly proved.
func (s *Server) checkReauth(r *http.Request, st *reqState, what string) (bool, string) {
	u := st.user
	if ok, msg := s.passwordHolds(r, u, r.PostFormValue("reauth_password")); !ok {
		return false, msg
	}
	f, err := s.factorsOf(r, u)
	if err != nil {
		s.log.Error("dashboard passkeys", "err", err)
		return false, "That did not work. Try again"
	}
	how := "password"
	addr, acct := s.clientAddr(r), accountKey(u.TenantID, u.Name)
	switch answer := r.PostFormValue("reauth_passkey"); {
	case !f.any():
	case answer != "":
		if _, err := s.usePasskey(r, st, u, answer); err != nil {
			s.loginFailed(r, u.TenantID, u.Name, addr, acct, "passkey refused on a confirmation: "+err.Error())
			return false, "The passkey did not check out. Try again"
		}
		how = "password and passkey"
	case f.TOTP:
		kind, ok := s.secondFactor(r.Context(), u, r.PostFormValue("reauth_code"))
		if !ok {
			s.loginFailed(r, u.TenantID, u.Name, addr, acct, "wrong two-factor code on a confirmation")
			return false, "That two-factor code did not match"
		}
		how = "password and " + kind
	default:
		return false, "Use your passkey to confirm"
	}
	now := s.now()
	if err := s.au.ConfirmDashSession(r.Context(), st.sess.IDHash, now); err != nil {
		s.log.Error("dashboard confirm", "err", err)
		return false, "That did not work. Try again"
	}
	st.sess.ReauthAt = now
	s.lim.succeeded(addr, acct, now)
	s.auditAs(r, u.TenantID, u.ID, u.Name, "session.confirm", what, "confirmed with "+how)
	return true, ""
}

// confirmInline holds a request that changes something until the session has proved its
// password again. It reports whether the request may go on: either the form already
// carries a good confirmation, or the confirmation page was written instead.
func (s *Server) confirmInline(w http.ResponseWriter, r *http.Request, st *reqState) bool {
	if r.PostFormValue("reauth") != "1" {
		s.renderConfirm(w, r, st, http.StatusUnauthorized, "", true, "")
		return false
	}
	if ok, msg := s.checkReauth(r, st, r.URL.Path); !ok {
		s.renderConfirm(w, r, st, http.StatusUnauthorized, msg, true, "")
		return false
	}
	return true
}

// confirmPage is the confirmation on its own, for a page that must not open without it
// and for a held upload.
func (s *Server) confirmPage(w http.ResponseWriter, r *http.Request, _ Viewer) {
	st, next := stateOf(r), safeNext(r.URL.Query().Get("next"))
	if st.user == nil || s.fresh(st) {
		http.Redirect(w, r, next, http.StatusSeeOther) // #nosec G710 -- next went through safeNext: one path on this dashboard, never another host (TestConfirmationLeadsNowhereElse)
		return
	}
	s.renderConfirm(w, r, st, http.StatusOK, "", false, next)
}

func (s *Server) confirmSubmit(w http.ResponseWriter, r *http.Request, _ Viewer) {
	st, next := stateOf(r), safeNext(r.PostFormValue("next"))
	st.audited = true // checkReauth writes the entries
	if st.user == nil {
		http.Redirect(w, r, next, http.StatusSeeOther) // #nosec G710 -- next went through safeNext: one path on this dashboard, never another host
		return
	}
	if ok, msg := s.checkReauth(r, st, next); !ok {
		s.renderConfirm(w, r, st, http.StatusUnauthorized, msg, false, next)
		return
	}
	http.Redirect(w, r, next, http.StatusSeeOther) // #nosec G710 -- next went through safeNext: one path on this dashboard, never another host
}

// factors is what an account signs in with besides its password.
type factors struct {
	TOTP     bool
	Passkeys []store.Passkey
}

func (f factors) any() bool { return f.TOTP || len(f.Passkeys) > 0 }

func (s *Server) factorsOf(r *http.Request, u *store.DashUser) (factors, error) {
	keys, err := s.au.ListPasskeys(r.Context(), u.TenantID, u.ID)
	return factors{TOTP: len(u.TOTPSecret) > 0, Passkeys: keys}, err
}

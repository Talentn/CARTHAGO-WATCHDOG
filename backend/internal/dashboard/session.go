package dashboard

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"carthago/backend/internal/store"
)

// AuthConfig is how people sign in to the dashboard. The zero value is the strict one: no
// shared-key login, a 12 hour session, 30 minutes of idle time.
type AuthConfig struct {
	// Loopback: the dashboard's listener is on a loopback address. The shared studio keys
	// in Config.Keys sign in only then, only from this machine, and only for a studio that
	// has no user accounts yet.
	Loopback bool
	// SecretKey (32 bytes or more) seals two-factor secrets and keys the recovery-code
	// hashes. It must stay the same across restarts, and belongs next to the database.
	// When empty a random key is used for the life of the process, which suits tests and
	// the in-memory store only.
	SecretKey []byte
	// SessionTTL ends a session this long after sign-in, whatever happens (default 12 h).
	SessionTTL time.Duration
	// IdleTimeout ends a session that made no request for this long (default 30 min).
	IdleTimeout time.Duration
	// TrustedProxies are the reverse proxies whose X-Forwarded-For header names the real
	// client. Without them the address in rate limits and the audit log is the peer's.
	TrustedProxies []netip.Prefix
	// Executable and DataDir are the gateway's program file and data directory, shown in
	// the command that creates the first admin so it can be copied as it stands. Display
	// only.
	Executable string
	DataDir    string
	// ReauthWindow is how long after proving the password (at sign-in, or when asked
	// again) a session may change things without being asked again (default 15 min).
	ReauthWindow time.Duration
	// MaxSessions is how many browsers one account may be signed in on at a time; one
	// more sign-in ends the session that was idle longest (default 5).
	MaxSessions int
	// AuditJournalDir, when set, is a directory outside the database where every audit
	// entry is also written, one JSON line each, in a file per month. The check on the
	// audit page compares the database with it. Put it on other storage than the
	// database, or have it collected from there, for the comparison to mean most.
	AuditJournalDir string
	// AuditRetention, when above zero, moves audit entries older than this out of the
	// database once they are in the journal (which it therefore needs). Zero keeps all.
	AuditRetention time.Duration
	// LoginLimits optionally replaces the AuthStore for sign-in rate limits and lockouts
	// (e.g. with a shared Valkey store across dashboard nodes). Nil uses the AuthStore.
	LoginLimits store.LoginLimitStore
}

const (
	cookieName    = "cw_session"
	preCookieName = "cw_pre"
	// On HTTPS the cookies take the __Host- prefix: the browser then accepts them only
	// from this exact host, over TLS, for the whole site, so a sibling subdomain cannot
	// plant one.
	hostPrefix = "__Host-"

	defaultSessionTTL   = 12 * time.Hour
	defaultIdleTTL      = 30 * time.Minute
	defaultReauthWindow = 15 * time.Minute
	defaultMaxSessions  = 5
	// A sign-in that still waits for its two-factor code, or for enrolment, is short.
	codeSessionTTL  = 5 * time.Minute
	enrolSessionTTL = 15 * time.Minute
	// lastSeenStep: how stale a session's last-seen time may get before it is written.
	lastSeenStep = time.Minute
	tokenBytes   = 32
)

// authState is the sign-in half of the Server.
type authState struct {
	au         store.AuthStore
	loopback   bool
	box        *secretBox
	sessionTTL time.Duration
	idleTTL    time.Duration
	// reauthWindow and maxSessions: see AuthConfig.
	reauthWindow time.Duration
	maxSessions  int
	// journal is the copy of the audit log outside the database (nil when none is kept),
	// and retention how long entries stay in the database.
	journal    *auditJournal
	seal       func(string) string
	sealing    bool
	retention  time.Duration
	proxies    []netip.Prefix
	dataDir    string
	executable string
	argon      argonParams
	// hashing bounds how many password hashes run at once: each takes argon.MemoryKiB.
	hashing chan struct{}
	// adminMu makes "check the actor is still an admin, then change a user" one step.
	adminMu sync.Mutex

	mu        sync.Mutex
	dummy     string // a hash nobody's password matches, for sign-ins to unknown accounts
	dummyFor  argonParams
	lastPrune time.Time
}

func (s *Server) initAuth(st Store) error {
	au, ok := st.(store.AuthStore)
	if !ok {
		return errors.New("dashboard: the store does not keep user accounts")
	}
	s.au = au
	s.argon = defaultArgon
	s.hashing = make(chan struct{}, 4)
	return s.configureAuth(AuthConfig{})
}

// ErrNoAllowedHosts: the dashboard is to be served off loopback without the host names
// it answers to (Config.AllowedHosts).
var ErrNoAllowedHosts = errors.New("dashboard: serving off loopback needs the host names the dashboard is opened under")

// ConfigureAuth sets how people sign in. Call it before Handler.
func (s *Server) ConfigureAuth(c AuthConfig) error {
	// Off loopback the dashboard has to know its own name: requests under another Host
	// are refused, and the links it hands out (and the address passkeys are bound to)
	// cannot be pointed elsewhere by whoever sends the request.
	if !c.Loopback && len(s.hosts) == 0 {
		return ErrNoAllowedHosts
	}
	return s.configureAuth(c)
}

func (s *Server) configureAuth(c AuthConfig) error {
	key := c.SecretKey
	if len(key) == 0 {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return err
		}
	}
	box, err := newSecretBox(key)
	if err != nil {
		return err
	}
	s.box, s.loopback, s.proxies = box, c.Loopback, c.TrustedProxies
	s.dataDir, s.executable = c.DataDir, c.Executable
	s.sessionTTL, s.idleTTL = c.SessionTTL, c.IdleTimeout
	if s.sessionTTL <= 0 {
		s.sessionTTL = defaultSessionTTL
	}
	if s.idleTTL <= 0 {
		s.idleTTL = defaultIdleTTL
	}
	// Sign-in limits are kept in the store (or a shared LoginLimitStore such as Valkey),
	// so a restart does not lift a lock and peer nodes share rate limits.
	limStore := c.LoginLimits
	if limStore == nil {
		limStore = s.au
	}
	if rows, err := limStore.LoginLimits(context.Background(), s.now()); err != nil {
		s.log.Warn("dashboard sign-in limits not read", "err", err)
	} else {
		s.lim.load(rows)
	}
	s.lim.save = func(l store.LoginLimit) {
		if err := limStore.PutLoginLimit(context.Background(), l); err != nil {
			s.log.Warn("dashboard sign-in limit not stored", "err", err)
		}
	}
	s.lim.drop = func(kind, key string) {
		if err := limStore.DeleteLoginLimit(context.Background(), kind, key); err != nil {
			s.log.Warn("dashboard sign-in limit not removed", "err", err)
		}
	}
	type loginLimitReader interface {
		GetLoginLimit(ctx context.Context, kind, key string, now time.Time) (store.LoginLimit, bool, error)
	}
	if r, ok := limStore.(loginLimitReader); ok {
		s.lim.fetch = func(kind, key string, now time.Time) (store.LoginLimit, bool, error) {
			row, found, err := r.GetLoginLimit(context.Background(), kind, key, now)
			if err != nil {
				s.log.Warn("dashboard sign-in limit not fetched", "kind", kind, "err", err)
			}
			return row, found, err
		}
	} else {
		s.lim.fetch = nil
	}
	s.reauthWindow, s.maxSessions = c.ReauthWindow, c.MaxSessions
	if s.reauthWindow <= 0 {
		s.reauthWindow = defaultReauthWindow
	}
	if s.maxSessions <= 0 {
		s.maxSessions = defaultMaxSessions
	}
	// Audit entries are sealed with a key derived from the dashboard key, which is not in
	// the database.
	// Without a key that outlives this process a seal could not be checked after a
	// restart, so there is none.
	var seal func(string) string
	if len(c.SecretKey) > 0 {
		seal = store.AuditSealFromKey(c.SecretKey)
	}
	s.au.SetAuditSeal(seal)
	s.seal, s.sealing = seal, seal != nil
	s.journal, s.retention = nil, c.AuditRetention
	if c.AuditJournalDir != "" {
		s.journal = newAuditJournal(c.AuditJournalDir, seal)
	}
	if s.retention > 0 && s.journal == nil {
		return errors.New("dashboard: audit retention needs an audit journal, so that nothing is removed without a copy")
	}
	return nil
}

func (s *Server) cookie() string {
	if s.secureCookie {
		return hostPrefix + cookieName
	}
	return cookieName
}

func (s *Server) preCookie() string {
	if s.secureCookie {
		return hostPrefix + preCookieName
	}
	return preCookieName
}

func newToken() (string, error) {
	b := make([]byte, tokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// hashToken is how a session or link token is stored: someone who reads the database
// cannot turn a row back into a cookie or a link.
func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// startSession signs the browser in as userID (0 for the demo login) and returns the new
// cookie value. Whatever session the browser came with is ended first, so a session id
// never survives a sign-in, a completed second factor or a change of password.
func (s *Server) startSession(w http.ResponseWriter, r *http.Request, tenant string, userID int64, kind string) (string, error) {
	ctx := r.Context()
	if c, err := r.Cookie(s.cookie()); err == nil && c.Value != "" {
		_ = s.au.DeleteDashSession(ctx, hashToken(c.Value))
	}
	token, err := newToken()
	if err != nil {
		return "", err
	}
	now := s.now()
	ttl := s.sessionTTL
	switch kind {
	case store.DashSessionCode:
		ttl = codeSessionTTL
	case store.DashSessionEnrol:
		ttl = enrolSessionTTL
	}
	row := &store.DashSession{IDHash: hashToken(token), TenantID: tenant, UserID: userID, Kind: kind, CreatedAt: now, LastSeenAt: now,
		ExpiresAt: now.Add(ttl), IP: s.clientAddr(r), UserAgent: cleanLine(r.UserAgent(), 200)}
	if kind == store.DashSessionFull {
		// A sign-in has just proved the password and the second factor. A session that is
		// only given a new id (after a password change, say) keeps the time of its last
		// proof: the step that led here may have asked for less than a sign-in does.
		row.ReauthAt = now
		if st := stateOf(r); st != nil && st.sess != nil && st.sess.Kind == store.DashSessionFull {
			row.ReauthAt = st.sess.ReauthAt
		}
	}
	if err := s.au.PutDashSession(ctx, row); err != nil {
		return "", err
	}
	if kind == store.DashSessionFull && userID != 0 {
		s.capSessions(r, tenant, userID, row.IDHash)
	}
	// #nosec G124 -- HttpOnly and SameSite=Strict always; Secure follows the configuration so that plain HTTP works on loopback, and checkExposure refuses a dashboard off loopback without it
	http.SetCookie(w, &http.Cookie{Name: s.cookie(), Value: token, Path: "/", Expires: row.ExpiresAt,
		HttpOnly: true, Secure: s.secureCookie, SameSite: http.SameSiteStrictMode})
	if st := stateOf(r); st != nil {
		// The rest of this request (its page, its form token) belongs to the new session.
		st.token, st.sess = token, row
	}
	s.prune(r)
	return token, nil
}

func (s *Server) clearSession(w http.ResponseWriter) {
	// #nosec G124 -- the cookie is being deleted and carries no value; same attributes as the one it replaces
	http.SetCookie(w, &http.Cookie{Name: s.cookie(), Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.secureCookie, SameSite: http.SameSiteStrictMode})
}

// capSessions keeps an account to maxSessions signed-in browsers: when a sign-in goes over,
// the sessions that were idle longest end. Someone who has the password therefore cannot
// pile up sessions without the owner's own being pushed out, which the owner notices.
func (s *Server) capSessions(r *http.Request, tenant string, userID int64, keep string) {
	ctx, now := r.Context(), s.now()
	rows, err := s.au.ListDashSessions(ctx, tenant, userID, now)
	if err != nil {
		s.log.Warn("dashboard session cap", "err", err)
		return
	}
	n := 0
	for _, x := range rows { // most recently active first
		if x.Kind != store.DashSessionFull || now.Sub(x.LastSeenAt) > s.idleTTL {
			continue
		}
		if n++; n <= s.maxSessions || x.IDHash == keep {
			continue
		}
		if err := s.au.DeleteDashSession(ctx, x.IDHash); err != nil {
			s.log.Warn("dashboard session cap", "err", err)
			continue
		}
		name := ""
		if u, err := s.au.GetDashUser(ctx, tenant, userID); err == nil {
			name = u.Name
		}
		s.auditAs(r, tenant, userID, name, "session.evict", name, "signed out "+browserName(x.UserAgent)+" at "+x.IP+": more than "+plural(s.maxSessions, "browser", "browsers")+" signed in")
	}
}

// prune drops expired and idle sessions from the store now and then.
func (s *Server) prune(r *http.Request) {
	now := s.now()
	s.mu.Lock()
	due := now.Sub(s.lastPrune) > 10*time.Minute
	if due {
		s.lastPrune = now
	}
	s.mu.Unlock()
	if due {
		if err := s.au.PruneDashSessions(r.Context(), now, now.Add(-s.idleTTL)); err != nil {
			s.log.Warn("dashboard session prune", "err", err)
		}
	}
}

// resolve finds the session a request's cookie names and the account behind it. The
// account is read on every request, so a role change, a disabled account or a revoked
// session takes effect on the next click.
func (s *Server) resolve(r *http.Request) (*reqState, bool) {
	c, err := r.Cookie(s.cookie())
	if err != nil || c.Value == "" || len(c.Value) > 128 {
		return nil, false
	}
	ctx, now := r.Context(), s.now()
	idHash := hashToken(c.Value)
	row, err := s.au.GetDashSession(ctx, idHash)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.log.Error("dashboard session lookup", "err", err)
		}
		return nil, false
	}
	end := func() (*reqState, bool) {
		_ = s.au.DeleteDashSession(ctx, idHash)
		return nil, false
	}
	if !now.Before(row.ExpiresAt) || now.Sub(row.LastSeenAt) > s.idleTTL {
		return end()
	}
	st := &reqState{sess: row, token: c.Value}
	if row.UserID == 0 {
		// The demo login is checked again on every request: it ends the moment the studio
		// gets its first account, or the request stops being local.
		if !s.demoAllowed(r, row.TenantID) {
			return end()
		}
		st.viewer = Viewer{Tenant: row.TenantID, Name: "demo", Role: RoleReviewer, Demo: true}
	} else {
		u, err := s.au.GetDashUser(ctx, row.TenantID, row.UserID)
		if err != nil || u.Disabled || roleOf(u.Role) == RoleNone {
			return end()
		}
		st.user = u
		st.viewer = Viewer{Tenant: u.TenantID, UserID: u.ID, Name: u.Name, Role: roleOf(u.Role), TwoFactor: len(u.TOTPSecret) > 0}
		if row.Kind == store.DashSessionFull && !st.viewer.TwoFactor {
			set, err := s.au.GetTenantSettings(ctx, u.TenantID)
			if err != nil {
				s.log.Error("dashboard tenant settings", "err", err)
				return nil, false
			}
			if set.RequireTOTP {
				// A passkey is a second factor too, and meets the studio's rule.
				keys, err := s.au.ListPasskeys(ctx, u.TenantID, u.ID)
				if err != nil {
					s.log.Error("dashboard passkeys", "err", err)
					return nil, false
				}
				st.viewer.TwoFactor = len(keys) > 0
				st.mustEnrol = len(keys) == 0
			}
		}
	}
	if now.Sub(row.LastSeenAt) >= lastSeenStep {
		if err := s.au.TouchDashSession(ctx, idHash, now); err != nil {
			s.log.Warn("dashboard session touch", "err", err)
		}
		row.LastSeenAt = now
	}
	return st, true
}

// csrfFor derives a form token from a cookie value. Only the browser that holds the cookie
// (and this server) can compute it, and it changes whenever the session does.
func csrfFor(cookieValue string) string {
	if cookieValue == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("cw-csrf\x00" + cookieValue))
	return hex.EncodeToString(sum[:16])
}

func tokenMatches(want, got string) bool {
	return want != "" && subtle.ConstantTimeCompare([]byte(want), []byte(got)) == 1
}

// csrfToken is the token a signed-in page puts in its forms, in a hidden field named csrf.
func (s *Server) csrfToken(r *http.Request) string {
	c, err := r.Cookie(s.cookie())
	if err != nil {
		return ""
	}
	return csrfFor(c.Value)
}

// csrfOK checks the csrf field of a submitted form against the session it came with.
func (s *Server) csrfOK(r *http.Request) bool {
	return tokenMatches(s.csrfToken(r), r.PostFormValue("csrf"))
}

// preToken is the CSRF token for forms shown before anyone is signed in (the account
// sign-in and the invite page). It is tied to a short-lived cookie set with the page, so
// another site can neither read the token nor make the browser send a matching pair.
func (s *Server) preToken(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(s.preCookie()); err == nil && len(c.Value) >= 32 && len(c.Value) <= 128 {
		return csrfFor(c.Value)
	}
	v, err := newToken()
	if err != nil {
		return ""
	}
	// #nosec G124 -- the pre-login form token: HttpOnly and SameSite=Strict always; Secure follows the configuration, which checkExposure requires off loopback
	http.SetCookie(w, &http.Cookie{Name: s.preCookie(), Value: v, Path: "/", MaxAge: 3600, HttpOnly: true, Secure: s.secureCookie, SameSite: http.SameSiteStrictMode})
	return csrfFor(v)
}

func (s *Server) preOK(r *http.Request) bool {
	c, err := r.Cookie(s.preCookie())
	if err != nil || len(c.Value) < 32 {
		return false
	}
	return tokenMatches(csrfFor(c.Value), r.PostFormValue("csrf"))
}

// saysSameOrigin: the browser itself states that the request comes from this origin (or
// from no page at all). Unlike sameOrigin, a request that says nothing does not pass.
func saysSameOrigin(r *http.Request) bool {
	return (r.Header.Get("Sec-Fetch-Site") != "" || r.Header.Get("Origin") != "") && sameOrigin(r)
}

// sameOrigin rejects cross-site form posts. SameSite=Strict already keeps the cookie off
// them and every form carries a token; this is the third check, and the only one the demo
// key form has.
func sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
		return site == "same-origin" || site == "none"
	}
	if o := r.Header.Get("Origin"); o != "" {
		return o == "http://"+r.Host || o == "https://"+r.Host
	}
	return true
}

// clientIP is the address of the peer that opened the connection. Behind a reverse proxy
// that is the proxy; clientAddr is the one that looks past it.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) trustedProxy(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range s.proxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// clientAddr is the address sign-in limits and the audit log use. Behind a configured
// reverse proxy it is the last X-Forwarded-For entry that is not itself such a proxy;
// otherwise the header is ignored, since anyone can send it.
func (s *Server) clientAddr(r *http.Request) string {
	host := clientIP(r)
	if len(s.proxies) == 0 {
		return host
	}
	peer, err := netip.ParseAddr(host)
	if err != nil || !s.trustedProxy(peer) {
		return host
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		if !s.trustedProxy(a) {
			return a.Unmap().String()
		}
	}
	return host
}

// localRequest: the request came from this machine straight to a loopback listener, under
// a loopback name. A reverse proxy on the same machine also connects from 127.0.0.1, so
// any forwarding header disqualifies the request.
func (s *Server) localRequest(r *http.Request) bool {
	if !s.loopback {
		return false
	}
	peer, err := netip.ParseAddr(clientIP(r))
	if err != nil || !peer.Unmap().IsLoopback() {
		return false
	}
	for _, h := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-Ip", "Forwarded", "Via"} {
		if r.Header.Get(h) != "" {
			return false
		}
	}
	host := r.Host
	if hn, _, err := net.SplitHostPort(host); err == nil {
		host = hn
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.Unmap().IsLoopback()
}

// demoAllowed: the shared studio key may sign in for tenant on this request. It is a
// local testing aid: loopback only, and off for good once the studio has an account.
func (s *Server) demoAllowed(r *http.Request, tenant string) bool {
	if s.keys[tenant] == "" || !s.localRequest(r) {
		return false
	}
	n, err := s.au.CountDashUsers(r.Context(), tenant)
	if err != nil {
		s.log.Error("dashboard user count", "err", err)
		return false
	}
	return n == 0
}

// demoOffered: whether to show the demo block on the sign-in page at all.
func (s *Server) demoOffered(r *http.Request) bool {
	for tenant := range s.keys {
		if s.demoAllowed(r, tenant) {
			return true
		}
	}
	return false
}

// checkKey compares in constant time against every tenant so timing does not reveal which
// tenant ids exist. Both sides are hashed first, so the comparison time does not depend on
// the length of the stored key either.
func (s *Server) checkKey(tenant, key string) bool {
	gotKey, gotTenant := sha256.Sum256([]byte(key)), sha256.Sum256([]byte(tenant))
	ok := 0
	for t, k := range s.keys {
		wantKey, wantTenant := sha256.Sum256([]byte(k)), sha256.Sum256([]byte(t))
		ok |= subtle.ConstantTimeCompare(wantKey[:], gotKey[:]) & subtle.ConstantTimeCompare(wantTenant[:], gotTenant[:])
	}
	return ok == 1 && key != ""
}

// cleanLine makes text from a request safe to store and show on one line: no control
// characters, valid UTF-8, at most max bytes.
func cleanLine(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0xfffd {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, " "))
	s = strings.Join(strings.Fields(s), " ")
	for len(s) > max {
		_, size := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-size]
	}
	return s
}

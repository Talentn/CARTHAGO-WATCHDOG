// Package dashboard is the Carthago Watchdog studio dashboard: a web UI served by the
// gateway on its own listener, where a studio sees live sessions, trust levels, flagged
// players, the evidence behind each flag and what Carthago Oracle makes of it, and acts on
// it: labels, bans and appeals, the shadow pool, the known-cheat list, community review,
// economy limits, maps, and the accounts of its own people.
//
// People sign in with an account of their studio (user name, password, and a passkey or an
// authenticator code when the account has one) and only ever see that studio's rows: the
// tenant id comes from a server-side session and every store query is scoped by it. Each
// account has a role, a change needs a recently typed password (reauth.go), and what is
// done is written to an audit log that is sealed and copied outside the database
// (auditjournal.go). Pages are rendered server-side with html/template (contextual
// escaping of everything a client or game server sent us) and served with a strict
// Content-Security-Policy. No page runs a script, except the match replay page, which runs
// the dashboard's own static/replay.js (match.go), and the pages that ask the browser for
// a passkey, which run static/passkey.js (passkeys.go); nothing else, and nothing inline.
package dashboard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"maps"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/bans"
	"carthago/backend/internal/economy"
	"carthago/backend/internal/oracle"
	"carthago/backend/internal/protocol"
	"carthago/backend/internal/replay"
	"carthago/backend/internal/review"
	"carthago/backend/internal/store"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// Store is what the dashboard reads; store.Postgres and store.Memory implement it.
type Store interface {
	store.EvidenceStore
	store.OracleStore
	store.BanStore
	store.CheatStore
	store.EconomyStore
	store.DriverStore
	store.ReplayStore
	store.ToxicityStore
	store.ReportStore
	store.MapOutlineStore
	store.ReviewStore
	ListBans(ctx context.Context, tenant string, limit int) ([]store.Ban, error)
	GetSession(ctx context.Context, id string) (*store.Session, error)
	GetDevice(ctx context.Context, id string) (*store.Device, error)
}

type Config struct {
	// Keys maps tenant id to that studio's shared key. It is the demo login for local
	// testing: it works on a loopback listener only, and only until the studio has its
	// first user account (see AuthConfig and ConfigureAuth).
	Keys map[string]string
	// SecureCookie sets the cookie's Secure flag; enable it when the dashboard is served
	// over HTTPS (directly or behind a TLS-terminating proxy).
	SecureCookie bool
	// AllowedHosts, when not empty, are the only Host header names (without port) the
	// dashboard answers to. For a loopback listener this stops DNS rebinding: a web page
	// that points its own name at 127.0.0.1 would otherwise be same-origin with the
	// dashboard and could sign in with a known or default key.
	AllowedHosts []string
	// OnlineWindow: a session counts as online if it heartbeated within this window.
	OnlineWindow time.Duration
	Now          func() time.Time
	// Oracle names the Carthago Oracle this gateway runs; nil when it is off.
	Oracle *OracleInfo
	// Bans makes and lifts bans. The gateway passes the service that also ends a banned
	// player's live sessions; nil gives the dashboard one of its own over the store.
	Bans *bans.Service
}

type Server struct {
	authState
	st           Store
	keys         map[string]string
	secureCookie bool
	online       time.Duration
	now          func() time.Time
	log          *slog.Logger
	pages        map[string]*template.Template
	lim          limiter
	hosts        map[string]bool
	oracle       *OracleInfo
	bans         *bans.Service
	eco          *economy.Service
	rev          *review.Service
	baselines    baselineCache
}

func New(cfg Config, st Store, log *slog.Logger) (*Server, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.OnlineWindow == 0 {
		cfg.OnlineWindow = 2 * time.Minute
	}
	s := &Server{st: st, keys: cfg.Keys, secureCookie: cfg.SecureCookie, online: cfg.OnlineWindow, now: cfg.Now, log: log, oracle: cfg.Oracle, bans: cfg.Bans}
	if s.bans == nil {
		s.bans = bans.New(st, log)
		s.bans.Now = cfg.Now
	}
	// The Economy page reads the ledger through the service; it reports nothing itself.
	s.eco = economy.New(st, nil, log)
	s.eco.Now = cfg.Now
	// The dashboard's community review hands out no links, so it holds no key.
	s.rev = review.New(st, review.Config{Now: cfg.Now})
	if len(cfg.AllowedHosts) > 0 {
		s.hosts = map[string]bool{}
		for _, h := range cfg.AllowedHosts {
			s.hosts[strings.ToLower(strings.Trim(h, "[]"))] = true
		}
	}
	if err := s.initAuth(st); err != nil {
		return nil, err
	}
	if err := s.parse(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Server) parse() error {
	funcs := template.FuncMap{
		"trust":      trustName,
		"trustDesc":  trustDesc,
		"driverFlag": driverFlag,
		"sev":        sevName,
		"ago":        func(t time.Time) string { return ago(s.now(), t) },
		"when":       func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05 UTC") },
		"short":      short,
		"fileOf":     fileOf,
		"pct":        pct,
		"ms":         func(ns uint64) string { return fmt.Sprintf("%.2f ms", float64(ns)/1e6) },
		"tier":       tier,
		"tierName":   func(t int) string { return analyzer.Tier(t).String() },
		"risk":       func(r float64) string { return strconv.FormatFloat(r, 'f', 1, 64) },
		"score":      func(f float64) string { return strconv.FormatFloat(f*100, 'f', 0, 64) + "%" },
		"flags":      attestFlags,
		"hasDMA":     func(f uint64) bool { return f&protocol.FlagDMAProtection != 0 },
		"mitig":      mitigations,
		"pretty":     prettyJSON,
		"path":       url.PathEscape,
		"matchURL":   matchURL,
		"clock":      clock,
		"replays": func(list []store.MatchReplay, player string) any {
			return struct {
				List   []store.MatchReplay
				Player string
			}{list, player}
		},
		"amount": economy.Amount,
		"query":  url.QueryEscape,
		"add":    func(a, b int) int { return a + b },
		"reportsCard": func(c *playerReports, player string) any {
			return struct {
				Card   *playerReports
				Player string
			}{c, player}
		},
		"bar":            trustBar,
		"leak":           parseLeak,
		"decoy":          parseDecoy,
		"fixed":          fixed,
		"add2":           func(a, b float64) float64 { return a + b },
		"pctOf":          func(f float64) float64 { return f * 100 },
		"cheatName":      named(cheatNames),
		"actionName":     named(actionNames),
		"labelName":      named(labelNames),
		"reason":         named(unavailableReasons),
		"auditName":      named(map[string]string{store.LabelSet: "Set", store.LabelAcceptSuggestion: "Accepted suggestion", store.LabelRemove: "Removed"}),
		"triageName":     oracle.TriageTierName,
		"nextActionName": oracle.NextActionName,
		"patternName":    oracle.PatternName,
		"triageClass":    triageClass,
		"pct1":           func(f float64) string { return strconv.FormatFloat(f*100, 'f', 1, 64) + "%" },
		"deltaPts":       func(f float64) string { return fmt.Sprintf("%+d pts", int(math.Round(100*f))) },
	}
	maps.Copy(funcs, authFuncs())
	s.pages = map[string]*template.Template{}
	names, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil {
		return err
	}
	for _, n := range names {
		base := strings.TrimSuffix(strings.TrimPrefix(n, "templates/"), ".html")
		if base == "layout" || base == "partials" || base == "decoy" || base == "oracle" {
			continue
		}
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(templateFS, "templates/layout.html", "templates/partials.html", "templates/decoy.html", "templates/oracle.html", n)
		if err != nil {
			return err
		}
		s.pages[base] = t
	}
	return nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.authRoutes(mux)
	mux.Handle("GET /static/", http.StripPrefix("/static/", staticFiles()))
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("GET /{$}", s.auth(s.overview))
	mux.HandleFunc("GET /sessions", s.auth(s.sessions))
	mux.HandleFunc("GET /sessions/{id}", s.auth(s.session))
	mux.HandleFunc("POST /sessions/{id}/label", s.require(RoleReviewer, s.setLabel))
	mux.HandleFunc("POST /sessions/{id}/ban", s.require(RoleReviewer, s.banSession))
	mux.HandleFunc("GET /bans", s.auth(s.bansPage))
	mux.HandleFunc("POST /bans/delay", s.require(RoleAdmin, s.setBanDelay))
	mux.HandleFunc("POST /bans/{id}/lift", s.require(RoleReviewer, s.liftBan))
	mux.HandleFunc("POST /bans/{id}/confirm", s.require(RoleReviewer, s.confirmBan))
	mux.HandleFunc("POST /bans/proposals/{id}/approve", s.require(RoleReviewer, s.approveBanProposal))
	mux.HandleFunc("POST /bans/proposals/{id}/reject", s.require(RoleReviewer, s.rejectBanProposal))
	mux.HandleFunc("POST /bans/appeals/{id}/decide", s.require(RoleReviewer, s.decideAppeal))
	mux.HandleFunc("GET /shadow", s.auth(s.shadowPage))
	mux.HandleFunc("POST /shadow/period", s.require(RoleAdmin, s.setShadowPeriod))
	mux.HandleFunc("POST /shadow/{id}/ban", s.require(RoleReviewer, s.shadowBanNow))
	mux.HandleFunc("POST /shadow/{id}/release", s.require(RoleReviewer, s.shadowRelease))
	mux.HandleFunc("GET /economy", s.auth(s.economyPage))
	mux.HandleFunc("POST /economy/limits", s.require(RoleAdmin, s.setEconomyLimit))
	mux.HandleFunc("POST /economy/limits/remove", s.require(RoleAdmin, s.removeEconomyLimit))
	mux.HandleFunc("POST /economy/tolerance", s.require(RoleAdmin, s.setEconomyTolerance))
	mux.HandleFunc("GET /cheats", s.auth(s.cheatsPage))
	mux.HandleFunc("POST /cheats", s.require(RoleReviewer, s.addCheat))
	mux.HandleFunc("POST /cheats/{id}/remove", s.require(RoleReviewer, s.removeCheat))
	mux.HandleFunc("POST /cheats/proposals/approve", s.require(RoleReviewer, s.approveProposal))
	mux.HandleFunc("POST /cheats/proposals/dismiss", s.require(RoleReviewer, s.dismissProposal))
	mux.HandleFunc("POST /cheats/proposals/accounts", s.require(RoleAdmin, s.setProposalAccounts))
	mux.HandleFunc("GET /players", s.auth(s.players))
	mux.HandleFunc("GET /players/{hash}", s.auth(s.player))
	mux.HandleFunc("GET /oracle", s.auth(s.oraclePage))
	mux.HandleFunc("GET /evidence/{id}", s.auth(s.evidence))
	mux.HandleFunc("GET /reports", s.auth(s.reportsPage))
	mux.HandleFunc("POST /reports/{id}/state", s.require(RoleReviewer, s.setReportState))
	mux.HandleFunc("GET /matches/{id}", s.auth(s.match))
	mux.HandleFunc("GET /matches/{id}/replay.json", s.auth(s.matchReplay))
	mux.HandleFunc("GET /matches/{id}/outline.json", s.auth(s.matchOutlineJSON))
	mux.HandleFunc("GET /matches/{id}/map.png", s.auth(s.matchMapPNG))
	mux.HandleFunc("GET /community", s.auth(s.communityPage))
	mux.HandleFunc("GET /community/reviewers", s.auth(s.reviewersPage))
	mux.HandleFunc("POST /community/settings", s.require(RoleAdmin, s.setCommunitySettings))
	mux.HandleFunc("POST /community/cases/{id}/decide", s.require(RoleReviewer, s.decideCommunityCase))
	mux.HandleFunc("POST /community/calibration", s.require(RoleReviewer, s.addCalibrationCase))
	mux.HandleFunc("GET /maps", s.auth(s.mapsPage))
	mux.HandleFunc("POST /maps/lines", s.require(RoleAdmin, s.putMapLines))
	mux.HandleFunc("POST /maps/picture", s.require(RoleAdmin, s.putMapPicture))
	mux.HandleFunc("POST /maps/remove", s.require(RoleAdmin, s.removeMap))
	return s.securityHeaders(s.hostCheck(mux))
}

// hostCheck refuses requests addressed to a name the dashboard is not served under.
func (s *Server) hostCheck(h http.Handler) http.Handler {
	if s.hosts == nil {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if hn, _, err := net.SplitHostPort(host); err == nil {
			host = hn
		}
		if !s.hosts[strings.ToLower(strings.Trim(host, "[]"))] {
			http.Error(w, "this dashboard is not served under that host name", http.StatusMisdirectedRequest)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// staticFiles serves the embedded stylesheet, logo and fonts, which are the same for every
// studio and hold nothing private, so a browser may keep them. Each file's ETag is a hash
// of its content. Fonts are reused for a week without asking; the stylesheet and the logo
// are checked on every use and answered with 304 while unchanged, so a page from an
// upgraded gateway never meets the previous version's CSS. Only the embedded files are
// served: there are no directory listings.
func staticFiles() http.Handler {
	static, _ := fs.Sub(staticFS, "static")
	etags := map[string]string{}
	_ = fs.WalkDir(static, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(static, name)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		etags[name] = `"` + hex.EncodeToString(sum[:12]) + `"`
		return nil
	})
	// The replay's script lives with the recording it plays (internal/replay), because the
	// community review page serves the same file.
	const script = "replay.js"
	sum := sha256.Sum256(replay.PlayerJS)
	etags[script] = `"` + hex.EncodeToString(sum[:12]) + `"`
	files := http.FileServerFS(static)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tag, ok := etags[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		hd := w.Header()
		hd.Set("ETag", tag)
		if r.URL.Path == script {
			hd.Set("Cache-Control", "no-cache")
			hd.Set("Content-Type", "text/javascript; charset=utf-8")
			http.ServeContent(w, r, script, time.Time{}, bytes.NewReader(replay.PlayerJS))
			return
		}
		if strings.HasSuffix(r.URL.Path, ".woff2") {
			hd.Set("Cache-Control", "public, max-age=604800")
		} else {
			hd.Set("Cache-Control", "no-cache")
		}
		files.ServeHTTP(w, r)
	})
}

// securityHeaders applies to every response. Pages are never stored by the browser;
// staticFiles replaces that for the files it serves.
//
// The policy allows the dashboard's own stylesheet, images and fonts and nothing else: no
// script from anywhere, no inline style, no plugin, no frame, forms only back to this
// origin. The match replay page replaces it with matchCSP, which adds the dashboard's own
// script file and nothing more. The other headers close what a policy does not: content sniffing, framing in
// old browsers, the address of a page (which can hold a one-time link) leaking in a
// Referer, other origins holding a handle on or embedding these pages, browser features
// the dashboard never uses, and search engines indexing a dashboard someone left exposed.
// Over HTTPS the browser is also told to refuse plain HTTP to this host for a year.
func (s *Server) securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Cross-Origin-Opener-Policy", "same-origin")
		hd.Set("Cross-Origin-Resource-Policy", "same-origin")
		hd.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		hd.Set("X-Robots-Tag", "noindex, nofollow")
		hd.Set("Cache-Control", "no-store")
		if s.secureCookie {
			hd.Set("Strict-Transport-Security", "max-age=31536000")
		}
		h.ServeHTTP(w, r)
	})
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrNotFound) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	s.log.Error("dashboard query", "err", err)
	http.Error(w, "query failed", http.StatusInternalServerError)
}

type overviewData struct {
	O        store.Overview
	Flagged  []store.PlayerRow
	Recent   []store.Evidence
	Sessions []store.SessionRow
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request, tenant string) {
	ctx := r.Context()
	now := s.now()
	o, err := s.st.Overview(ctx, tenant, now.Add(-24*time.Hour), now.Add(-s.online), now)
	if err != nil {
		s.fail(w, err)
		return
	}
	flagged, err := s.st.ListPlayers(ctx, tenant, store.PlayerFilter{FlaggedOnly: true, Limit: 8, Now: now})
	if err != nil {
		s.fail(w, err)
		return
	}
	recent, err := s.st.ListEvidence(ctx, tenant, store.EvidenceFilter{MinSeverity: 1, Limit: 10})
	if err != nil {
		s.fail(w, err)
		return
	}
	sess, err := s.st.ListSessions(ctx, tenant, store.SessionFilter{Limit: 8})
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, http.StatusOK, "overview", page{Title: "Overview", Nav: "overview", Tenant: tenant, Data: overviewData{o, flagged, recent, sess}})
}

func (s *Server) sessions(w http.ResponseWriter, r *http.Request, tenant string) {
	rows, err := s.st.ListSessions(r.Context(), tenant, store.SessionFilter{Limit: 200})
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, http.StatusOK, "sessions", page{Title: "Sessions", Nav: "sessions", Tenant: tenant, Data: rows})
}

type sessionData struct {
	S         *store.Session
	Telemetry *store.Telemetry
	Coverage  []coverage
	// Link is what the gateway saw of the connection: heartbeat numbering, staleness, scan
	// challenges and the client's scanner state (pipeline: linkTotals).
	Link     linkView
	Evidence []store.Evidence
	CPUShare float64 // worker CPU as a fraction of one core over the session
	Gameplay []store.GameplaySummary
	Leaks    []*leakView
	Decoys   []*decoyView
	Oracle   *oracleView
	Label    labelCard
	Ban      banCard
	Drivers  *driverCard
	Replays  []store.MatchReplay
}

type labelCard struct {
	View      *labelView
	CSRF      string
	SessionID string
}

type coverage struct {
	Job         string `json:"job"`
	Runs        uint64 `json:"runs"`
	Overruns    uint64 `json:"overruns"`
	Quarantined bool   `json:"quarantined"`
	Failed      uint64 `json:"failed"`
	LastFail    uint32 `json:"last_fail"`
	Unavailable bool   `json:"unavailable"`
	Aborted     uint64 `json:"aborted"`
	Panics      uint64 `json:"panics"`
}

// Why is the reason of the job's latest failed pass, in words.
func (c coverage) Why() string {
	switch c.LastFail {
	case 1:
		return "not available on this system"
	case 2:
		return "the system refused access"
	case 3:
		return "a read failed"
	case 4:
		return "an internal error"
	}
	return ""
}

// linkView is the session's link totals as the page shows them.
type linkView struct {
	Seq       uint64 `json:"seq"`
	Missing   uint64 `json:"missing"`
	Ignored   uint64 `json:"ignored"`
	Repeated  uint64 `json:"repeated"`
	Stale     uint64 `json:"stale"`
	Scanner   string `json:"scanner"`
	Ticks     uint64 `json:"ticks"`
	Suspended uint32 `json:"suspended"`
	SDK       string `json:"sdk"`
	SDKBuild  string `json:"sdk_build"`
	Answers   bool   `json:"answers"`
	Asked     int    `json:"asked"`
	OK        int    `json:"ok"`
	Late      int    `json:"late"`
	Missed    int    `json:"missed"`
	Mismatch  int    `json:"mismatch"`
	Declined  int    `json:"declined"`
	// Requests to the device key for a new signature during the session.
	Reattested    int  `json:"reattested"`
	Unattested    int  `json:"unattested"`
	AttestExpired bool `json:"attest_expired"`
}

// Bad is the number of challenges that were not answered as expected.
func (l linkView) Bad() int { return l.Late + l.Missed + l.Mismatch + l.Declined }

func (s *Server) session(w http.ResponseWriter, r *http.Request, tenant string) {
	ctx := r.Context()
	id := r.PathValue("id")
	sess, err := s.st.GetSession(ctx, id)
	if err == nil && sess.TenantID != tenant {
		err = store.ErrNotFound
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	d := sessionData{S: sess}
	if t, err := s.st.GetTelemetry(ctx, tenant, id); err == nil {
		d.Telemetry = t
		_ = json.Unmarshal([]byte(t.Coverage), &d.Coverage)
		_ = json.Unmarshal([]byte(t.Link), &d.Link)
		if span := t.UpdatedAt.Sub(sess.CreatedAt); span > 0 {
			d.CPUShare = float64(t.WorkerCPUNs+t.InputThreadCPUNs) / float64(span.Nanoseconds())
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		s.fail(w, err)
		return
	}
	if d.Evidence, err = s.st.ListEvidence(ctx, tenant, store.EvidenceFilter{SessionID: id, Limit: 200}); err != nil {
		s.fail(w, err)
		return
	}
	d.Leaks = leakOf(d.Evidence)
	d.Decoys = decoysOf(d.Evidence)
	if d.Gameplay, err = s.st.ListGameplaySummaries(ctx, tenant, store.GameplayFilter{SessionID: id, Limit: 50}); err != nil {
		s.fail(w, err)
		return
	}
	if d.Oracle, err = s.oracleFor(ctx, tenant, sess, d.Evidence, d.Telemetry); err != nil {
		s.fail(w, err)
		return
	}
	lv, err := s.labelFor(r, tenant, sess, d.Evidence)
	if err != nil {
		s.fail(w, err)
		return
	}
	d.Label = labelCard{View: lv, CSRF: s.csrfToken(r), SessionID: id}
	if d.Ban, err = s.banCardFor(r, tenant, sess); err != nil {
		s.fail(w, err)
		return
	}
	if d.Drivers, err = s.driverCardFor(ctx, tenant, sess); err != nil {
		s.fail(w, err)
		return
	}
	if d.Replays, err = s.replayLinks(ctx, tenant, store.ReplayFilter{SessionID: id}); err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, http.StatusOK, "session", page{Title: "Session " + short(id), Nav: "sessions", Tenant: tenant, Data: d})
}

type playersData struct {
	All      bool
	Rows     []store.PlayerRow
	Baseline *baselineView
	// Reports: how often each player was reported in the last 30 days.
	Reports map[string]store.ReportTally
}

func (s *Server) players(w http.ResponseWriter, r *http.Request, tenant string) {
	all := r.URL.Query().Get("all") == "1"
	rows, err := s.st.ListPlayers(r.Context(), tenant, store.PlayerFilter{FlaggedOnly: !all, Limit: 200, Now: s.now()})
	if err != nil {
		s.fail(w, err)
		return
	}
	rows, base, err := s.reviewQueue(r.Context(), tenant, all, rows)
	if err != nil {
		s.fail(w, err)
		return
	}
	tally, err := s.st.TallyPlayerReports(r.Context(), tenant, s.now().Add(-reportWindow))
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, http.StatusOK, "players", page{Title: "Players", Nav: "players", Tenant: tenant, Data: playersData{all, rows, base, tally}})
}

type playerData struct {
	Row       store.PlayerRow
	Sessions  []store.SessionRow
	Evidence  []store.Evidence
	Oracle    *playerOracle
	Baseline  *baselineView
	Replays   []store.MatchReplay
	Behaviour *behaviourView
	Reports   *playerReports
}

func (s *Server) player(w http.ResponseWriter, r *http.Request, tenant string) {
	ctx := r.Context()
	hash := r.PathValue("hash")
	sess, err := s.st.ListSessions(ctx, tenant, store.SessionFilter{PlayerHash: hash, Limit: 100})
	if err != nil {
		s.fail(w, err)
		return
	}
	evs, err := s.st.ListEvidence(ctx, tenant, store.EvidenceFilter{PlayerHash: hash, Limit: 200})
	if err != nil {
		s.fail(w, err)
		return
	}
	behaviour, err := s.behaviourFor(ctx, tenant, hash)
	if err != nil {
		s.fail(w, err)
		return
	}
	reported, err := s.reportsAbout(ctx, tenant, hash)
	if err != nil {
		s.fail(w, err)
		return
	}
	if len(sess) == 0 && len(evs) == 0 && behaviour == nil && reported == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	row := store.PlayerRow{PlayerHash: hash, Sessions: len(sess), MaxSeverity: -1}
	if len(sess) > 0 {
		row.TrustLevel, row.LastSeen = sess[0].TrustLevel, sess[0].CreatedAt
	}
	bots := 0
	for _, e := range evs {
		if e.Severity <= 0 {
			continue
		}
		row.EvidenceCount++
		if e.Bot {
			bots++
		} else {
			row.Risk += store.RiskWeight[min(e.Severity, len(store.RiskWeight)-1)] * e.Score
		}
		row.MaxSeverity = max(row.MaxSeverity, e.Severity)
		if e.Integrity {
			row.Integrity++
		}
	}
	row.Bot = len(sess) == 0 && bots > 0 && bots == row.EvidenceCount
	po, err := s.playerOracleFor(ctx, tenant, hash)
	if err != nil {
		s.fail(w, err)
		return
	}
	base, err := s.playerBaselineFor(ctx, tenant, hash)
	if err != nil {
		s.fail(w, err)
		return
	}
	replays, err := s.replayLinks(ctx, tenant, store.ReplayFilter{PlayerHash: hash})
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, http.StatusOK, "player", page{Title: "Player " + short(hash), Nav: "players", Tenant: tenant, Data: playerData{row, sess, evs, po, base, replays, behaviour, reported}})
}

func (s *Server) evidence(w http.ResponseWriter, r *http.Request, tenant string) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	e, err := s.st.GetEvidence(r.Context(), tenant, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, http.StatusOK, "evidence", page{Title: "Evidence #" + strconv.FormatInt(id, 10), Nav: "players", Tenant: tenant, Data: e})
}

var trustNames = [...]string{"Software", "TPM key", "Attested", "Ranked boot"}

func trustName(l uint32) string {
	if int(l) < len(trustNames) {
		return trustNames[l]
	}
	return "Unknown"
}

func trustDesc(l uint32) string {
	switch l {
	case protocol.TrustSoftware:
		return "software device key, no TPM"
	case protocol.TrustTPMKey:
		return "TPM key claimed; attestation missing, failed or not renewed"
	case protocol.TrustAttested:
		return "TPM-resident key, AK bound to EK, quote verified; says nothing about the game process"
	case protocol.TrustRankedBoot:
		return "attested, and the PC booted to the ranked policy; says nothing about what runs since"
	}
	return ""
}

var sevNames = [...]string{"info", "low", "medium", "high", "critical"}

func sevName(s int) string {
	if s >= 0 && s < len(sevNames) {
		return sevNames[s]
	}
	return "none"
}

func tier(risk float64) string {
	switch {
	case risk >= 8:
		return "review"
	case risk >= store.FlaggedRisk:
		return "watch"
	}
	return "clear"
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12] + "…"
	}
	return s
}

func pct(f float64) string { return strconv.FormatFloat(f*100, 'f', 2, 64) + "%" }

func ago(now, t time.Time) string {
	if t.IsZero() || t.Unix() <= 0 {
		return "never"
	}
	d := now.Sub(t)
	switch {
	case d < 0:
		return "just now"
	case d < time.Minute:
		return strconv.Itoa(int(d.Seconds())) + "s ago"
	case d < time.Hour:
		return strconv.Itoa(int(d.Minutes())) + "m ago"
	case d < 48*time.Hour:
		return strconv.Itoa(int(d.Hours())) + "h ago"
	}
	return strconv.Itoa(int(d.Hours()/24)) + "d ago"
}

var flagNames = []struct {
	bit  uint64
	name string
}{
	{protocol.FlagTPMDeviceKey, "TPM device key"}, {protocol.FlagDeviceKeyCertified, "key certified"}, {protocol.FlagAKBoundToEK, "AK bound to EK"},
	{protocol.FlagQuoteVerified, "quote verified"}, {protocol.FlagSecureBoot, "Secure Boot"}, {protocol.FlagHVCI, "HVCI"},
	{protocol.FlagTestSigningOff, "test signing off"}, {protocol.FlagKernelDebugOff, "kernel debug off"}, {protocol.FlagBootDebugOff, "boot debug off"},
	{protocol.FlagCodeIntegrity, "code integrity"}, {protocol.FlagEKCertMatches, "EK cert matches"}, {protocol.FlagEKChainVerified, "EK chain verified"},
	{protocol.FlagAttestationExpired, "attestation expired"}, {protocol.FlagDMAProtection, "DMA Protection"},
}

func attestFlags(f uint64) []string {
	var out []string
	for _, n := range flagNames {
		if f&n.bit != 0 {
			out = append(out, n.name)
		}
	}
	return out
}

// mitigations names carthago-harden's applied/failed bits.
func mitigations(bits uint64) []string {
	names := []string{"no remote images", "no low-label images", "System32 images first", "extension points disabled"}
	var out []string
	for i, n := range names {
		if bits&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	return out
}

func prettyJSON(s string) string {
	if s == "" {
		return ""
	}
	var v any
	if json.Unmarshal([]byte(s), &v) != nil {
		return s
	}
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}

type barSeg struct {
	Level   int
	Name    string
	Count   int
	X, W    float64
	Percent string
}

// trustBar lays the trust-level distribution out as SVG rectangles (percent widths), which
// renders under the CSP without inline styles.
func trustBar(levels [4]int) []barSeg {
	total := 0
	for _, n := range levels {
		total += n
	}
	var out []barSeg
	x := 0.0
	for lvl, n := range levels {
		w := 0.0
		if total > 0 {
			w = 100 * float64(n) / float64(total)
		}
		out = append(out, barSeg{Level: lvl, Name: trustNames[lvl], Count: n, X: x, W: w, Percent: strconv.FormatFloat(math.Round(w), 'f', 0, 64) + "%"})
		x += w
	}
	return out
}

package dashboard

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"carthago/backend/internal/analyzer"
	"carthago/backend/internal/bans"
	"carthago/backend/internal/store"
)

// banCard is the "Ban" card of a session page.
type banCard struct {
	CSRF      string
	SessionID string
	// CanBan: the viewer holds the reviewer role.
	CanBan bool
	// Standing is the ban that stands for this session's account or device key, nil for
	// none. Pending: it does not refuse the player yet.
	Standing *store.Ban
	Pending  bool
	// Shadow: the pending ban is an entry of the shadow pool.
	Shadow bool
	Saved  bool
	Types  []string
	// Evidence is the tier the player's evidence on record reaches now, with how many
	// observations from how many independent mechanisms it rests on.
	Evidence   string
	Counted    int
	Mechanisms int
	// Strong: that evidence carries a ban without an end. CanOverride: the viewer is an
	// admin and may ban without an end regardless, with a written reason.
	Strong      bool
	CanOverride bool
	// Refused says why the last ban was not made, empty when it was.
	Refused string
	// Unconfirmed: the ban that stands is the gateway's own and no reviewer has
	// confirmed it yet.
	Unconfirmed bool
}

// banDurations are what a reviewer can choose for how long a ban lasts.
var banDurations = map[string]time.Duration{"1d": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour, "90d": 90 * 24 * time.Hour}

// banLength reads the form's choice of how long a ban lasts. permanent: no end.
func banLength(r *http.Request) (d time.Duration, permanent, ok bool) {
	v := r.PostFormValue("duration")
	switch {
	case v == "":
		return bans.DefaultDuration, false, true
	case v == "permanent":
		return 0, true, true
	}
	d, ok = banDurations[v]
	return d, false, ok
}

func (s *Server) banCardFor(r *http.Request, tenant string, sess *store.Session) (banCard, error) {
	q := r.URL.Query()
	c := banCard{CSRF: s.csrfToken(r), SessionID: sess.SessionID, Saved: q.Get("banned") == "1", Types: labelCheatTypes}
	switch q.Get("refused") {
	case "evidence":
		c.Refused = "Not banned: a ban without an end needs strong evidence on record for the player. Choose a ban with an end, or ask an admin to override with a reason."
	case "override":
		c.Refused = "Not banned: an override needs the admin role and a written reason."
	}
	if v, ok := s.CurrentViewer(r); ok {
		c.CanBan, c.CanOverride = v.Reviewer(), v.Admin()
	}
	a, err := s.bans.Assess(r.Context(), tenant, sess.PlayerHash, s.now())
	if err != nil {
		return c, err
	}
	c.Evidence, c.Counted, c.Mechanisms, c.Strong = evidenceWord(a.Tier), len(a.Counted), len(a.Mechanisms), a.Tier >= analyzer.TierStrong
	b, err := s.st.StandingBan(r.Context(), tenant, sess.PlayerHash, sess.DeviceID, s.now())
	if errors.Is(err, store.ErrNotFound) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	c.Standing, c.Pending, c.Shadow = b, b.Pending(s.now()), b.InPool(s.now())
	c.Unconfirmed = b.Automatic() && b.ConfirmedBy == ""
	return c, nil
}

// request reads who bans, for how long and with what override from a ban form.
func (s *Server) banRequest(w http.ResponseWriter, r *http.Request, v Viewer) (bans.Request, bool) {
	d, permanent, ok := banLength(r)
	if !ok {
		http.Error(w, "unknown duration", http.StatusBadRequest)
		return bans.Request{}, false
	}
	req := bans.Request{By: bannedBy(v), Admin: v.Admin(), Reason: cleanText(r.PostFormValue("reason"), 280), Duration: d, Permanent: permanent}
	if v.Admin() {
		req.Override = cleanText(r.PostFormValue("override"), 280)
	}
	return req, true
}

// auditOverride records, as an entry of its own, that an admin banned without an end on
// evidence that does not carry it.
func (s *Server) auditOverride(r *http.Request, b *store.Ban) {
	if b.OverrideReason != "" {
		s.Audit(r, "ban.override", "ban "+b.Ref, "a ban without an end on evidence that is "+evidenceWord(analyzer.Tier(b.Tier))+"; player "+b.PlayerHash+"; reason: "+b.OverrideReason)
	}
}

// evidenceWord names what a player's evidence amounts to for a ban: its tier from strong
// up, and "below strong" for everything that cannot carry one.
func evidenceWord(t analyzer.Tier) string {
	if t < analyzer.TierStrong {
		return "below strong"
	}
	return t.String()
}

func banEnds(b *store.Ban) string {
	if !b.Temporary() {
		return "no end"
	}
	return "ends " + b.ExpiresAt.UTC().Format(time.RFC3339)
}

// bannedBy is the name a ban or a lift is recorded under.
func bannedBy(v Viewer) string {
	if v.Demo || v.Name == "" {
		return "demo login"
	}
	return v.Name
}

// banSession bans the account and the device key of one session.
func (s *Server) banSession(w http.ResponseWriter, r *http.Request, v Viewer) {
	ctx := r.Context()
	id := r.PathValue("id")
	sess, err := s.st.GetSession(ctx, id)
	if err == nil && sess.TenantID != v.Tenant {
		err = store.ErrNotFound
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	category := r.PostFormValue("category")
	ok := category == ""
	for _, t := range labelCheatTypes {
		ok = ok || t == category
	}
	if !ok {
		http.Error(w, "unknown category", http.StatusBadRequest)
		return
	}
	req, ok := s.banRequest(w, r, v)
	if !ok {
		return
	}
	req.Session, req.Rule = *sess, category
	b, created, err := s.bans.Ban(ctx, req)
	if errors.Is(err, bans.ErrNeedsEvidence) {
		http.Redirect(w, r, "/sessions/"+url.PathEscape(id)+"?refused=evidence#ban", http.StatusSeeOther)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	detail := fmt.Sprintf("ban %s; player %s; device key %s; %s; evidence %s", b.Ref, b.PlayerHash, orNone(b.DeviceID), banEnds(b), evidenceWord(analyzer.Tier(b.Tier)))
	if b.Rule != "" {
		detail += "; category " + b.Rule
	}
	if b.Reason != "" {
		detail += "; reason: " + b.Reason
	}
	switch {
	case created:
		s.Audit(r, "ban.add", "session "+id, detail)
		s.auditOverride(r, b)
		s.log.Info("dashboard ban", "tenant", v.Tenant, "session", id, "ref", b.Ref, "by", v.Name, "remote", s.clientAddr(r))
	case b.ConfirmedBy == req.By:
		// The gateway's own ban stood already: this confirmed it and set its end.
		s.Audit(r, "ban.confirm", "ban "+b.Ref, detail)
		s.auditOverride(r, b)
	}
	http.Redirect(w, r, "/sessions/"+url.PathEscape(id)+"?banned=1#ban", http.StatusSeeOther)
}

// confirmBan records a reviewer's confirmation of a ban the gateway made by itself, and
// with a duration or "no end" changes when it ends.
func (s *Server) confirmBan(w http.ResponseWriter, r *http.Request, v Viewer) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	req, ok := s.banRequest(w, r, v)
	if !ok {
		return
	}
	if r.PostFormValue("duration") == "" {
		req.Duration = 0 // the ban keeps the end it has
	}
	b, err := s.bans.Confirm(r.Context(), v.Tenant, id, req)
	if errors.Is(err, bans.ErrNeedsEvidence) {
		http.Redirect(w, r, "/bans?refused=evidence", http.StatusSeeOther)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Audit(r, "ban.confirm", "ban "+b.Ref, "player "+b.PlayerHash+"; "+banEnds(b))
	s.auditOverride(r, b)
	http.Redirect(w, r, "/bans?confirmed=1", http.StatusSeeOther)
}

// approveBanProposal makes the ban a proposal of the review policy asks for, as the
// reviewer's own ban.
func (s *Server) approveBanProposal(w http.ResponseWriter, r *http.Request, v Viewer) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	req, ok := s.banRequest(w, r, v)
	if !ok {
		return
	}
	b, p, err := s.bans.Approve(r.Context(), v.Tenant, id, req)
	if errors.Is(err, bans.ErrNeedsEvidence) {
		http.Redirect(w, r, "/bans?refused=evidence", http.StatusSeeOther)
		return
	}
	if err != nil && b == nil {
		s.fail(w, err)
		return
	}
	s.Audit(r, "ban.approve", fmt.Sprintf("proposal %d", p.ID), fmt.Sprintf("ban %s; player %s; device key %s; %s; evidence %s", b.Ref, b.PlayerHash, orNone(b.DeviceID), banEnds(b), evidenceWord(analyzer.Tier(b.Tier))))
	s.auditOverride(r, b)
	http.Redirect(w, r, "/bans?approved=1", http.StatusSeeOther)
}

// rejectBanProposal closes a proposal without a ban; the reviewer has to say why.
func (s *Server) rejectBanProposal(w http.ResponseWriter, r *http.Request, v Viewer) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	p, err := s.bans.Reject(r.Context(), v.Tenant, id, bannedBy(v), cleanText(r.PostFormValue("note"), 280))
	if errors.Is(err, bans.ErrNoteRequired) {
		http.Error(w, "say why the proposal is rejected", http.StatusBadRequest)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Audit(r, "ban.reject", fmt.Sprintf("proposal %d", p.ID), "player "+p.PlayerHash+"; note: "+p.Note)
	http.Redirect(w, r, "/bans?rejected=1", http.StatusSeeOther)
}

// decideAppeal upholds a ban or overturns it, which lifts it.
func (s *Server) decideAppeal(w http.ResponseWriter, r *http.Request, v Viewer) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	decision := r.PostFormValue("decision")
	if decision != "uphold" && decision != "overturn" {
		http.Error(w, "the decision is uphold or overturn", http.StatusBadRequest)
		return
	}
	a, b, err := s.bans.DecideAppeal(r.Context(), v.Tenant, id, bannedBy(v), v.Admin(), decision == "overturn", cleanText(r.PostFormValue("note"), 280))
	switch {
	case errors.Is(err, bans.ErrNoteRequired):
		http.Error(w, "say why the appeal is decided this way", http.StatusBadRequest)
		return
	case errors.Is(err, bans.ErrSameReviewer):
		http.Error(w, "an appeal is decided by somebody other than the person who made or confirmed the ban, or by an admin", http.StatusForbidden)
		return
	case err != nil && a == nil:
		s.fail(w, err)
		return
	}
	detail := "player " + a.PlayerHash + "; " + a.State + "; note: " + a.Note
	if b != nil && (b.BannedBy == a.DecidedBy || b.ConfirmedBy == a.DecidedBy) {
		detail += "; decided by the admin who made or confirmed the ban"
	}
	s.Audit(r, "appeal.decide", "ban "+a.BanRef, detail)
	if decision == "overturn" {
		s.Audit(r, "ban.lift", "ban "+a.BanRef, fmt.Sprintf("player %s; note: appeal %d overturned the ban: %s", a.PlayerHash, a.ID, a.Note))
	}
	http.Redirect(w, r, "/bans?appeal=1#appeals", http.StatusSeeOther)
}

// alsoBans names the bans that went with another one: those of the accounts that were in
// the shadow pool through its device key.
func alsoBans(with []store.Ban) string {
	out := ""
	for _, m := range with {
		out += fmt.Sprintf("; with it %s of player %s", m.Ref, m.PlayerHash)
	}
	return out
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

type banRow struct {
	store.Ban
	// State is "active", "pending", "shadow" (in the shadow pool), "expired" or "lifted".
	State string
	// Evidence is the tier the ban was made on, in words.
	Evidence string
	// Unconfirmed: the gateway's own ban, standing, that no reviewer has confirmed.
	Unconfirmed bool
}

type bansData struct {
	Rows                                     []banRow
	Active, Pending, Shadow, Lifted, Expired int
	// Policy is the gateway's ban policy in words; PolicyMode off, review or enforce.
	Policy, PolicyMode string
	Proposals          []store.BanProposal
	Appeals            []store.BanAppeal
	// Notice is what the last action did, Refused why it was not done.
	Notice, Refused string
	IsAdmin         bool
	DelayMinutes    int
	// ShadowPeriod is the studio's shadow period in words, empty when it is off.
	ShadowPeriod string
	// CanAct: the viewer may lift. CanSet: the viewer may change the delay.
	CanAct, CanSet bool
	Lifted1, Saved bool
}

func (s *Server) bansPage(w http.ResponseWriter, r *http.Request, tenant string) {
	ctx := r.Context()
	list, err := s.st.ListBans(ctx, tenant, 500)
	if err != nil {
		s.fail(w, err)
		return
	}
	delay, err := s.st.BanDelay(ctx, tenant)
	if err != nil {
		s.fail(w, err)
		return
	}
	period, err := s.st.ShadowPeriod(ctx, tenant)
	if err != nil {
		s.fail(w, err)
		return
	}
	q := r.URL.Query()
	policy := s.bans.Policy()
	d := bansData{DelayMinutes: int(delay / time.Minute), Lifted1: q.Get("lifted") == "1", Saved: q.Get("saved") == "1", Policy: policy.String(), PolicyMode: policy.Mode.String()}
	switch {
	case q.Get("confirmed") == "1":
		d.Notice = "Ban confirmed"
	case q.Get("approved") == "1":
		d.Notice = "Proposal approved: the player is banned"
	case q.Get("rejected") == "1":
		d.Notice = "Proposal rejected"
	case q.Get("appeal") == "1":
		d.Notice = "Appeal decided"
	case q.Get("refused") == "evidence":
		d.Refused = "Not done: a ban without an end needs strong evidence on record for the player, or an admin's override with a reason."
	case q.Get("refused") == "note":
		d.Refused = "Not done: lifting a ban needs a note that says why."
	}
	if period > 0 {
		d.ShadowPeriod = periodText(period)
	}
	if v, ok := s.CurrentViewer(r); ok {
		d.CanAct, d.CanSet, d.IsAdmin = v.Reviewer(), v.Admin(), v.Admin()
	}
	if d.Proposals, err = s.st.ListBanProposals(ctx, tenant, store.ProposalOpen, 200); err != nil {
		s.fail(w, err)
		return
	}
	if d.Appeals, err = s.st.ListBanAppeals(ctx, tenant, "", 0, 100); err != nil {
		s.fail(w, err)
		return
	}
	now := s.now()
	for _, b := range list {
		row := banRow{Ban: b, State: "active", Evidence: evidenceWord(analyzer.Tier(b.Tier))}
		row.Unconfirmed = b.Automatic() && b.ConfirmedBy == "" && !b.Lifted() && !b.Expired(now)
		switch {
		case b.Lifted():
			row.State = "lifted"
			d.Lifted++
		case b.Expired(now):
			row.State = "expired"
			d.Expired++
		case b.InPool(now):
			row.State = "shadow"
			d.Shadow++
		case b.Pending(now):
			row.State = "pending"
			d.Pending++
		default:
			d.Active++
		}
		d.Rows = append(d.Rows, row)
	}
	s.render(w, http.StatusOK, "bans", page{Title: "Bans", Nav: "bans", Tenant: tenant, Data: d})
}

func (s *Server) liftBan(w http.ResponseWriter, r *http.Request, v Viewer) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	// A reversal says why: the note is kept with the ban and in the audit log.
	note := cleanText(r.PostFormValue("note"), 280)
	if note == "" {
		http.Redirect(w, r, "/bans?refused=note", http.StatusSeeOther)
		return
	}
	b, with, err := s.bans.Lift(r.Context(), v.Tenant, id, bannedBy(v), note)
	if err != nil && b == nil {
		s.fail(w, err)
		return
	}
	detail := "player " + b.PlayerHash + alsoBans(with)
	if note != "" {
		detail += "; note: " + note
	}
	if err != nil {
		// The ban is lifted; one that follows it could not be.
		detail += "; failed part-way: " + err.Error()
	}
	s.Audit(r, "ban.lift", "ban "+b.Ref, detail)
	s.log.Info("dashboard ban lifted", "tenant", v.Tenant, "ref", b.Ref, "by", v.Name, "remote", s.clientAddr(r))
	http.Redirect(w, r, "/bans?lifted=1", http.StatusSeeOther)
}

// setBanDelay changes how long the studio's automatic bans wait before they take effect.
func (s *Server) setBanDelay(w http.ResponseWriter, r *http.Request, v Viewer) {
	min, err := strconv.Atoi(r.PostFormValue("minutes"))
	if err != nil || min < 0 || time.Duration(min)*time.Minute > store.MaxBanDelay {
		http.Error(w, fmt.Sprintf("the delay is a number of minutes from 0 to %d", int(store.MaxBanDelay/time.Minute)), http.StatusBadRequest)
		return
	}
	if err := s.st.SetBanDelay(r.Context(), v.Tenant, time.Duration(min)*time.Minute); err != nil {
		s.fail(w, err)
		return
	}
	s.Audit(r, "ban.delay", "automatic bans", fmt.Sprintf("delay set to %d minutes", min))
	http.Redirect(w, r, "/bans?saved=1", http.StatusSeeOther)
}

package dashboard

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"carthago/backend/internal/store"
)

// Audit records that the signed-in viewer did something: action is a short dotted name
// ("user.role"), target what it was done to, detail the rest in plain words. Who, when and
// from which address are filled in. Every handler that changes something calls it; one that
// does not still leaves a generic "request.post" entry behind (see serve).
func (s *Server) Audit(r *http.Request, action, target, detail string) {
	st := stateOf(r)
	if st == nil {
		s.log.Error("dashboard audit without a signed-in viewer", "action", action)
		return
	}
	st.audited = true
	s.auditAs(r, st.viewer.Tenant, st.viewer.UserID, st.viewer.Name, action, target, detail)
}

// auditAs writes an entry for an actor who is not (or not yet) the request's viewer: a
// sign-in, a failed attempt, an accepted invite.
func (s *Server) auditAs(r *http.Request, tenant string, actorID int64, actor, action, target, detail string) {
	e := &store.AuditEntry{TenantID: tenant, At: s.now(), ActorID: actorID, Actor: actor, IP: s.clientAddr(r),
		Action: action, Target: cleanLine(target, 200), Detail: cleanLine(detail, 300)}
	if err := s.au.AppendAudit(r.Context(), e); err != nil {
		s.log.Error("dashboard audit log write failed", "action", action, "tenant", tenant, "actor", actor, "err", err)
		return
	}
	s.journalled(r.Context(), tenant)
}

const auditPageSize = 100

// auditTabs: which actions each tab of the audit page shows.
var auditTabs = map[string][]string{
	"signins": {"login.", "logout", "session."},
	"changes": {"user.", "invite.", "password.", "totp.", "recovery.", "passkey.", "tenant.", "label.", "ban.", "shadow.", "appeal.", "cheat.", "cheats.", "economy.", "toxicity.",
		"community.", "map.", "drivers.", "sdk.", "report.", "audit.", "request.", "access."},
}

type auditData struct {
	Show    string
	Entries []store.AuditEntry
	// Older is the id to page back from; 0 on the last page.
	Older int64
	// Checked is set after "check the log", and Report is what the check found.
	Checked bool
	Report  AuditReport
	// Journal: a copy of the log is kept outside the database. Retention says how long
	// entries stay in the database, in words; empty when they all stay.
	Journal   bool
	Retention string
}

func (s *Server) auditPage(w http.ResponseWriter, r *http.Request, v Viewer) {
	q := r.URL.Query()
	d := auditData{Show: q.Get("show"), Journal: s.journal != nil}
	if s.retention > 0 {
		d.Retention = spanText(s.retention)
	}
	if _, ok := auditTabs[d.Show]; !ok {
		d.Show = ""
	}
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	rows, err := s.au.ListAudit(r.Context(), v.Tenant, store.AuditFilter{BeforeID: max(before, 0), ActionPrefixes: auditTabs[d.Show], Limit: auditPageSize + 1})
	if err != nil {
		s.fail(w, err)
		return
	}
	if len(rows) > auditPageSize {
		rows = rows[:auditPageSize]
		d.Older = rows[len(rows)-1].ID
	}
	d.Entries = rows
	if q.Get("check") == "1" {
		d.Checked = true
		if d.Report, err = checkAuditLog(r.Context(), s.au, s.journal, s.sealing, true, v.Tenant, s.now()); err != nil {
			s.fail(w, err)
			return
		}
	}
	s.render(w, http.StatusOK, "audit", page{Title: "Audit log", Nav: "audit", Tenant: v.Tenant, Data: d})
}

// auditExport sends the studio's whole audit log as a file: one JSON line per entry, as
// in the journal, and a last line that says what the file holds, sealed with the
// dashboard key. "carthago-gateway dashboard-audit verify-export" checks such a file.
func (s *Server) auditExport(w http.ResponseWriter, r *http.Request, v Viewer) {
	ctx, now := r.Context(), s.now()
	s.Audit(r, "audit.export", "audit log", "audit log downloaded as a file")
	rep, err := s.au.VerifyAudit(ctx, v.Tenant)
	if err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", `attachment; filename="`+exportName(v.Tenant, now)+`"`)
	w.Header().Set("Cache-Control", "no-store")
	out := bufio.NewWriter(w)
	defer out.Flush()
	enc := json.NewEncoder(out)
	var t exportTrailer
	x := &t.Export
	x.Tenant, x.AtMS, x.Time = v.Tenant, now.UnixMilli(), now.UTC().Format("2006-01-02T15:04:05Z")
	x.FloorID, x.FloorHash = rep.Floor.ThroughID, rep.Floor.Hash
	for after := int64(0); ; {
		rows, err := s.au.AuditAfter(ctx, v.Tenant, after, journalBatch)
		if err != nil {
			// The file is cut short and has no last line, which the check reports.
			s.log.Error("dashboard audit export", "err", err)
			return
		}
		for i := range rows {
			if x.Entries == 0 {
				x.FirstID = rows[i].ID
			}
			x.Entries, x.LastID, x.LastHash = x.Entries+1, rows[i].ID, rows[i].Hash
			if err := enc.Encode(lineOf(&rows[i])); err != nil {
				return
			}
		}
		if len(rows) < journalBatch {
			break
		}
		after = rows[len(rows)-1].ID
	}
	if s.seal != nil {
		x.Seal = s.seal(exportSealInput(x.Tenant, x.Entries, x.FirstID, x.LastID, x.LastHash, x.AtMS))
	}
	_ = enc.Encode(t)
}

// CheckAuditExport reads a file made by the audit page's export and checks that it is
// whole and unchanged: every entry fits the one before it and carries the seal, and the
// last line, itself sealed, names what the file holds. It returns how many entries the
// file has.
func CheckAuditExport(in io.Reader, seal func(string) string) (int, error) {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	var (
		n             int
		first, last   int64
		prev          string
		sealed, ended bool
		tenant        string
	)
	for line := 1; sc.Scan(); line++ {
		if ended {
			return n, fmt.Errorf("line %d: the file goes on after its last line", line)
		}
		var raw struct {
			journalLine
			Export json.RawMessage `json:"export"`
		}
		if err := json.Unmarshal(sc.Bytes(), &raw); err != nil {
			return n, fmt.Errorf("line %d: %w", line, err)
		}
		if raw.Export != nil {
			var t exportTrailer
			if err := json.Unmarshal(sc.Bytes(), &t); err != nil {
				return n, fmt.Errorf("line %d: %w", line, err)
			}
			x := t.Export
			switch {
			case x.Entries != n || x.FirstID != first || x.LastID != last || x.LastHash != prev || n > 0 && x.Tenant != tenant:
				return n, errors.New("the last line does not match the entries: lines were added or removed")
			case seal != nil && x.Seal != seal(exportSealInput(x.Tenant, x.Entries, x.FirstID, x.LastID, x.LastHash, x.AtMS)):
				return n, errors.New("the last line does not carry this gateway's seal")
			}
			ended = true
			continue
		}
		e := raw.journalLine.entry()
		switch {
		case n == 0:
			first, tenant = e.ID, e.TenantID
			if !e.Fits(e.PrevHash) {
				return n, fmt.Errorf("entry #%d was changed", e.ID)
			}
		case e.TenantID != tenant || e.ID <= last || !e.Fits(prev):
			return n, fmt.Errorf("entry #%d does not fit the entry before it", e.ID)
		}
		if seal != nil {
			if e.Seal == "" && sealed || e.Seal != "" && e.Seal != seal(e.Hash) {
				return n, fmt.Errorf("entry #%d does not carry this gateway's seal", e.ID)
			}
			sealed = sealed || e.Seal != ""
		}
		n, last, prev = n+1, e.ID, e.Hash
	}
	if err := sc.Err(); err != nil {
		return n, err
	}
	if !ended {
		return n, errors.New("the file has no last line: it was cut short")
	}
	return n, nil
}

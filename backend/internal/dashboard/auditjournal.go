package dashboard

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"carthago/backend/internal/store"
)

// The audit journal is a second copy of the audit log, outside the database: one JSON
// line per entry, appended to a file per month (audit-2026-11.jsonl). The database
// protects its log with triggers and a hash chain, but whoever can write to the database
// file can drop the triggers and recompute the chain. Three things stand against that:
//
//   - every entry carries a seal made with the dashboard key, which is not in the
//     database (store.AuthStore.SetAuditSeal), so a rewritten entry no longer checks out;
//   - the journal holds what the log said when each entry was written, so entries removed
//     from the end of the database, or the whole database swapped for an older copy, show
//     up as entries the journal has and the database lacks;
//   - the journal is plain files, easy to ship to another machine or a log collector,
//     where the gateway's operator cannot change them either.
//
// The gateway only ever appends to the journal. Removing old files is the operator's
// decision and is done by hand.

const (
	journalBatch = 500
	// pruneEvery is how often retention looks at a tenant's log.
	pruneEvery = time.Hour
	// journalActor writes the entries the gateway makes about the log itself.
	journalActor = "gateway"
)

// journalLine is one entry as it is written to the journal and to an export.
type journalLine struct {
	ID      int64  `json:"id"`
	Tenant  string `json:"tenant"`
	AtMS    int64  `json:"at_ms"`
	Time    string `json:"time"`
	ActorID int64  `json:"actor_id"`
	Actor   string `json:"actor"`
	IP      string `json:"ip"`
	Action  string `json:"action"`
	Target  string `json:"target"`
	Detail  string `json:"detail"`
	Prev    string `json:"prev"`
	Hash    string `json:"hash"`
	Seal    string `json:"seal"`
}

func lineOf(e *store.AuditEntry) journalLine {
	return journalLine{ID: e.ID, Tenant: e.TenantID, AtMS: e.At.UnixMilli(), Time: e.At.UTC().Format(time.RFC3339), ActorID: e.ActorID, Actor: e.Actor,
		IP: e.IP, Action: e.Action, Target: e.Target, Detail: e.Detail, Prev: e.PrevHash, Hash: e.Hash, Seal: e.Seal}
}

func (l *journalLine) entry() *store.AuditEntry {
	return &store.AuditEntry{ID: l.ID, TenantID: l.Tenant, At: time.UnixMilli(l.AtMS), ActorID: l.ActorID, Actor: l.Actor, IP: l.IP,
		Action: l.Action, Target: l.Target, Detail: l.Detail, PrevHash: l.Prev, Hash: l.Hash, Seal: l.Seal}
}

// journalTail is the last entry of a tenant the journal holds.
type journalTail struct {
	ID     int64
	Hash   string
	Sealed bool
}

type auditJournal struct {
	dir  string
	seal func(string) string

	mu     sync.Mutex
	loaded bool
	tails  map[string]journalTail
	pruned map[string]time.Time
}

func newAuditJournal(dir string, seal func(string) string) *auditJournal {
	return &auditJournal{dir: dir, seal: seal, tails: map[string]journalTail{}, pruned: map[string]time.Time{}}
}

// files lists the journal files, oldest first.
func (j *auditJournal) files() ([]string, error) {
	names, err := filepath.Glob(filepath.Join(j.dir, "audit-*.jsonl"))
	sort.Strings(names)
	return names, err
}

// scan calls fn for every line of the journal, in the order they were written.
func (j *auditJournal) scan(fn func(l *journalLine) error) error {
	names, err := j.files()
	if err != nil {
		return err
	}
	for _, name := range names {
		f, err := os.Open(name) // #nosec G304 -- a file the glob found in the journal directory the operator configured
		if err != nil {
			return err
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for n := 1; sc.Scan(); n++ {
			if len(bytes.TrimSpace(sc.Bytes())) == 0 {
				continue
			}
			var l journalLine
			if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
				f.Close() // #nosec G104 -- opened for reading; already returning the error that matters
				return fmt.Errorf("%s line %d: %w", filepath.Base(name), n, err)
			}
			if err := fn(&l); err != nil {
				f.Close() // #nosec G104 -- opened for reading; already returning the error that matters
				return err
			}
		}
		err = sc.Err()
		f.Close() // #nosec G104 -- opened for reading: closing it cannot lose data
		if err != nil {
			return fmt.Errorf("%s: %w", filepath.Base(name), err)
		}
	}
	return nil
}

// load reads where the journal stands for every tenant. Called with mu held.
func (j *auditJournal) load() error {
	if j.loaded {
		return nil
	}
	tails := map[string]journalTail{}
	if err := j.scan(func(l *journalLine) error {
		if t := tails[l.Tenant]; l.ID > t.ID {
			tails[l.Tenant] = journalTail{ID: l.ID, Hash: l.Hash, Sealed: t.Sealed || l.Seal != ""}
		}
		return nil
	}); err != nil {
		return err
	}
	j.tails, j.loaded = tails, true
	return nil
}

// errJournalRefused: an entry in the database does not check out, so it was not copied.
var errJournalRefused = errors.New("audit journal: a database entry does not check out and was not copied")

// sync copies the tenant's entries the journal does not have yet. Only entries that fit
// the chain and carry this gateway's seal go in (entries from before sealing are taken
// until the first sealed one), so the journal never vouches for something written to the
// database from outside.
func (j *auditJournal) sync(ctx context.Context, au store.AuthStore, tenant string, now time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.syncLocked(ctx, au, tenant, now)
}

func (j *auditJournal) syncLocked(ctx context.Context, au store.AuthStore, tenant string, now time.Time) error {
	if err := j.load(); err != nil {
		return err
	}
	for {
		tail := j.tails[tenant]
		rows, err := au.AuditAfter(ctx, tenant, tail.ID, journalBatch)
		if err != nil || len(rows) == 0 {
			return err
		}
		var buf bytes.Buffer
		var refused error
		for i := range rows {
			e := &rows[i]
			sealed := e.Seal != ""
			// The first entry copied has nothing before it in the journal to fit.
			ok := e.Fits(tail.Hash) || tail.ID == 0 && e.Fits(e.PrevHash)
			if j.seal != nil {
				ok = ok && (sealed && e.Seal == j.seal(e.Hash) || !sealed && !tail.Sealed)
			}
			if !ok {
				refused = fmt.Errorf("%w: entry #%d of %s", errJournalRefused, e.ID, tenant)
				break
			}
			b, err := json.Marshal(lineOf(e))
			if err != nil {
				return err
			}
			buf.Write(b)
			buf.WriteByte('\n')
			tail = journalTail{ID: e.ID, Hash: e.Hash, Sealed: tail.Sealed || sealed}
		}
		if buf.Len() > 0 {
			if err := j.append(buf.Bytes(), now); err != nil {
				return err
			}
			j.tails[tenant] = tail
		}
		if refused != nil || len(rows) < journalBatch {
			return refused
		}
	}
}

func (j *auditJournal) append(b []byte, now time.Time) error {
	if err := os.MkdirAll(j.dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(j.dir, "audit-"+now.UTC().Format("2006-01")+".jsonl"), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close() // #nosec G104 -- already returning the write error; the caller keeps the entry as not copied
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close() // #nosec G104 -- already returning the sync error; the caller keeps the entry as not copied
		return err
	}
	return f.Close()
}

// What CheckAudit can find wrong, besides the store's own findings (store.AuditBroken*).
const (
	auditJournalBroken  = "journal"    // the journal's own lines do not hold together
	auditJournalDiffers = "differs"    // an entry differs from its copy in the journal
	auditJournalMissing = "missing"    // the journal has an entry the database lacks
	auditJournalBehind  = "uncopied"   // the database has an entry that could not be copied
	auditJournalNoRead  = "unreadable" // the journal could not be read
)

// AuditReport is the result of checking a tenant's audit log.
type AuditReport struct {
	store.AuditCheck
	// Journal: the log was also compared with the journal, which holds JournalEntries
	// entries of this tenant.
	Journal        bool
	JournalEntries int
	// Sealing: entries are sealed with the dashboard key, so the check covers the seals.
	Sealing bool
	// Uncopied: entries at the end of the log that are not in the journal yet (they are
	// copied by the running gateway at its next audit entry).
	Uncopied int
	// Note is the reason when the journal could not be read.
	Note string
}

// OK reports whether nothing was found wrong.
func (r AuditReport) OK() bool { return r.Problem == "" }

// Fault says what is wrong, in one or two sentences; empty when nothing is.
func (r AuditReport) Fault() string {
	id := "#" + strconv.FormatInt(r.BrokenID, 10)
	switch r.Problem {
	case "":
		return ""
	case store.AuditBrokenChain:
		return "Entry " + id + " does not fit the entry before it. The log was changed outside the dashboard"
	case store.AuditBrokenSeal:
		return "Entry " + id + " does not carry this gateway's seal. It was written or rewritten outside the gateway"
	case store.AuditBrokenFloor:
		return "The record of the entries retention moved out (up to " + id + ") does not carry this gateway's seal. Entries may have been removed outside the gateway"
	case auditJournalDiffers:
		return "Entry " + id + " differs from its copy in the audit journal. The database was changed outside the gateway"
	case auditJournalMissing:
		return "Entry " + id + " is in the audit journal but not in the database. Entries were removed from the database, or it was replaced by an older copy"
	case auditJournalBroken:
		return "The audit journal does not hold together at entry " + id + ". The journal files were changed"
	case auditJournalBehind:
		return "Entry " + id + " could not be copied to the audit journal"
	default:
		return "The audit journal could not be read: " + r.Note
	}
}

// Summary says what a clean check covered.
func (r AuditReport) Summary() string {
	s := plural(r.Entries, "entry", "entries") + " checked. Each one fits the one before it"
	if r.Sealing {
		s += " and carries this gateway's seal"
	}
	if r.Journal {
		s += ", and all match the journal kept outside the database"
	}
	s += ", so none was changed or removed"
	if r.Uncopied > 0 {
		s += ". The newest " + plural(r.Uncopied, "entry is", "entries are") + " not in the journal yet"
	}
	if r.Unsealed > 0 && r.Sealing {
		s += ". " + plural(r.Unsealed, "older entry was", "older entries were") + " written before entries were sealed"
	}
	if r.Floor.ThroughID > 0 {
		s += ". Entries up to #" + strconv.FormatInt(r.Floor.ThroughID, 10) + " were moved out by retention on " + r.Floor.PrunedAt.UTC().Format("2006-01-02") + " and are in the journal"
	}
	return s
}

// CheckAudit verifies a tenant's audit log: the chain, the seals, and, with a journal
// directory, that the database still says what the journal recorded. seal is the
// function entries were sealed with (store.AuditSealFromKey); nil when they are not.
// It only reads, so it can run beside a gateway that is writing the journal.
func CheckAudit(ctx context.Context, au store.AuthStore, seal func(string) string, journalDir, tenant string, now time.Time) (AuditReport, error) {
	var j *auditJournal
	if journalDir != "" {
		j = newAuditJournal(journalDir, seal)
	}
	return checkAuditLog(ctx, au, j, seal != nil, false, tenant, now)
}

// checkAuditLog does the check. copyFirst brings the journal up to date before comparing,
// which only the process that owns the journal may do.
func checkAuditLog(ctx context.Context, au store.AuthStore, j *auditJournal, sealing, copyFirst bool, tenant string, now time.Time) (AuditReport, error) {
	rep := AuditReport{Sealing: sealing, Journal: j != nil}
	var err error
	if rep.AuditCheck, err = au.VerifyAudit(ctx, tenant); err != nil || rep.Problem != "" || j == nil {
		return rep, err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if copyFirst {
		if err := j.syncLocked(ctx, au, tenant, now); err != nil {
			rep.Problem, rep.Note = auditJournalNoRead, err.Error()
			return rep, nil
		}
	}
	// The journal's own lines: each fits the one before it and is sealed.
	type brief struct {
		id         int64
		prev, hash string
	}
	var lines []brief
	bad := int64(0)
	sealedSeen := false
	if err := j.scan(func(l *journalLine) error {
		if l.Tenant != tenant {
			return nil
		}
		e := l.entry()
		ok := e.Fits(e.PrevHash)
		if j.seal != nil {
			ok = ok && (e.Seal != "" && e.Seal == j.seal(e.Hash) || e.Seal == "" && !sealedSeen)
		}
		sealedSeen = sealedSeen || e.Seal != ""
		if !ok && bad == 0 {
			bad = l.ID
		}
		lines = append(lines, brief{l.ID, l.Prev, l.Hash})
		return nil
	}); err != nil {
		rep.Problem, rep.Note = auditJournalNoRead, err.Error()
		return rep, nil
	}
	rep.JournalEntries = len(lines)
	sort.SliceStable(lines, func(a, b int) bool { return lines[a].id < lines[b].id })
	for i := 1; i < len(lines) && bad == 0; i++ {
		if lines[i].id == lines[i-1].id || lines[i].prev != lines[i-1].hash {
			bad = lines[i].id
		}
	}
	if bad != 0 {
		rep.Problem, rep.BrokenID = auditJournalBroken, bad
		return rep, nil
	}
	// The database against the journal.
	floor := rep.Floor.ThroughID
	want := map[int64]string{}
	last := int64(0)
	for _, l := range lines {
		last = l.id
		if l.id > floor {
			want[l.id] = l.hash
		} else if l.id == floor && l.hash != rep.Floor.Hash {
			rep.Problem, rep.BrokenID = store.AuditBrokenFloor, floor
			return rep, nil
		}
	}
	for after := floor; ; {
		rows, err := au.AuditAfter(ctx, tenant, after, journalBatch)
		if err != nil {
			return rep, err
		}
		for i := range rows {
			e := &rows[i]
			hash, ok := want[e.ID]
			switch {
			case ok && hash == e.Hash:
				delete(want, e.ID)
				continue
			case ok:
				rep.Problem = auditJournalDiffers
			case e.ID > last && !copyFirst:
				rep.Uncopied++
				continue
			case e.ID > last:
				rep.Problem = auditJournalBehind
			default:
				rep.Problem = auditJournalBroken
			}
			rep.BrokenID = e.ID
			return rep, nil
		}
		if len(rows) < journalBatch {
			break
		}
		after = rows[len(rows)-1].ID
	}
	for id := range want {
		if rep.BrokenID == 0 || id < rep.BrokenID {
			rep.Problem, rep.BrokenID = auditJournalMissing, id
		}
	}
	return rep, nil
}

// retain moves the tenant's entries older than keep out of the database, once they are
// in the journal. It looks at most once per pruneEvery and reports how many went.
func (j *auditJournal) retain(ctx context.Context, au store.AuthStore, tenant string, keep time.Duration, now time.Time) (int, int64, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if last, ok := j.pruned[tenant]; ok && now.Sub(last) < pruneEvery {
		return 0, 0, nil
	}
	j.pruned[tenant] = now
	return au.PruneAudit(ctx, tenant, now.Add(-keep), j.tails[tenant].ID, now)
}

// journalled runs after every audit entry: it copies what is new to the journal and lets
// retention run.
func (s *Server) journalled(ctx context.Context, tenant string) {
	j := s.journal
	if j == nil {
		return
	}
	now := s.now()
	if err := j.sync(ctx, s.au, tenant, now); err != nil {
		s.log.Error("dashboard audit journal", "tenant", tenant, "err", err)
		return
	}
	if s.retention <= 0 {
		return
	}
	n, through, err := j.retain(ctx, s.au, tenant, s.retention, now)
	if err != nil {
		s.log.Error("dashboard audit retention", "tenant", tenant, "err", err)
		return
	}
	if n == 0 {
		return
	}
	e := &store.AuditEntry{TenantID: tenant, At: now, Actor: journalActor, IP: "local", Action: "audit.prune", Target: "audit log",
		Detail: plural(n, "entry", "entries") + " up to #" + strconv.FormatInt(through, 10) + " older than " + spanText(s.retention) + " moved out of the database; they are in the audit journal"}
	if err := s.au.AppendAudit(ctx, e); err != nil {
		s.log.Error("dashboard audit log write failed", "action", e.Action, "tenant", tenant, "err", err)
		return
	}
	if err := j.sync(ctx, s.au, tenant, now); err != nil {
		s.log.Error("dashboard audit journal", "tenant", tenant, "err", err)
	}
}

// exportName is the file name of an export; only letters, digits, "-" and "_" of the
// tenant id go in.
func exportName(tenant string, now time.Time) string {
	safe := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, tenant)
	return "carthago-audit-" + safe + "-" + now.UTC().Format("20060102-150405") + ".jsonl"
}

// exportSealInput is what the last line of an export is sealed over.
func exportSealInput(tenant string, entries int, firstID, lastID int64, lastHash string, atMS int64) string {
	return strings.Join([]string{"audit-export", tenant, strconv.Itoa(entries), strconv.FormatInt(firstID, 10), strconv.FormatInt(lastID, 10), lastHash, strconv.FormatInt(atMS, 10)}, "\x00")
}

// exportTrailer is the last line of an export: what the file holds, sealed.
type exportTrailer struct {
	Export struct {
		Tenant   string `json:"tenant"`
		Entries  int    `json:"entries"`
		FirstID  int64  `json:"first_id"`
		LastID   int64  `json:"last_id"`
		LastHash string `json:"last_hash"`
		AtMS     int64  `json:"at_ms"`
		Time     string `json:"time"`
		// FloorID and FloorHash: entries up to FloorID were moved out by retention, and
		// the first entry here follows the one with FloorHash.
		FloorID   int64  `json:"floor_id,omitempty"`
		FloorHash string `json:"floor_hash,omitempty"`
		Seal      string `json:"seal,omitempty"`
	} `json:"export"`
}

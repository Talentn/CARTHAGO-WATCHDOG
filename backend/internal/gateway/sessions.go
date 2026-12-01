package gateway

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	pb "carthago/backend/gen/carthago/v1"
	"carthago/backend/internal/metrics"
	"carthago/backend/internal/store"
)

// ErrShuttingDown refuses a new session while the gateway is stopping.
var ErrShuttingDown = errors.New("gateway is shutting down")

// Manager owns live sessions and their heartbeat deadlines. A missed deadline marks the
// session kicked and pushes a Kick to every game server watching it (plan §5.3: the game
// server enforces, the client never decides its own fate).
type Manager struct {
	store store.Store
	log   *slog.Logger
	now   func() time.Time

	mu       sync.Mutex
	sessions map[string]*liveSession
	watchers map[string]map[*gsConn]struct{}
	// active counts the sessions in state active; stopped is set by Stop.
	active     int
	stopped    bool
	dispatcher KickDispatcher
	met        sessionMetrics
}

// SetKickDispatcher sets the cross-node kick dispatcher used to broadcast session and
// player kicks to peer gateway nodes (for example via Valkey Pub/Sub). Passing nil resets
// to LocalKickDispatcher.
func (m *Manager) SetKickDispatcher(d KickDispatcher) {
	m.mu.Lock()
	m.dispatcher = d
	m.mu.Unlock()
}

// ApplyRemoteKick handles a KickEvent received from a peer node without re-broadcasting.
func (m *Manager) ApplyRemoteKick(ev KickEvent) int {
	if ev.SessionID != "" {
		m.kick(ev.SessionID, ev.Reason, false)
		return 1
	}
	if ev.TenantID != "" {
		return m.endSessionsLocal(ev.TenantID, ev.PlayerHash, ev.DeviceID, ev.Reason)
	}
	return 0
}

// sessionMetrics are the manager's series (see Gateway.instrument).
type sessionMetrics struct {
	started   metrics.CounterVec
	recovered metrics.CounterVec
	kicked    metrics.CounterVec
	persist   metrics.CounterVec
}

func newSessionMetrics(r *metrics.Registry) sessionMetrics {
	return sessionMetrics{
		started:   r.Counter("carthago_sessions_started_total", "Sessions issued by a completed handshake."),
		recovered: r.Counter("carthago_sessions_recovered_total", "Sessions that were active in the store when the gateway started and were given a new deadline."),
		kicked:    r.Counter("carthago_sessions_kicked_total", "Sessions ended by the gateway, by reason class.", "reason"),
		persist:   r.Counter("carthago_session_store_errors_total", "Session rows the store refused to write, by the operation that wrote them.", "op"),
	}
}

// reasonHeartbeatTimeout ends a session whose client stopped sending heartbeats: the one
// ending a client may come back from without the studio's word (tickets.go).
const reasonHeartbeatTimeout = "heartbeat_timeout"

// kickClass is the reason of a kick without what follows a colon (the rule name of an
// integrity kick), so the series stay a closed set.
func kickClass(reason string) string {
	if i := strings.IndexByte(reason, ':'); i >= 0 {
		reason = reason[:i]
	}
	switch reason {
	case "heartbeat_timeout", "protocol_violation", "banned", "integrity_violation":
		return reason
	}
	return "other"
}

type liveSession struct {
	rec     store.Session
	timeout time.Duration
	timer   *time.Timer
	// persist serializes store writes for this session so an earlier Heartbeat or
	// SetTrust cannot overwrite a later Kick with a stale SessionActive snapshot.
	// Lock order is always persist -> Manager.mu.
	persist sync.Mutex
	// deadline is when the timer is meant to fire, on the process clock. A timer that
	// fired just before a heartbeat pushed it out finds the deadline in the future and
	// does nothing; the timer was armed again by that heartbeat.
	deadline time.Time
	// recovered: the session was read back from the store after a restart. Its sealed
	// channel died with the previous process, so no heartbeat can arrive on it.
	recovered bool
	// onKick notifies the client connection, if one is still attached.
	onKick func(reason string)
	// notices are the enforcement notices issued for this session, oldest first; sent counts
	// those already handed to the client connection.
	notices  []*pb.EnforcementNotice
	noticed  map[uint32]bool
	sent     int
	onNotice func(*pb.EnforcementNotice)
}

// maxNoticesPerSession bounds what one session can be sent: one notice per category.
const maxNoticesPerSession = 8

func NewManager(st store.Store, log *slog.Logger, now func() time.Time) *Manager {
	return &Manager{store: st, log: log, now: now, sessions: map[string]*liveSession{}, watchers: map[string]map[*gsConn]struct{}{},
		met: newSessionMetrics(metrics.New())}
}

// Active is the number of sessions with a running deadline.
func (m *Manager) Active() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active
}

// Start registers an active session and arms its heartbeat deadline.
func (m *Manager) Start(rec store.Session, timeout time.Duration) error {
	rec.State = store.SessionActive
	m.mu.Lock()
	stopped := m.stopped
	m.mu.Unlock()
	if stopped {
		return ErrShuttingDown
	}
	if err := m.store.PutSession(context.Background(), &rec); err != nil {
		m.met.persist.With("start").Inc()
		return err
	}
	ls := &liveSession{rec: rec, timeout: timeout}
	m.mu.Lock()
	m.sessions[rec.SessionID] = ls
	m.active++
	// A session that starts while the gateway stops is kept in the store as active and
	// gets its deadline from the next process (Recover).
	if !m.stopped {
		ls.deadline = time.Now().Add(timeout)
		ls.timer = time.AfterFunc(timeout, func() { m.kick(rec.SessionID, reasonHeartbeatTimeout, true) })
	}
	m.mu.Unlock()
	m.met.started.With().Inc()
	return nil
}

// ActiveSessions is what Recover needs of the store: the sessions it holds as active.
type ActiveSessions interface {
	ActiveSessions(ctx context.Context) ([]store.Session, error)
}

// recoverSpread is the gap between the deadlines of two recovered sessions.
const recoverSpread = time.Millisecond

// Recover reads the sessions the store still holds as active, which a gateway that
// stopped or crashed left behind, and arms a deadline of grace for each. Call it once,
// before the listener opens.
//
// A recovered session cannot be continued: the keys of its sealed channel lived in the
// process that ended. Its client has to sign in again, which makes a new session, exactly
// as after a lost connection. What Recover restores is everything else a live session
// has: game servers that watch it again are told it is known, a ban ends it, and when the
// deadline passes it is kicked for a heartbeat timeout and its watchers are told. Without
// it such a session would stay "active" in the store for good, and a game server would
// never hear that the scanner behind a token it accepted went silent.
//
// The deadline counts from now, not from the last heartbeat on record: the time the
// gateway was down is not held against the client.
func (m *Manager) Recover(ctx context.Context, grace time.Duration) (int, error) {
	src, ok := m.store.(ActiveSessions)
	if !ok {
		return 0, nil
	}
	list, err := src.ActiveSessions(ctx)
	if err != nil {
		return 0, err
	}
	// Their deadlines are spread out, a millisecond apart and over no more than one more
	// grace period, so that thousands of sessions do not end in the same instant: each end
	// is a write to the store, and the players who are signing in again need it too.
	step := recoverSpread
	if len(list) > 0 && time.Duration(len(list))*step > grace {
		step = grace / time.Duration(len(list))
	}
	n := 0
	m.mu.Lock()
	for _, rec := range list {
		if _, live := m.sessions[rec.SessionID]; live || m.stopped {
			continue
		}
		id := rec.SessionID
		after := grace + time.Duration(n)*step
		ls := &liveSession{rec: rec, timeout: after, recovered: true, deadline: time.Now().Add(after)}
		ls.timer = time.AfterFunc(after, func() { m.kick(id, reasonHeartbeatTimeout, true) })
		m.sessions[id] = ls
		m.active++
		n++
	}
	m.mu.Unlock()
	m.met.recovered.With().Add(float64(n))
	return n, nil
}

// Stop ends the manager's part in a shutdown: every deadline is stopped and none is armed
// again, so no timer writes to a store that is about to close. The sessions stay active
// in the store; the next process gives them a deadline (Recover). It returns how many
// sessions were live. Kicks made by a person or a ban still work until the store closes.
func (m *Manager) Stop() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopped = true
	for _, ls := range m.sessions {
		if ls.timer != nil {
			ls.timer.Stop()
		}
	}
	return m.active
}

// persist writes the session's latest state to the store, serialized per session so an
// in-flight Heartbeat or SetTrust can never overwrite a subsequent Kick.
func (m *Manager) persist(ls *liveSession, op string) {
	ls.persist.Lock()
	defer ls.persist.Unlock()
	m.mu.Lock()
	rec := ls.rec
	m.mu.Unlock()
	if err := m.store.PutSession(context.Background(), &rec); err != nil {
		m.met.persist.With(op).Inc()
		m.log.Warn("persist "+op, "session", rec.SessionID, "err", err)
	}
}

// Heartbeat pushes the deadline out. It returns false if the session is no longer active.
func (m *Manager) Heartbeat(id string, newExpiry time.Time) bool {
	m.mu.Lock()
	ls, ok := m.sessions[id]
	if !ok || ls.rec.State != store.SessionActive {
		m.mu.Unlock()
		return false
	}
	if !m.stopped && ls.timer != nil {
		ls.deadline = time.Now().Add(ls.timeout)
		ls.timer.Reset(ls.timeout)
	}
	ls.rec.LastHeartbeat = m.now()
	ls.rec.Heartbeats++
	if !newExpiry.IsZero() {
		ls.rec.ExpiresAt = newExpiry
	}
	m.mu.Unlock()
	m.persist(ls, "heartbeat")
	return true
}

// SetTrust records a trust level that changed during the session, because its
// attestation ran out or was renewed again, and tells the game servers watching it. The
// token a game server already holds still says what was true when it was signed.
func (m *Manager) SetTrust(id string, trust uint32, flags uint64, attestedAt time.Time) {
	m.mu.Lock()
	ls, ok := m.sessions[id]
	if !ok || ls.rec.State != store.SessionActive {
		m.mu.Unlock()
		return
	}
	ls.rec.TrustLevel, ls.rec.AttestFlags = trust, flags
	playerHash := ls.rec.PlayerHash
	var targets []*gsConn
	for c := range m.watchers[id] {
		targets = append(targets, c)
	}
	m.mu.Unlock()
	m.persist(ls, "trust")
	up := &pb.TrustUpdate{SessionId: id, TrustLevel: trust, AttestFlags: flags, AtMs: uint64(m.now().UnixMilli()), PlayerHash: playerHash}
	if !attestedAt.IsZero() {
		up.AttestedAtMs = uint64(attestedAt.UnixMilli())
	}
	for _, c := range targets {
		c.send(&pb.GsServerMsg{Body: &pb.GsServerMsg_Trust{Trust: up}})
	}
}

// Attach sets the client connection's kick callback; false if the session is not active.
func (m *Manager) Attach(id string, onKick func(reason string)) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	ls, ok := m.sessions[id]
	if !ok || ls.rec.State != store.SessionActive {
		return false
	}
	ls.onKick = onKick
	return true
}

// Detach drops the client callbacks when its connection ends; the deadline keeps running.
func (m *Manager) Detach(id string) {
	m.mu.Lock()
	if ls, ok := m.sessions[id]; ok {
		ls.onKick, ls.onNotice = nil, nil
	}
	m.mu.Unlock()
}

// AttachNotices sets the client connection's notice callback and hands it the notices
// issued while no connection was attached.
func (m *Manager) AttachNotices(id string, onNotice func(*pb.EnforcementNotice)) {
	m.mu.Lock()
	ls, ok := m.sessions[id]
	if !ok || ls.rec.State != store.SessionActive {
		m.mu.Unlock()
		return
	}
	ls.onNotice = onNotice
	pending := ls.notices[ls.sent:]
	ls.sent = len(ls.notices)
	m.mu.Unlock()
	for _, n := range pending {
		onNotice(n)
	}
}

// Notify records a notice for an active session and passes it to the client connection.
// A session gets one notice per category: issued is false for a repeat, for a session that
// is not active and when build fails. delivered is false when no client connection is
// attached; the notice then waits for AttachNotices.
func (m *Manager) Notify(id string, category uint32, build func(rec store.Session) (*pb.EnforcementNotice, error)) (issued, delivered bool, err error) {
	m.mu.Lock()
	ls, ok := m.sessions[id]
	if !ok || ls.rec.State != store.SessionActive || len(ls.notices) >= maxNoticesPerSession || ls.noticed[category] {
		m.mu.Unlock()
		return false, false, nil
	}
	rec := ls.rec
	m.mu.Unlock()
	// The notice is signed without the lock: a signature must not hold up the heartbeats
	// and kicks of every other session. What it signs (tenant, player, session) does not
	// change during a session.
	n, err := build(rec)
	if err != nil {
		return false, false, err
	}
	m.mu.Lock()
	// The session may have ended, or another caller may have issued this category,
	// while the notice was signed.
	if ls.rec.State != store.SessionActive || len(ls.notices) >= maxNoticesPerSession || ls.noticed[category] {
		m.mu.Unlock()
		return false, false, nil
	}
	if ls.noticed == nil {
		ls.noticed = map[uint32]bool{}
	}
	ls.noticed[category] = true
	ls.notices = append(ls.notices, n)
	notify := ls.onNotice
	if notify != nil {
		ls.sent = len(ls.notices)
	}
	m.mu.Unlock()
	if notify != nil {
		notify(n)
	}
	return true, notify != nil, nil
}

// Kick ends an active session: it is recorded as kicked, the game servers watching it
// are told and so is its client, if one is connected. When a cross-node KickDispatcher is
// configured, the kick is also dispatched to peer gateway nodes.
func (m *Manager) Kick(id, reason string) {
	m.kick(id, reason, false)
	m.mu.Lock()
	d := m.dispatcher
	m.mu.Unlock()
	if d != nil {
		if err := d.DispatchSessionKick(context.Background(), id, reason); err != nil {
			m.log.Warn("kick dispatch", "session", id, "err", err)
		}
	}
}

// kick is Kick; deadline says the call comes from the session's own timer.
func (m *Manager) kick(id, reason string, deadline bool) {
	m.mu.Lock()
	ls, ok := m.sessions[id]
	if !ok || ls.rec.State != store.SessionActive {
		m.mu.Unlock()
		return
	}
	// A timer that had already fired when Stop or a heartbeat took the lock.
	if deadline && (m.stopped || time.Now().Before(ls.deadline)) {
		m.mu.Unlock()
		return
	}
	if ls.timer != nil {
		ls.timer.Stop()
	}
	ls.rec.State, ls.rec.KickReason = store.SessionKicked, reason
	m.active--
	rec, notify, recovered := ls.rec, ls.onKick, ls.recovered
	ls.onKick = nil
	var targets []*gsConn
	for c := range m.watchers[id] {
		targets = append(targets, c)
	}
	m.mu.Unlock()

	m.persist(ls, "kick")
	m.met.kicked.With(kickClass(reason)).Inc()
	m.log.Info("session kicked", "session", id, "reason", reason, "player", rec.PlayerHash, "game_servers_notified", len(targets),
		"heartbeats", rec.Heartbeats, "since_last_heartbeat", m.now().Sub(rec.LastHeartbeat).Round(time.Millisecond), "recovered_after_restart", recovered)
	kick := kickMsg(&rec, m.now())
	for _, c := range targets {
		c.send(&pb.GsServerMsg{Body: &pb.GsServerMsg_Kick{Kick: kick}})
	}
	if notify != nil {
		notify(reason)
	}
}

func kickMsg(rec *store.Session, now time.Time) *pb.Kick {
	return &pb.Kick{SessionId: rec.SessionID, Reason: rec.KickReason, AtMs: uint64(now.UnixMilli()), PlayerHash: rec.PlayerHash}
}

// Watch subscribes a game server to a session's kicks. A session that was already kicked
// produces its Kick immediately, so a late watcher cannot miss it.
func (m *Manager) Watch(c *gsConn, id string) (known bool, kick *pb.Kick) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ls, ok := m.sessions[id]
	if !ok || ls.rec.TenantID != c.tenant {
		return false, nil
	}
	if m.watchers[id] == nil {
		m.watchers[id] = map[*gsConn]struct{}{}
	}
	m.watchers[id][c] = struct{}{}
	if ls.rec.State == store.SessionKicked {
		return true, kickMsg(&ls.rec, m.now())
	}
	return true, nil
}

func (m *Manager) Unwatch(c *gsConn, id string) {
	m.mu.Lock()
	delete(m.watchers[id], c)
	m.mu.Unlock()
}

func (m *Manager) DropConn(c *gsConn) {
	m.mu.Lock()
	for id, w := range m.watchers {
		delete(w, c)
		if len(w) == 0 {
			delete(m.watchers, id)
		}
	}
	m.mu.Unlock()
}

// Prune forgets ended sessions older than keep (they stay in the store).
func (m *Manager) Prune(keep time.Duration) {
	cutoff := m.now().Add(-keep)
	m.mu.Lock()
	for id, ls := range m.sessions {
		if ls.rec.State != store.SessionActive && ls.rec.LastHeartbeat.Before(cutoff) {
			delete(m.sessions, id)
			delete(m.watchers, id)
		}
	}
	m.mu.Unlock()
}

// EndSessions kicks the tenant's active sessions of an account, and of a device key when
// one is named. It returns how many local sessions it ended, and dispatches the player
// kick to peer nodes when a cross-node KickDispatcher is configured.
func (m *Manager) EndSessions(tenant, playerHash, deviceID, reason string) int {
	n := m.endSessionsLocal(tenant, playerHash, deviceID, reason)
	m.mu.Lock()
	d := m.dispatcher
	m.mu.Unlock()
	if d != nil {
		if err := d.DispatchPlayerKick(context.Background(), tenant, playerHash, deviceID, reason); err != nil {
			m.log.Warn("player kick dispatch", "tenant", tenant, "player", playerHash, "err", err)
		}
	}
	return n
}

func (m *Manager) endSessionsLocal(tenant, playerHash, deviceID, reason string) int {
	m.mu.Lock()
	var ids []string
	for id, ls := range m.sessions {
		r := ls.rec
		if r.State == store.SessionActive && r.TenantID == tenant && (r.PlayerHash == playerHash || deviceID != "" && r.DeviceID == deviceID) {
			ids = append(ids, id)
		}
	}
	m.mu.Unlock()
	for _, id := range ids {
		m.kick(id, reason, false)
	}
	return len(ids)
}

func (m *Manager) Get(id string) (store.Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ls, ok := m.sessions[id]
	if !ok {
		return store.Session{}, false
	}
	return ls.rec, true
}

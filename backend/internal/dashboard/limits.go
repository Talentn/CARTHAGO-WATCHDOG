package dashboard

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"
	"time"

	"carthago/backend/internal/store"
)

// Sign-in attempts are limited twice:
//
//   - per address: addrMaxFailures failed attempts within failureReset, then refused
//     until the window has passed;
//   - per account: maxFailures failed attempts lock the account for lockBase, and every
//     further failure after that locks it for twice as long, up to lockMax. The lock is
//     keyed on the studio and user name as typed, whether or not such an account exists,
//     so it tells an outsider nothing about which names are real.
//
// A correct password does not get through a lock: that is what makes it a lock. Left at
// that, someone who knows a user name could keep its owner out by failing on purpose. So
// the account-wide lock does not apply to an address the account has signed in from
// (password and second factor) in the last knownFor: failures from such an address are
// counted for that address and account alone, with the same limits, and a success there
// clears only that count. Whoever fails on purpose from elsewhere locks the account for
// everybody but the people who use it. They gain no guesses by it: an address becomes
// known only by a complete sign-in. What is left: an owner who signs in from a new
// address while the account is under attack waits like everybody else, and someone
// behind the same address as the owner (the same office, the same proxy) can still lock
// that address out.
//
// The state is written to the store as it changes and read back at start, so a restart
// does not lift a lock. When a table is full, entries that block nobody go first; a lock
// is only dropped when the table holds nothing else.
const (
	maxFailures     = 5
	addrMaxFailures = 20
	failureReset    = 10 * time.Minute
	lockBase        = time.Minute
	lockMax         = time.Hour
	// acctForget: an account's failure count starts again this long after its last failure.
	acctForget = 2 * time.Hour
	// knownFor: how long an address counts as one the account signs in from.
	knownFor      = 30 * 24 * time.Hour
	maxAddrSlots  = 10_000
	maxAcctSlots  = 100_000
	maxKnownSlots = 100_000
)

// The kinds of row the limiter keeps in the store.
const (
	limitAddr  = "addr"
	limitAcct  = "acct"
	limitPair  = "pair"
	limitKnown = "known"
)

type acctKey [sha256.Size]byte

// accountKey names an account for the limiter. A hash keeps arbitrary typed input out of
// the map and makes every key the same size.
func accountKey(tenant, name string) acctKey {
	return sha256.Sum256([]byte(tenant + "\x00" + strings.ToLower(name)))
}

// pairKey names an account as seen from one address.
func pairKey(addr string, acct acctKey) acctKey {
	return sha256.Sum256(append(acct[:], addr...))
}

type addrFails struct {
	n     int
	first time.Time
}

type acctFails struct {
	n     int
	locks int
	last  time.Time
	until time.Time
}

type limiter struct {
	mu   sync.Mutex
	addr map[string]addrFails
	acct map[acctKey]acctFails
	// pair counts failures from an address the account signs in from, and known holds
	// those addresses with the time of the last sign-in.
	pair  map[acctKey]acctFails
	known map[acctKey]time.Time
	// save and drop write a change through to the store; nil when nothing is kept.
	save func(store.LoginLimit)
	drop func(kind, key string)
	// fetch reads one entry from a shared multi-node store (such as Valkey) so sibling
	// nodes observe lockouts immediately; nil in single-node mode.
	fetch func(kind, key string, now time.Time) (store.LoginLimit, bool, error)
}

func (l *limiter) put(x store.LoginLimit) {
	if l.save != nil {
		l.save(x)
	}
}

func (l *limiter) del(kind, key string) {
	if l.drop != nil {
		l.drop(kind, key)
	}
}

func (l *limiter) syncAddrLocked(addr string, now time.Time) {
	if l.fetch == nil {
		return
	}
	row, ok, err := l.fetch(limitAddr, addr, now)
	if err != nil {
		return
	}
	if !ok {
		delete(l.addr, addr)
		return
	}
	if l.addr == nil {
		l.addr = map[string]addrFails{}
	}
	l.addr[addr] = addrFails{n: row.N, first: row.First}
}

func (l *limiter) syncKnownLocked(pk acctKey, now time.Time) {
	if l.fetch == nil {
		return
	}
	row, ok, err := l.fetch(limitKnown, keyText(pk), now)
	if err != nil {
		return
	}
	if !ok {
		delete(l.known, pk)
		return
	}
	if l.known == nil {
		l.known = map[acctKey]time.Time{}
	}
	l.known[pk] = row.Last
}

func (l *limiter) syncAcctLocked(m *map[acctKey]acctFails, kind string, k acctKey, now time.Time) {
	if l.fetch == nil {
		return
	}
	row, ok, err := l.fetch(kind, keyText(k), now)
	if err != nil {
		return
	}
	if !ok {
		delete(*m, k)
		return
	}
	if *m == nil {
		*m = map[acctKey]acctFails{}
	}
	(*m)[k] = acctFails{n: row.N, locks: row.Locks, last: row.Last, until: row.Until}
}

func keyText(k acctKey) string { return hex.EncodeToString(k[:]) }

func (l *limiter) knownLocked(pk acctKey, now time.Time) bool {
	l.syncKnownLocked(pk, now)
	t, ok := l.known[pk]
	if ok && now.Sub(t) > knownFor {
		delete(l.known, pk)
		l.del(limitKnown, keyText(pk))
		return false
	}
	return ok
}

// lockedLocked reports whether the entry under k in m holds a lock now, dropping an
// entry whose failures are long ago.
func (l *limiter) lockedLocked(m *map[acctKey]acctFails, kind string, k acctKey, now time.Time) bool {
	l.syncAcctLocked(m, kind, k, now)
	f, ok := (*m)[k]
	if !ok {
		return false
	}
	if now.Sub(f.last) > acctForget {
		delete(*m, k)
		l.del(kind, keyText(k))
		return false
	}
	return now.Before(f.until)
}

// blocked reports whether an attempt from addr on acct must be refused without looking at
// the credentials.
func (l *limiter) blocked(addr string, acct acctKey, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.addrBlockedLocked(addr, now) {
		return true
	}
	if pk := pairKey(addr, acct); l.knownLocked(pk, now) {
		return l.lockedLocked(&l.pair, limitPair, pk, now)
	}
	return l.lockedLocked(&l.acct, limitAcct, acct, now)
}

func (l *limiter) addrBlockedLocked(addr string, now time.Time) bool {
	l.syncAddrLocked(addr, now)
	if f, ok := l.addr[addr]; ok {
		if now.Sub(f.first) > failureReset {
			delete(l.addr, addr)
			l.del(limitAddr, addr)
		} else if f.n >= addrMaxFailures {
			return true
		}
	}
	return false
}

// addrBlocked and addrFailed are the address half alone, for requests that name no
// account (opening a one-time link).
func (l *limiter) addrBlocked(addr string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.addrBlockedLocked(addr, now)
}

func (l *limiter) addrFailed(addr string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.addrFailedLocked(addr, now)
}

// makeRoom frees slots in a full table. It removes, in this order and only as far as
// needed: entries that are out of date, entries that block nobody and hold at most one
// failure, every entry that blocks nobody, and last a quarter of the blocks. A flood of
// failures from many addresses or on many names therefore cannot lift the limits that are
// in force, short of filling the whole table with blocks.
func makeRoom[K comparable, V any](m map[K]V, limit int, stale, idle, blocks func(V) bool) {
	if len(m) < limit {
		return
	}
	for _, pass := range []func(V) bool{stale, func(v V) bool { return idle(v) && !blocks(v) }, func(v V) bool { return !blocks(v) }} {
		for k, v := range m {
			if pass(v) {
				delete(m, k)
			}
		}
		if len(m) < limit*3/4 {
			return
		}
	}
	for k := range m {
		if len(m) < limit*3/4 {
			return
		}
		delete(m, k)
	}
}

func (l *limiter) addrFailedLocked(addr string, now time.Time) {
	l.syncAddrLocked(addr, now)
	if l.addr == nil {
		l.addr = map[string]addrFails{}
	}
	makeRoom(l.addr, maxAddrSlots,
		func(f addrFails) bool { return now.Sub(f.first) > failureReset },
		func(f addrFails) bool { return f.n <= 1 },
		func(f addrFails) bool { return f.n >= addrMaxFailures })
	a := l.addr[addr]
	if a.n == 0 || now.Sub(a.first) > failureReset {
		a = addrFails{first: now}
	}
	a.n++
	l.addr[addr] = a
	l.put(store.LoginLimit{Kind: limitAddr, Key: addr, N: a.n, First: a.first, Expires: a.first.Add(failureReset)})
}

// failed records a failed attempt and returns how long the account is now locked for
// (zero when this failure did not lock it). From an address the account signs in from,
// the lock is for that address alone.
func (l *limiter) failed(addr string, acct acctKey, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.addrFailedLocked(addr, now)
	if l.acct == nil {
		l.acct = map[acctKey]acctFails{}
	}
	if l.pair == nil {
		l.pair = map[acctKey]acctFails{}
	}
	m, kind, k := &l.acct, limitAcct, acct
	if pk := pairKey(addr, acct); l.knownLocked(pk, now) {
		m, kind, k = &l.pair, limitPair, pk
	}
	l.syncAcctLocked(m, kind, k, now)
	makeRoom(*m, maxAcctSlots,
		func(f acctFails) bool { return now.Sub(f.last) > acctForget },
		func(f acctFails) bool { return f.n <= 1 },
		func(f acctFails) bool { return now.Before(f.until) })
	f := (*m)[k]
	if now.Sub(f.last) > acctForget {
		f = acctFails{}
	}
	f.n++
	f.last = now
	var lock time.Duration
	if f.n >= maxFailures {
		lock = lockMax
		if f.locks < 6 { // 1, 2, 4, 8, 16, 32 minutes, then the cap
			lock = lockBase << f.locks
		}
		f.locks++
		f.until = now.Add(lock)
	}
	(*m)[k] = f
	l.put(store.LoginLimit{Kind: kind, Key: keyText(k), N: f.n, Locks: f.locks, Last: f.last, Until: f.until, Expires: f.last.Add(acctForget)})
	return lock
}

// succeeded clears the failures a correct password answers for: those of this address
// when the account signs in from it, the account's otherwise (which is only reached while
// the account is not locked). The address keeps its own count: otherwise one valid
// account would let its owner reset the limit between guesses at other accounts.
func (l *limiter) succeeded(addr string, acct acctKey, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if pk := pairKey(addr, acct); l.knownLocked(pk, now) {
		l.syncAcctLocked(&l.pair, limitPair, pk, now)
		if _, ok := l.pair[pk]; ok {
			delete(l.pair, pk)
			l.del(limitPair, keyText(pk))
		}
		return
	}
	l.syncAcctLocked(&l.acct, limitAcct, acct, now)
	if _, ok := l.acct[acct]; ok {
		delete(l.acct, acct)
		l.del(limitAcct, keyText(acct))
	}
}

// signedIn records that the account completed a sign-in from addr, which makes addr an
// address the account signs in from.
func (l *limiter) signedIn(addr string, acct acctKey, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.known == nil {
		l.known = map[acctKey]time.Time{}
	}
	makeRoom(l.known, maxKnownSlots,
		func(t time.Time) bool { return now.Sub(t) > knownFor },
		func(t time.Time) bool { return now.Sub(t) > knownFor/2 },
		func(time.Time) bool { return false })
	pk := pairKey(addr, acct)
	l.known[pk] = now
	l.put(store.LoginLimit{Kind: limitKnown, Key: keyText(pk), Last: now, Expires: now.Add(knownFor)})
}

// load takes over what the store kept from before a restart.
func (l *limiter) load(rows []store.LoginLimit) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.addr, l.acct, l.pair, l.known = map[string]addrFails{}, map[acctKey]acctFails{}, map[acctKey]acctFails{}, map[acctKey]time.Time{}
	for _, x := range rows {
		var k acctKey
		if x.Kind != limitAddr {
			b, err := hex.DecodeString(x.Key)
			if err != nil || len(b) != len(k) {
				continue
			}
			copy(k[:], b)
		}
		f := acctFails{n: x.N, locks: x.Locks, last: x.Last, until: x.Until}
		switch {
		case x.Kind == limitAddr && len(l.addr) < maxAddrSlots:
			l.addr[x.Key] = addrFails{n: x.N, first: x.First}
		case x.Kind == limitAcct && len(l.acct) < maxAcctSlots:
			l.acct[k] = f
		case x.Kind == limitPair && len(l.pair) < maxAcctSlots:
			l.pair[k] = f
		case x.Kind == limitKnown && len(l.known) < maxKnownSlots:
			l.known[k] = x.Last
		}
	}
}

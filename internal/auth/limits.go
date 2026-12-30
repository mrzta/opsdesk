package auth

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	failWindow  = 5 * time.Minute
	longestLock = 6 * time.Hour
	forgetLock  = 24 * time.Hour // since it ended: until then the next one is longer
)

// mostKeys is how many addresses are kept in memory. Whoever has more than that is not held up by a limit for each.
const mostKeys = 10_000

type lock struct {
	until, was time.Time // was: the end of the one before
	times      int
	told       bool // somebody was refused already
}

// counted is the key that a limit counts for one with an address at its end. Whoever has an IPv6 connection has a whole /64 of addresses, so those count as one.
// Devices inside the VPN have private ones, and count by themselves.
func counted(key string) string {
	for at := 0; ; {
		if ip, err := netip.ParseAddr(key[at:]); err == nil {
			if ip = ip.Unmap().WithZone(""); ip.Is6() && ip.IsGlobalUnicast() && !ip.IsPrivate() {
				return key[:at] + netip.PrefixFrom(ip, 64).Masked().String()
			}
			return key
		}
		next := strings.IndexByte(key[at:], ':')
		if next < 0 {
			return key
		}
		at += next + 1
	}
}

// RateLimiter locks a key out after too many wrong tries in five minutes: for five minutes, and each time for twice as
// long. A try counts before it is checked, or many at the same moment would all be checked.
type RateLimiter struct {
	most   int
	mu     sync.Mutex
	tries  map[string][]time.Time
	locked map[string]lock
}

func NewRateLimiter(most int) *RateLimiter {
	return &RateLimiter{most: most, tries: map[string][]time.Time{}, locked: map[string]lock{}}
}

// Tally counts wrong answers of everybody together. No limit hangs on it: a lock for the account would let anybody keep the owner out. But the owner hears of it.
type Tally struct {
	Most    int // so many within a day are news
	mu      sync.Mutex
	at      []time.Time // before there is news
	told    time.Time
	n, more int // since then with those before it, and how many are news again
}

// Add counts one. When that is news it says how many there were within a day: Most of them, and then ten times as many each time.
func (t *Tally) Add() (news int) {
	const day = 24 * time.Hour
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	if !t.told.IsZero() && now.Sub(t.told) < day {
		if t.n++; t.n < t.more {
			return 0
		}
		t.more *= 10
		return t.n
	}
	t.at = append(slices.DeleteFunc(t.at, func(at time.Time) bool { return now.Sub(at) >= day }), now)
	if len(t.at) < t.Most {
		return 0
	}
	t.at, t.told, t.n, t.more = nil, now, t.Most, t.Most*10
	return t.n
}

// RetryAfter is how many seconds key has to wait; 0: it may try.
func (r *RateLimiter) RetryAfter(key string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.wait(counted(key))
}

func (r *RateLimiter) wait(key string) int {
	if time.Since(r.locked[key].until) >= forgetLock {
		delete(r.locked, key)
	}
	return max(0, int((time.Until(r.locked[key].until)+999*time.Millisecond)/time.Second))
}

// Try counts a try, which may be checked when wait is 0. One that was right is taken back with Undo or Reset. first is
// for the log: nobody was refused since this lock began.
func (r *RateLimiter) Try(key string) (wait int, first bool) {
	key = counted(key)
	r.mu.Lock()
	defer r.mu.Unlock()
	wait = r.wait(key)
	l := r.locked[key]
	if wait > 0 {
		first, l.told = !l.told, true
		r.locked[key] = l
		return wait, first
	}
	makeRoom(r.tries, failWindow)
	r.tries[key] = append(within(r.tries[key], failWindow), time.Now())
	if len(r.tries[key]) >= r.most {
		if len(r.locked) >= mostKeys { // the one that ends first
			delete(r.locked, slices.MinFunc(slices.Collect(maps.Keys(r.locked)), func(a, b string) int { return r.locked[a].until.Compare(r.locked[b].until) }))
		}
		r.locked[key] = lock{until: time.Now().Add(min(failWindow<<min(l.times, 16), longestLock)), was: l.until, times: l.times + 1}
	}
	return 0, false
}

// Undo takes back a try that was right, or that nobody could check. The others still count.
func (r *RateLimiter) Undo(key string) {
	key = counted(key)
	r.mu.Lock()
	defer r.mu.Unlock()
	tries := r.tries[key]
	if len(tries) == 0 {
		return
	}
	if l, on := r.locked[key]; on && len(tries) >= r.most { // with this one it was locked
		if r.locked[key] = (lock{until: l.was, times: l.times - 1}); l.times == 1 {
			delete(r.locked, key)
		}
	}
	if r.tries[key] = tries[:len(tries)-1]; len(tries) == 1 {
		delete(r.tries, key)
	}
}

// Reset forgets the failures of key, once it got in.
func (r *RateLimiter) Reset(key string) {
	key = counted(key)
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.tries, key)
	delete(r.locked, key)
}

// makeRoom forgets what is too old to count when there are too many keys, or else the one that was here longest ago.
func makeRoom(all map[string][]time.Time, window time.Duration) {
	if len(all) < mostKeys {
		return
	}
	last := func(k string) time.Time { return all[k][len(all[k])-1] }
	maps.DeleteFunc(all, func(k string, _ []time.Time) bool { return time.Since(last(k)) >= window })
	if len(all) >= mostKeys {
		delete(all, slices.MinFunc(slices.Collect(maps.Keys(all)), func(a, b string) int { return last(a).Compare(last(b)) }))
	}
}

func within(times []time.Time, window time.Duration) []time.Time {
	return slices.DeleteFunc(times, func(t time.Time) bool { return time.Since(t) >= window })
}

// RequestLimiter allows a key so many requests in any such time.
type RequestLimiter struct {
	most   int
	window time.Duration
	mu     sync.Mutex
	hits   map[string][]time.Time
}

func NewRequestLimiter(most int, window time.Duration) *RequestLimiter {
	return &RequestLimiter{most: most, window: window, hits: map[string][]time.Time{}}
}

// Allow is whether key may go on, and counts it when it may.
func (l *RequestLimiter) Allow(key string) bool {
	key = counted(key)
	l.mu.Lock()
	defer l.mu.Unlock()
	makeRoom(l.hits, l.window)
	recent := within(l.hits[key], l.window)
	allowed := len(recent) < l.most
	if allowed {
		recent = append(recent, time.Now())
	}
	l.hits[key] = recent
	return allowed
}

// Busy is what somebody reads whose password was not checked, because too many others wait.
const Busy = "The server is busy. Try again in a moment."

// WaitText says how long that is: "5 minutes", "1 hour".
func WaitText(seconds int) string {
	n, unit := max(1, (seconds+59)/60), "minute"
	if seconds >= 3600 {
		n, unit = (seconds+3599)/3600, "hour"
	}
	if n > 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s", n, unit)
}

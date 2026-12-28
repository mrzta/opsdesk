package ui

import "time"

// outage follows this PC's VPN, so that a drop is told once, a block by the kill switch once,
// and the end of it takes their place.
type outage struct {
	was     bool // it has worked since it was last switched on
	since   time.Time
	seen    time.Time
	told    bool
	blocked bool
}

const (
	outageGrace = 30 * time.Second
	sleptFor    = 20 * time.Second // no look for this long: the PC slept, so the count starts again
)

type outageNews int

const (
	outageNothing outageNews = iota
	outageDropped
	outageBlocked
	outageBack
	outageOver // not wanted any more: take the notification away
)

func (o *outage) look(now time.Time, wanted, connected, blocking bool) outageNews {
	slept := !o.seen.IsZero() && now.Sub(o.seen) >= sleptFor
	o.seen = now
	told := o.told
	switch {
	case !wanted:
		*o = outage{seen: now}
		if told {
			return outageOver
		}
	case connected:
		*o = outage{was: true, seen: now}
		if told {
			return outageBack
		}
	case !o.was:
	case o.since.IsZero() || (slept && !told):
		o.since = now
	case now.Sub(o.since) < outageGrace:
	case blocking && !o.blocked:
		o.told, o.blocked = true, true
		return outageBlocked
	case !o.told:
		o.told = true
		return outageDropped
	}
	return outageNothing
}

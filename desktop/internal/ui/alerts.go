package ui

import (
	"time"

	"wintray/internal/core"
)

// The tray's live connection and the full app's page both see the same alerts, under the same
// ids. announced remembers what has been notified, so that whichever is second stays quiet.
// Neither one waits for the other: an alert is not lost when the page is not running.

const (
	manyAlerts  = "attention:many" // the page's id for "several things need you"
	manyWindow  = 2 * time.Minute
	unseenLimit = 10 * time.Minute // how long the page may be ahead of the tray
)

type announcement struct {
	at   time.Time
	open bool // the tray's own status has listed it
}

type announced map[string]announcement

func (a *announced) mark(now time.Time, ids ...string) {
	if *a == nil {
		*a = announced{}
	}
	for _, id := range ids {
		if id != "" {
			(*a)[id] = announcement{at: now}
		}
	}
}

// told says whether a note with this id would be a repeat.
func (a announced) told(id string, now time.Time) bool {
	n, ok := a[id]
	return ok && (id != manyAlerts || now.Sub(n.at) < manyWindow)
}

// prune forgets alerts that have closed, so that one which comes back is news again, and says
// which notifications are over. One the page told of first stays until the tray has listed it too.
func (a announced) prune(open []core.Alert, now time.Time) (over []string) {
	listed := make(map[string]bool, len(open))
	for _, alert := range open {
		listed[alert.ID] = true
	}
	for id, n := range a {
		late := now.Sub(n.at) >= unseenLimit
		switch {
		case listed[id], id == manyAlerts && len(open) > 0:
			n.open = true
			a[id] = n
		case n.open || late:
			delete(a, id)
			over = append(over, id)
		}
	}
	return over
}

// grouped records that a note about several is up, so that it is taken away with its alerts.
// One about three or fewer must not hold back a later, larger group, so it gets no time.
func (a announced) grouped(id string) {
	if _, ok := a[id]; id == manyAlerts && !ok {
		a[id] = announcement{open: true}
	}
}

// trayNote is the notification for the alerts nobody has been told about yet. id is the
// toast's own id, and ids are what to mark once it is shown.
func (a announced) trayNote(fresh []core.Alert, now time.Time) (note Notification, id string, ids []string, ok bool) {
	var rest []core.Alert
	for _, alert := range fresh {
		if !a.told(alert.ID, now) {
			rest = append(rest, alert)
			ids = append(ids, alert.ID)
		}
	}
	if len(rest) > 3 {
		if a.told(manyAlerts, now) {
			return Notification{}, "", nil, false
		}
		ids = append(ids, manyAlerts)
	}
	note, ok = NotificationFor(rest)
	id = manyAlerts
	if len(rest) == 1 && rest[0].ID != "" {
		id = rest[0].ID
	}
	return note, id, ids, ok
}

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

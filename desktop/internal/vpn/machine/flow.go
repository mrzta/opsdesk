package machine

import "time"

// flow notices that a server died. WireGuard itself says nothing for three minutes, but whoever receives something answers
// within ten seconds. So what only goes out for longer goes nowhere. Keepalives get no answer, and are too small to count.
type flow struct {
	rx, tx  uint64
	at, saw time.Time // since when it only goes out; the last look
}

const (
	deadTime  = 20 * time.Second
	deadBytes = 250
	flowGap   = 5 * time.Second // the PC slept: what went out before says nothing
)

func (f *flow) dead(now time.Time, rx, tx uint64) bool {
	if rx != f.rx || tx < f.tx || now.Sub(f.saw) > flowGap {
		*f = flow{rx: rx, tx: tx, saw: now}
		return false
	}
	f.saw = now
	if tx == f.tx {
		return false
	}
	if f.at.IsZero() {
		f.at = now
	}
	return now.Sub(f.at) >= deadTime && tx-f.tx >= deadBytes
}

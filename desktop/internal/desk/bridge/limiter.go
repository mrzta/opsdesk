package bridge

import "time"

// Limiter allows at most 10 notes in any rolling minute.
type Limiter struct {
	times []time.Time
}

// Allow records a note at now when fewer than 10 notes were allowed in the last minute.
func (l *Limiter) Allow(now time.Time) bool {
	cut := now.Add(-time.Minute)
	keep := l.times[:0]
	for _, t := range l.times {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	l.times = keep
	if len(l.times) >= 10 {
		return false
	}
	l.times = append(l.times, now)
	return true
}

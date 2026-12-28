// Package formatting ports display formatting helpers from opsdesk/formatting.py.
package formatting

import (
	"fmt"
	"math"
	"time"
)

// Plural formats a count and noun with simple English pluralisation.
func Plural(n int, word string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, word)
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// HumanBytes formats byte counts using binary units (B, KiB, MiB, GiB, TiB).
func HumanBytes(n float64) string {
	units := []string{"B", "KiB", "MiB", "GiB", "TiB"}
	for _, u := range units {
		if n < 1024 || u == "TiB" {
			if u == "B" {
				return fmt.Sprintf("%d %s", int64(n), u)
			}
			return fmt.Sprintf("%.1f %s", n, u)
		}
		n /= 1024.0
	}
	return ""
}

// Ago formats a Unix timestamp relative to now (two largest units at most).
func Ago(ts, now int64) string {
	if ts == 0 {
		return "never"
	}
	d := now - ts
	if d < 0 {
		d = 0
	}
	if d < 60 {
		return fmt.Sprintf("%d s ago", d)
	}
	if d < 3600 {
		return fmt.Sprintf("%d min ago", d/60)
	}
	if d < 86400 {
		h := (d / 60) / 60
		m := (d / 60) % 60
		if m > 0 {
			return fmt.Sprintf("%d h %d min ago", h, m)
		}
		return fmt.Sprintf("%d h ago", h)
	}
	if d < 30*86400 {
		days := (d / 3600) / 24
		h := (d / 3600) % 24
		if h > 0 {
			return fmt.Sprintf("%d d %d h ago", days, h)
		}
		return fmt.Sprintf("%d d ago", days)
	}
	return fmt.Sprintf("%d d ago", d/86400)
}

// DurationWords formats a duration in seconds using at most two units.
func DurationWords(secs int64) string {
	if secs < 0 {
		secs = 0
	}
	if secs < 60 {
		return "just now"
	}
	if secs < 3600 {
		return fmt.Sprintf("%d min", secs/60)
	}
	if secs < 86400 {
		h := (secs / 60) / 60
		m := (secs / 60) % 60
		if m > 0 {
			return fmt.Sprintf("%d h %d min", h, m)
		}
		return fmt.Sprintf("%d h", h)
	}
	days := (secs / 3600) / 24
	h := (secs / 3600) % 24
	if h > 0 {
		return fmt.Sprintf("%d d %d h", days, h)
	}
	return fmt.Sprintf("%d d", days)
}

// RateUnits formats bytes/sec as a human-readable bit rate.
func RateUnits(bps float64) string {
	if bps < 0 {
		bps = 0
	}
	bits := bps * 8
	if bits >= 1_000_000 {
		mbps := bits / 1_000_000
		if mbps < 100 {
			return fmt.Sprintf("%.1f Mbps", mbps)
		}
		return fmt.Sprintf("%d Mbps", int64(math.Round(mbps)))
	}
	if bits >= 1_000 {
		kbps := bits / 1_000
		if kbps >= 10 {
			return fmt.Sprintf("%.0f kbps", kbps)
		}
		return fmt.Sprintf("%.1f kbps", kbps)
	}
	if bits < 1 {
		return "0 kbps"
	}
	return fmt.Sprintf("%d bps", int64(math.Round(bits)))
}

// AbsTime formats a Unix timestamp in local time for hover titles.
func AbsTime(ts int64) string {
	if ts == 0 {
		return ""
	}
	return time.Unix(ts, 0).Local().Format("2006-01-02 15:04:05 MST")
}

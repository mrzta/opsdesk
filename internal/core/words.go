package core

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/mrzta/opsdesk/internal/logs"
)

// How numbers and times read for people. Every screen shows them as they come from here.

func plural(n int64, word string) string {
	if n != 1 {
		word += "s"
	}
	return fmt.Sprintf("%d %s", n, word)
}

func humanBytes(n int64) string {
	size, unit := float64(n), 0
	for ; size >= 1024 && unit < 4; unit++ {
		size /= 1024
	}
	if unit == 0 {
		return fmt.Sprintf("%d B", n)
	}
	return fmt.Sprintf("%.1f %ciB", size, "KMGT"[unit-1])
}

// twoUnits is "3 d 4 h", "3 d", "2 h 5 min", "2 h" or "5 min".
func twoUnits(secs int64) string {
	big, small, bigUnit, smallUnit := secs/3600, secs/60%60, "h", "min"
	switch {
	case secs < 3600:
		return fmt.Sprintf("%d min", secs/60)
	case secs >= 86400:
		big, small, bigUnit, smallUnit = secs/86400, secs/3600%24, "d", "h"
	}
	if small == 0 {
		return fmt.Sprintf("%d %s", big, bigUnit)
	}
	return fmt.Sprintf("%d %s %d %s", big, bigUnit, small, smallUnit)
}

func ago(ts, now int64) string {
	secs := max(0, now-ts)
	switch {
	case ts == 0:
		return "never"
	case secs < 60:
		return fmt.Sprintf("%d s ago", secs)
	case secs >= 30*86400:
		return fmt.Sprintf("%d d ago", secs/86400)
	}
	return twoUnits(secs) + " ago"
}

func durationWords(secs int64) string {
	if secs < 60 {
		return "just now"
	}
	return twoUnits(secs)
}

func absTime(ts int64) string {
	if ts == 0 {
		return ""
	}
	return time.Unix(ts, 0).Format("2006-01-02 15:04:05 MST")
}

// rateUnits is a speed in the unit that suits it; it is given in bytes a second.
func rateUnits(rate float64) string {
	switch bits := rate * 8; {
	case bits >= 100e6:
		return fmt.Sprintf("%.0f Mbps", math.Round(bits/1e6))
	case bits >= 1e6:
		return fmt.Sprintf("%.1f Mbps", bits/1e6)
	case bits >= 1e4:
		return fmt.Sprintf("%.0f kbps", bits/1e3)
	case bits >= 1e3:
		return fmt.Sprintf("%.1f kbps", bits/1e3)
	case bits >= 1:
		return fmt.Sprintf("%.0f bps", math.Round(bits))
	}
	return "0 kbps"
}

// mbps is a speed always in the same unit, for a number that changes all the time.
func mbps(rate float64) string {
	if rate = rate * 8 / 1e6; rate < 0.05 {
		return "0 Mbps"
	}
	return fmt.Sprintf("%.1f Mbps", rate)
}

const textMost = 120 // characters of a name or a note

// cleanText is one line without spaces that nobody sees.
func cleanText(text string) string {
	return logs.Cut(strings.Join(strings.Fields(text), " "), textMost)
}

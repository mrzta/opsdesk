package formatting

import "testing"

func TestFormatting(t *testing.T) {
	if got := Plural(1, "peer"); got != "1 peer" {
		t.Fatalf("got %q", got)
	}
	if got := Plural(3, "peer"); got != "3 peers" {
		t.Fatalf("got %q", got)
	}
	if got := HumanBytes(512); got != "512 B" {
		t.Fatalf("got %q", got)
	}
	if got := HumanBytes(1536); got != "1.5 KiB" {
		t.Fatalf("got %q", got)
	}
	if got := Ago(0, 1000); got != "never" {
		t.Fatalf("got %q", got)
	}
	if got := Ago(900, 1000); got != "1 min ago" {
		t.Fatalf("got %q", got)
	}
	if got := Ago(1000-(3*86400+4*3600), 1000); got != "3 d 4 h ago" {
		t.Fatalf("got %q", got)
	}
	if got := DurationWords(30); got != "just now" {
		t.Fatalf("got %q", got)
	}
	if got := DurationWords(4320); got != "1 h 12 min" {
		t.Fatalf("got %q", got)
	}
	if got := RateUnits(0); got != "0 kbps" {
		t.Fatalf("got %q", got)
	}
	if got := RateUnits(150_000); got != "1.2 Mbps" {
		t.Fatalf("got %q", got)
	}
	if got := AbsTime(0); got != "" {
		t.Fatalf("got %q", got)
	}
}

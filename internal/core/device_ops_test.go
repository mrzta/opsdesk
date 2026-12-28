package core

import (
	"slices"
	"testing"
	"time"
)

func TestNaturalOrder(t *testing.T) {
	got := []string{"pc10", "Pc2", "a", "10x", "pc", "2x"}
	slices.SortFunc(got, naturalCompare)
	if want := []string{"2x", "10x", "a", "pc", "Pc2", "pc10"}; !slices.Equal(got, want) {
		t.Fatal(got)
	}
}

func TestExpiryAndCap(t *testing.T) {
	op := OpContext{Now: func() float64 { return 1000 }}
	for choice, want := range map[string]int64{"": 0, "never": 0, "1d": 87400} {
		if got, err := parseExpiry(op, choice, ""); err != nil || got != want {
			t.Errorf("%q: %d, %v", choice, got, err)
		}
	}
	want := time.Date(2031, 5, 6, 7, 8, 0, 0, time.UTC).Unix()
	if got, err := parseExpiry(op, "at", "2031-05-06T09:08+02:00"); err != nil || got != want {
		t.Error(got, err)
	}
	if _, err := parseExpiry(op, "at", "soon"); err == nil {
		t.Error("no date")
	}
	if got, problem := parseCap("12.5"); got != 13421772800 || problem != "" {
		t.Error(got, problem)
	}
	for _, bad := range []string{"x", "-1", "nan", "inf", "0x10", "2000", "1e-12"} {
		if _, problem := parseCap(bad); problem == "" {
			t.Errorf("%s is no cap", bad)
		}
	}
}

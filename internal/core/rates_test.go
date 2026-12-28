package core

import "testing"

func TestRateTracker(t *testing.T) {
	rt := NewRateTracker()
	rates := rt.Update([]PeerSample{{PubKey: "k1", RX: 1000, TX: 2000}}, 10.0)
	if len(rates) != 0 {
		t.Fatalf("first sample should not yield a rate, got %v", rates)
	}
	// Too soon (< 3s)
	rates = rt.Update([]PeerSample{{PubKey: "k1", RX: 2000, TX: 4000}}, 12.0)
	if len(rates) != 0 {
		t.Fatalf("sample < MinDT should not yield a rate, got %v", rates)
	}
	// 10s elapsed: +10000 rx, +5000 tx => 1000 rx/s, 500 tx/s
	rates = rt.Update([]PeerSample{{PubKey: "k1", RX: 11000, TX: 7000}}, 20.0)
	got, ok := rates["k1"]
	if !ok || got.RXBps != 1000 || got.TXBps != 500 {
		t.Fatalf("unexpected rate: %+v (ok=%v)", got, ok)
	}
	// Counter reset clears rate
	rates = rt.Update([]PeerSample{{PubKey: "k1", RX: 100, TX: 100}}, 25.0)
	if _, ok := rates["k1"]; ok {
		t.Fatal("counter reset should drop rate")
	}
}

func TestRateH(t *testing.T) {
	if got := RateH(0); got != "0 Mbps" {
		t.Fatalf("got %q", got)
	}
	if got := RateH(1_250_000); got != "10.0 Mbps" {
		t.Fatalf("got %q, want 10.0 Mbps", got)
	}
}

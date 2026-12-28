package core

import (
	"fmt"
	"sync"
)

const (
	DefaultMinDT = 3.0
	DefaultMaxDT = 120.0
)

// PeerSample represents the byte counters for one WireGuard peer.
type PeerSample struct {
	PubKey string
	RX     int64
	TX     int64
}

// PeerRate holds rx/tx throughput in bytes per second.
type PeerRate struct {
	RXBps float64
	TXBps float64
}

type prevCounter struct {
	mono float64
	rx   int64
	tx   int64
}

// RateTracker computes live throughput per peer from consecutive snapshots,
// matching opsdesk/core/rates.py:RateTracker.
type RateTracker struct {
	MinDT float64
	MaxDT float64

	mu    sync.Mutex
	prev  map[string]prevCounter
	rates map[string]PeerRate
}

// NewRateTracker constructs a RateTracker with Python defaults.
func NewRateTracker() *RateTracker {
	return &RateTracker{
		MinDT: DefaultMinDT,
		MaxDT: DefaultMaxDT,
		prev:  make(map[string]prevCounter),
		rates: make(map[string]PeerRate),
	}
}

// Reset clears all stored counters and rates.
func (r *RateTracker) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	clear(r.prev)
	clear(r.rates)
}

// Update ingests peer counters at monotonic timestamp mono (seconds) and returns a copy of current rates.
func (r *RateTracker) Update(peers []PeerSample, mono float64) map[string]PeerRate {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range peers {
		prev, ok := r.prev[p.PubKey]
		dt := mono - prev.mono
		if !ok || dt < 0 || dt > r.MaxDT || p.RX < prev.rx || p.TX < prev.tx {
			r.prev[p.PubKey] = prevCounter{mono: mono, rx: p.RX, tx: p.TX}
			delete(r.rates, p.PubKey)
			continue
		}
		if dt >= r.MinDT {
			r.rates[p.PubKey] = PeerRate{
				RXBps: float64(p.RX-prev.rx) / dt,
				TXBps: float64(p.TX-prev.tx) / dt,
			}
			r.prev[p.PubKey] = prevCounter{mono: mono, rx: p.RX, tx: p.TX}
		}
	}
	out := make(map[string]PeerRate, len(r.rates))
	for k, v := range r.rates {
		out[k] = v
	}
	return out
}

// RateH formats bytes/sec as Mbps with one decimal, matching opsdesk/core/rates.py:rate_h.
func RateH(bps float64) string {
	if bps < 0 {
		bps = 0
	}
	mbps := bps * 8 / 1_000_000
	if mbps < 0.05 {
		return "0 Mbps"
	}
	return fmt.Sprintf("%.1f Mbps", mbps)
}

package core

import (
	"context"
	"sync"
	"time"

	"github.com/mrzta/opsdesk/internal/helper"
)

// What pages ask for every few seconds is remembered for a moment, so that several of them share one answer.

// Status remembers the devices for four seconds and the state of the interface for thirty.
type Status struct {
	helper    helper.Client
	mu        sync.Mutex
	devices   map[string]any
	devicesAt time.Time
	vpn       map[string]any
	vpnAt     time.Time
}

// askedAt is where a snapshot says when it was asked for: whatever happened since is not in it.
const askedAt = "asked"

func (s *Status) snapshot(ctx context.Context) (map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.devices != nil && time.Since(s.devicesAt) < 4*time.Second {
		return s.devices, nil
	}
	var now map[string]any
	asked := time.Now()
	if err := s.helper.JSON(ctx, &now, "snapshot"); err != nil {
		return nil, err
	}
	if now == nil {
		now = map[string]any{}
	}
	now[askedAt] = asked
	s.devices, s.devicesAt = now, time.Now()
	return now, nil
}

// since is when the interface came up, or 0.
func (s *Status) since(ctx context.Context) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.vpn == nil || time.Since(s.vpnAt) >= 30*time.Second {
		var now map[string]any
		if s.helper.JSON(ctx, &now, "status") != nil {
			return 0
		}
		s.vpn, s.vpnAt = now, time.Now()
	}
	return asInt64(s.vpn["since"])
}

// remember keeps an answer to "status" that somebody else asked for.
func (s *Status) remember(vpn map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.vpn, s.vpnAt = vpn, time.Now()
}

// forget drops the devices, and the interface too when it may have restarted.
func (s *Status) forget(vpn bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.devices = nil; vpn {
		s.vpn = nil
	}
}

const (
	failRetry = 5 * time.Second
	fetchFor  = 150 * time.Second // as long as the helper's own memory waits
)

// Cache keeps slow answers for a while. An answer that could not be fetched is empty, and is tried again soon.
type Cache struct {
	mu   sync.Mutex
	rows map[string]*cacheRow
}

type cacheRow struct {
	mu    sync.Mutex // who asks at the same time shares one answer
	val   map[string]any
	until time.Time
}

func (c *Cache) row(key string) *cacheRow {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.rows == nil {
		c.rows = map[string]*cacheRow{}
	}
	if c.rows[key] == nil {
		c.rows[key] = &cacheRow{}
	}
	return c.rows[key]
}

// Get is the value of key, fetched at most once per ttl. It is not only for who asked first: when that one hangs up, the fetch goes on for the others.
func (c *Cache) Get(ctx context.Context, key string, ttl time.Duration, fetch func(ctx context.Context) (map[string]any, error)) map[string]any {
	row := c.row(key)
	row.mu.Lock()
	defer row.mu.Unlock()
	if time.Now().Before(row.until) {
		return row.val
	}
	ctx, stop := context.WithTimeout(context.WithoutCancel(ctx), fetchFor)
	defer stop()
	val, err := fetch(ctx)
	if err != nil {
		val, ttl = nil, min(ttl, failRetry)
	}
	row.val, row.until = val, time.Now().Add(ttl)
	return val
}

// Drop forgets keys.
func (c *Cache) Drop(keys ...string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, k := range keys {
		delete(c.rows, k)
	}
}

// PeerSample is WireGuard's counters of one device.
type PeerSample struct {
	PubKey string
	RX, TX int64
}

// PeerRate is in bytes a second.
type PeerRate struct{ RXBps, TXBps float64 }

type counted struct {
	at time.Time
	PeerSample
}

// RateTracker makes a speed of the counters, from two readings that are three seconds to two minutes apart.
type RateTracker struct {
	mu    sync.Mutex
	last  map[string]counted
	rates map[string]PeerRate
}

func NewRateTracker() *RateTracker {
	return &RateTracker{last: map[string]counted{}, rates: map[string]PeerRate{}}
}

// Update takes in new counters and is the speed of these devices, as far as it is known.
func (r *RateTracker) Update(peers []PeerSample) map[string]PeerRate {
	r.mu.Lock()
	defer r.mu.Unlock()
	now, out := time.Now(), map[string]PeerRate{}
	for _, p := range peers {
		was, known := r.last[p.PubKey]
		secs := now.Sub(was.at).Seconds()
		again := !known || secs > 120 || p.RX < was.RX || p.TX < was.TX // the counters start at 0 when WireGuard does
		if again {
			delete(r.rates, p.PubKey)
		} else if secs >= 3 {
			r.rates[p.PubKey] = PeerRate{float64(p.RX-was.RX) / secs, float64(p.TX-was.TX) / secs}
		}
		if again || secs >= 3 {
			r.last[p.PubKey] = counted{now, p}
		}
		if rate, ok := r.rates[p.PubKey]; ok {
			out[p.PubKey] = rate
		}
	}
	return out
}

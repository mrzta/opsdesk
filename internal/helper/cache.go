package helper

import (
	"context"
	"encoding/json"
	"sync"
	"time"
)

const (
	ReadTTL      = 20 * time.Second
	ReadMaxStale = 300 * time.Second
)

// SlowReads matches SLOW_READS in opsdesk/services/helper_client.py.
var SlowReads = map[string]bool{
	"zone-status":       true,
	"server-dns-status": true,
	"dns-status":        true,
	"dns-server-status": true,
	"dns-bypass-status": true,
	"net-status":        true,
	"cert-status":       true,
}

type cacheEntry struct {
	at   time.Time
	data []byte
}

// CachedClient wraps a Client with stale-while-revalidate caching for SlowReads.
type CachedClient struct {
	Inner    Client
	TTL      time.Duration
	MaxStale time.Duration
	Now      func() time.Time

	mu         sync.Mutex
	reads      map[string]cacheEntry
	refreshing map[string]bool
	epoch      int
	cmdEpoch   map[string]int
}

// NewCachedClient returns a CachedClient using the Python defaults.
func NewCachedClient(inner Client) *CachedClient {
	return &CachedClient{
		Inner:      inner,
		TTL:        ReadTTL,
		MaxStale:   ReadMaxStale,
		Now:        time.Now,
		reads:      make(map[string]cacheEntry),
		refreshing: make(map[string]bool),
		cmdEpoch:   make(map[string]int),
	}
}

func (c *CachedClient) now() time.Time {
	if c.Now == nil {
		return time.Now()
	}
	return c.Now()
}

// Invalidate drops cached reads (all when command is empty, otherwise one key).
func (c *CachedClient) Invalidate(command string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if command == "" {
		c.epoch++
		clear(c.reads)
		return
	}
	c.cmdEpoch[command]++
	delete(c.reads, command)
}

func (c *CachedClient) Call(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	if len(argv) == 1 && len(stdin) == 0 && SlowReads[argv[0]] {
		return c.slowRead(ctx, argv[0])
	}
	return c.Inner.Call(ctx, argv, stdin)
}

func (c *CachedClient) JSON(ctx context.Context, dst any, argv ...string) error {
	out, err := c.Call(ctx, argv, nil)
	if err != nil {
		return err
	}
	return json.Unmarshal(out, dst)
}

func (c *CachedClient) slowRead(ctx context.Context, cmd string) ([]byte, error) {
	now := c.now()
	c.mu.Lock()
	hit, ok := c.reads[cmd]
	if ok {
		age := now.Sub(hit.at)
		if age < c.MaxStale {
			if age >= c.TTL && !c.refreshing[cmd] {
				c.refreshing[cmd] = true
				go c.refresh(cmd)
			}
			cp := make([]byte, len(hit.data))
			copy(cp, hit.data)
			c.mu.Unlock()
			return cp, nil
		}
	}
	c.mu.Unlock()
	return c.read(ctx, cmd)
}

func (c *CachedClient) read(ctx context.Context, cmd string) ([]byte, error) {
	c.mu.Lock()
	epoch := c.epoch
	cmdEp := c.cmdEpoch[cmd]
	c.mu.Unlock()

	out, err := c.Inner.Call(ctx, []string{cmd}, nil)
	if err != nil {
		return nil, err
	}

	cp := make([]byte, len(out))
	copy(cp, out)

	c.mu.Lock()
	if epoch == c.epoch && cmdEp == c.cmdEpoch[cmd] {
		c.reads[cmd] = cacheEntry{at: c.now(), data: cp}
	}
	c.mu.Unlock()
	return out, nil
}

func (c *CachedClient) refresh(cmd string) {
	defer func() {
		c.mu.Lock()
		delete(c.refreshing, cmd)
		c.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	if _, err := c.read(ctx, cmd); err != nil {
		c.mu.Lock()
		delete(c.reads, cmd)
		c.mu.Unlock()
	}
}

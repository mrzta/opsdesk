package helper

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	freshFor = 20 * time.Second
	goodFor  = 300 * time.Second // an answer that is a little old is given at once, and asked for again behind it
)

var slowReads = strings.Fields("server-dns-status dns-status dns-server-status dns-bypass-status net-status")

type answer struct {
	at   time.Time
	data []byte
}

// CachedClient remembers the answers that take long, until something changes.
type CachedClient struct {
	inner   Caller
	mu      sync.Mutex
	known   map[string]answer
	asking  map[string]bool // again, behind an answer that was given
	changes int
}

func NewCachedClient(inner Caller) *CachedClient {
	return &CachedClient{inner: inner, known: map[string]answer{}, asking: map[string]bool{}}
}

// Invalidate forgets the answer to one command, or all of them when that is empty.
func (c *CachedClient) Invalidate(command string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.changes++
	if delete(c.known, command); command == "" {
		clear(c.known)
	}
}

func (c *CachedClient) Call(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	if len(argv) != 1 || !slices.Contains(slowReads, argv[0]) {
		return c.inner.Call(ctx, argv, stdin)
	}
	command := argv[0]
	c.mu.Lock()
	hit, known := c.known[command]
	age := time.Since(hit.at)
	again := known && age >= freshFor && age < goodFor && !c.asking[command]
	if again {
		c.asking[command] = true
	}
	c.mu.Unlock()
	if !known || age >= goodFor {
		return c.read(ctx, command)
	}
	if again {
		go func() {
			ctx, stop := context.WithTimeout(context.Background(), 150*time.Second)
			defer stop()
			if _, err := c.read(ctx, command); err != nil {
				c.Invalidate(command)
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			delete(c.asking, command)
		}()
	}
	return hit.data, nil
}

func (c *CachedClient) read(ctx context.Context, command string) ([]byte, error) {
	c.mu.Lock()
	before := c.changes
	c.mu.Unlock()
	data, err := c.inner.Call(ctx, []string{command}, nil)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err == nil && before == c.changes { // else it may be of before the change
		c.known[command] = answer{time.Now(), data}
	}
	return data, err
}

func (c *CachedClient) JSON(ctx context.Context, dst any, argv ...string) error {
	data, err := c.Call(ctx, argv, nil)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, dst)
}

package helper

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

type countingClient struct {
	calls atomic.Int32
}

func (c *countingClient) Call(context.Context, []string, []byte) ([]byte, error) {
	c.calls.Add(1)
	return []byte(`{"ok":true}`), nil
}

func (c *countingClient) JSON(context.Context, any, ...string) error { return nil }

func TestCachedClientHitsAndInvalidate(t *testing.T) {
	inner := &countingClient{}
	cc := NewCachedClient(inner)
	now := time.Unix(1_000_000, 0)
	cc.Now = func() time.Time { return now }

	if _, err := cc.Call(context.Background(), []string{"dns-status"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := cc.Call(context.Background(), []string{"dns-status"}, nil); err != nil {
		t.Fatal(err)
	}
	if got := inner.calls.Load(); got != 1 {
		t.Fatalf("expected 1 cached call, got %d", got)
	}

	cc.Invalidate("dns-status")
	if _, err := cc.Call(context.Background(), []string{"dns-status"}, nil); err != nil {
		t.Fatal(err)
	}
	if got := inner.calls.Load(); got != 2 {
		t.Fatalf("expected 2 calls after invalidate, got %d", got)
	}

	// Non-slow read bypasses cache.
	if _, err := cc.Call(context.Background(), []string{"status"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := cc.Call(context.Background(), []string{"status"}, nil); err != nil {
		t.Fatal(err)
	}
	if got := inner.calls.Load(); got != 4 {
		t.Fatalf("expected non-slow reads to bypass cache (4 calls), got %d", got)
	}
}

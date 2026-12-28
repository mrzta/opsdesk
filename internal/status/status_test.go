package status

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"
)

type countingSnapshotHelper struct {
	calls atomic.Int32
}

func (c *countingSnapshotHelper) Call(_ context.Context, argv []string, _ []byte) ([]byte, error) {
	c.calls.Add(1)
	if len(argv) > 0 && argv[0] == "snapshot" {
		return json.Marshal(map[string]any{
			"clients": []any{
				map[string]any{"name": "laptop", "ip": "10.8.0.2"},
			},
		})
	}
	return []byte(`{}`), nil
}

func (c *countingSnapshotHelper) JSON(ctx context.Context, dst any, argv ...string) error {
	raw, err := c.Call(ctx, argv, nil)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}

func TestSnapshotCacheAndFindClient(t *testing.T) {
	h := &countingSnapshotHelper{}
	svc := New(h)
	now := time.Unix(1_700_000_000, 0)
	svc.Now = func() time.Time { return now }

	cl, err := svc.FindClient(context.Background(), "laptop")
	if err != nil || cl == nil || cl["ip"] != "10.8.0.2" {
		t.Fatalf("FindClient = %v err=%v", cl, err)
	}
	// Second call within 4 s uses cache.
	if _, err := svc.Snapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := h.calls.Load(); got != 1 {
		t.Fatalf("expected 1 helper snapshot call, got %d", got)
	}
	// Drop forces a fresh call.
	svc.Drop()
	if _, err := svc.Snapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := h.calls.Load(); got != 2 {
		t.Fatalf("expected 2 helper snapshot calls after Drop, got %d", got)
	}
}

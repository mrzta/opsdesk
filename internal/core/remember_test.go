package core

import (
	"context"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mrzta/opsdesk/internal/config"
)

// patient is a root helper that ends its work when nobody waits for it any more.
type patient struct{ directHelper }

func (h *patient) Call(ctx context.Context, argv []string, body []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return h.directHelper.Call(ctx, argv, body)
}

// What several share is not lost for all of them when the one who asked first hangs up.
func TestWhoHangsUpDoesNotEndItForTheOthers(t *testing.T) {
	h := &patient{directHelper{namesHelper: namesHelper{own: map[string]string{}}, snapshot: `{"clients":[{"name":"pc","ip":"10.8.0.2","enabled":true,"pubkey":"A"}]}`}}
	dir := t.TempDir()
	op := NewOpContext(config.Config{State: dir, ActionLog: filepath.Join(dir, "actions.log")}, h)
	gone, hangUp := context.WithCancel(t.Context())
	hangUp()
	AppStatus(gone, op, false)
	now := AppStatus(t.Context(), op, false)
	if missing, _ := now["missing"].([]string); len(missing) > 0 || len(rows(now["devices"])) != 1 {
		t.Errorf("missing: %v, and the devices: %v", missing, now["devices"])
	}
	synctest.Test(t, func(t *testing.T) { // but it does not go on for ever
		c, began := &Cache{}, time.Now()
		c.Get(t.Context(), "x", time.Minute, func(ctx context.Context) (map[string]any, error) { <-ctx.Done(); return nil, ctx.Err() })
		if took := time.Since(began); took != fetchFor {
			t.Errorf("it took %s", took)
		}
	})
}

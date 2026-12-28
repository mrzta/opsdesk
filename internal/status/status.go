// Package status ports opsdesk/services/status.py.
// It caches the helper's `snapshot` (4 s default) and `status` (30 s default)
// responses so polling tabs share one call, and drops the cache after changes.
package status

import (
	"context"
	"sync"
	"time"

	"github.com/mrzta/opsdesk/internal/helper"
)

const (
	DefaultSnapshotTTL = 4 * time.Second
	DefaultStatusTTL   = 30 * time.Second
)

// Service caches WireGuard snapshot and status responses from the root helper.
type Service struct {
	Helper      helper.Client
	SnapshotTTL time.Duration
	StatusTTL   time.Duration
	Now         func() time.Time

	mu       sync.Mutex
	snapAt   time.Time
	snapData map[string]any
	statAt   time.Time
	statData map[string]any
}

// New constructs a Service with Python's defaults (4 s snapshot, 30 s status).
func New(hc helper.Client) *Service {
	return &Service{
		Helper:      hc,
		SnapshotTTL: DefaultSnapshotTTL,
		StatusTTL:   DefaultStatusTTL,
		Now:         time.Now,
	}
}

func (s *Service) now() time.Time {
	if s.Now == nil {
		return time.Now()
	}
	return s.Now()
}

// Snapshot calls helper "snapshot" and caches it for SnapshotTTL.
// Failures are returned and not cached.
func (s *Service) Snapshot(ctx context.Context) (map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ttl := s.SnapshotTTL
	if ttl <= 0 {
		ttl = DefaultSnapshotTTL
	}
	if s.snapData != nil && s.now().Sub(s.snapAt) < ttl {
		return s.snapData, nil
	}
	if s.Helper == nil {
		return nil, &helper.HelperError{Message: "helper not configured"}
	}
	var data map[string]any
	if err := s.Helper.JSON(ctx, &data, "snapshot"); err != nil {
		return nil, err
	}
	s.snapAt = s.now()
	s.snapData = data
	return data, nil
}

// Drop clears the cached snapshot (called after mutating requests).
func (s *Service) Drop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.snapAt = time.Time{}
	s.snapData = nil
}

// FindClient returns the snapshot client record for name, or nil if absent.
func (s *Service) FindClient(ctx context.Context, name string) (map[string]any, error) {
	snap, err := s.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	raw, _ := snap["clients"].([]any)
	for _, item := range raw {
		if m, ok := item.(map[string]any); ok {
			if n, _ := m["name"].(string); n == name {
				return m, nil
			}
		}
	}
	return nil, nil
}

// Status calls helper "status" and caches it for StatusTTL.
func (s *Service) Status(ctx context.Context) map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	ttl := s.StatusTTL
	if ttl <= 0 {
		ttl = DefaultStatusTTL
	}
	if s.statData != nil && s.now().Sub(s.statAt) < ttl {
		return s.statData
	}
	if s.Helper == nil {
		return map[string]any{}
	}
	var st map[string]any
	if err := s.Helper.JSON(ctx, &st, "status"); err != nil {
		return map[string]any{}
	}
	s.statAt = s.now()
	s.statData = st
	return st
}

// Remember keeps an answer to "status" that somebody else asked for.
func (s *Service) Remember(st map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.statAt, s.statData = s.now(), st
}

// DropStatus clears the cached status response.
func (s *Service) DropStatus() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.statAt = time.Time{}
	s.statData = nil
}

// InterfaceSince returns the epoch when the WireGuard interface last came up, or 0.
func (s *Service) InterfaceSince(ctx context.Context) int64 {
	st := s.Status(ctx)
	switch v := st["since"].(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	case int:
		return int64(v)
	default:
		return 0
	}
}

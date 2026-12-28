package core

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type fakeHelper struct {
	data any
	err  error
}

func (f fakeHelper) Call(context.Context, []string, []byte) ([]byte, error) {
	if f.err != nil {
		return nil, f.err
	}
	return json.Marshal(f.data)
}

func (f fakeHelper) JSON(_ context.Context, dst any, _ ...string) error {
	if f.err != nil {
		return f.err
	}
	raw, err := json.Marshal(f.data)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}

func intPtr(v int) *int    { return &v }
func boolPtr(v bool) *bool { return &v }

func TestHealthStatus(t *testing.T) {
	tests := []struct {
		name      string
		helper    fakeHelper
		wantState string
		wantLabel string
		wantSub   string
	}{
		{
			name: "interface up with port and single peer",
			helper: fakeHelper{data: HelperStatus{
				Active: "active", Unit: "wg-quick@wg0", Interface: "up", Port: 51820, PeerCount: intPtr(1), IPForward: boolPtr(true),
			}},
			wantState: "ok", wantLabel: "WireGuard up", wantSub: "1 peer",
		},
		{
			name: "interface up with multiple peers",
			helper: fakeHelper{data: HelperStatus{
				Active: "active", Unit: "wg-quick@wg0", Interface: "up", Port: 51820, PeerCount: intPtr(3),
			}},
			wantState: "ok", wantLabel: "WireGuard up", wantSub: "3 peers",
		},
		{
			name: "ip forward disabled warns",
			helper: fakeHelper{data: HelperStatus{
				Active: "active", Unit: "wg-quick@wg0", Interface: "up", IPForward: boolPtr(false),
			}},
			wantState: "warn", wantLabel: "No internet for clients", wantSub: "net.ipv4.ip_forward = 0",
		},
		{
			name: "interface down",
			helper: fakeHelper{data: HelperStatus{
				Active: "active", Unit: "wg-quick@wg0", Interface: "down",
			}},
			wantState: "down", wantLabel: "WireGuard down", wantSub: "interface down",
		},
		{
			name:      "helper error returns unknown",
			helper:    fakeHelper{err: errors.New("socket missing")},
			wantState: "unknown", wantLabel: "Status unknown", wantSub: "socket missing",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := HealthStatus(context.Background(), OpContext{Helper: tc.helper})
			if got.State != tc.wantState || got.Label != tc.wantLabel || !strings.Contains(got.Detail, tc.wantSub) {
				t.Fatalf("got %+v, want state=%q label=%q detail containing %q", got, tc.wantState, tc.wantLabel, tc.wantSub)
			}
		})
	}
}

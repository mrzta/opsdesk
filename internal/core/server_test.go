package core

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

type dispatchHelper struct {
	replies map[string]any
	errs    map[string]error
}

func (d dispatchHelper) Call(_ context.Context, argv []string, _ []byte) ([]byte, error) {
	cmd := ""
	if len(argv) > 0 {
		cmd = argv[0]
	}
	if err := d.errs[cmd]; err != nil {
		return nil, err
	}
	return json.Marshal(d.replies[cmd])
}

func (d dispatchHelper) JSON(ctx context.Context, dst any, argv ...string) error {
	raw, err := d.Call(ctx, argv, nil)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}

func TestServerOps(t *testing.T) {
	h := dispatchHelper{
		replies: map[string]any{
			"status":            map[string]any{"active": "active", "interface": "up"},
			"info":              map[string]any{"iface": "wg1"},
			"net-status":        map[string]any{"lan_access": true, "c2c_source": "wg0.conf", "client_to_client": false},
			"cert-status":       map[string]any{"present": true},
			"server-dns-status": map[string]any{"via_local": true, "nameservers": []string{"127.0.0.1"}},
			"dns-status":        map[string]any{"running": true},
		},
		errs: map[string]error{},
	}
	op := OpContext{Helper: h}

	st := ServerStatus(context.Background(), op)
	if st["unit"] != "wg-quick@wg1" {
		t.Fatalf("unit = %v, want wg-quick@wg1", st["unit"])
	}

	netSt := NetStatus(context.Background(), op)
	if netSt["client_to_client"] != true {
		t.Fatalf("expected client_to_client forced true when c2c_source=wg0.conf, got %v", netSt["client_to_client"])
	}

	certSt := CertStatus(context.Background(), op)
	if certSt["present"] != true {
		t.Fatalf("cert present = %v, want true", certSt["present"])
	}

	dnsSt := DNSStatus(context.Background(), op)
	if dnsSt["running"] != true {
		t.Fatalf("dns running = %v, want true", dnsSt["running"])
	}

	errOp := OpContext{Helper: dispatchHelper{errs: map[string]error{"net-status": errors.New("boom")}}}
	fb := NetStatus(context.Background(), errOp)
	if fb["error"] != "boom" || fb["c2c_source"] != "off" {
		t.Fatalf("unexpected fallback: %v", fb)
	}
}

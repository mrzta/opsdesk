package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestVPNCalls(t *testing.T) {
	const token = "odk_0123456789012345678901234567890123456789012"
	status, answer := 200, `{"settings":{"addresses":["10.8.0.9/32"],"server":{"endpoint":"vpn.example.com:51820"}},"token":"t"}`
	var got string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = r.Method + " " + r.URL.Path + " " + r.Header.Get("Authorization") + " " + string(body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, answer)
	}))
	defer srv.Close()
	pin := sha256.Sum256(srv.Certificate().Raw)
	c, err := New(Settings{Address: srv.URL, PinSHA256: hex.EncodeToString(pin[:])}, token)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	r, err := c.VPNPrepare(ctx, "KEY")
	if err != nil || r.Settings.Server.Endpoint != "vpn.example.com:51820" || got != "POST /api/agent/vpn/prepare Bearer "+token+` {"public_key":"KEY"}` {
		t.Fatal(r, err, got)
	}
	if r, err = c.VPNJoin(ctx, "KEY", "CODE"); err != nil || r.Token != "t" || strings.Contains(got, token) || !strings.Contains(got, "/pc/join") {
		t.Fatal("join: ", err, got)
	}
	if err := c.Reach(ctx); err != nil || got != "GET /  " {
		t.Errorf("reach: %v, sent %q", err, got)
	}
	// To the server's own place in the VPN, for a name that nobody can look up now. Its certificate still counts.
	named, err := New(Settings{Address: "https://example.com:1", PinSHA256: hex.EncodeToString(pin[:])}, token)
	if err != nil {
		t.Fatal(err)
	}
	named.At(srv.Listener.Addr().String())
	if err := named.Reach(ctx); err != nil {
		t.Error("not reached at its own place:", err)
	}
	// A no is final; a server that is busy or broken is asked again.
	for code, final := range map[int]bool{403: true, 409: true, 429: false, 502: false} {
		status, answer = code, `{"ok":false,"error":{"code":"refused","message":"not through the new connection"}}`
		err := c.VPNConfirm(ctx, "KEY")
		var no *VPNError
		if err == nil || errors.As(err, &no) != final || final && no.Status != code || !strings.Contains(err.Error(), "not through") {
			t.Errorf("%d: %v", code, err)
		}
	}
	status, answer = 200, `{"settings":"`+strings.Repeat("x", 70<<10)+`"}`
	if _, err := c.VPNSettings(ctx); err == nil {
		t.Error("an answer over the limit was accepted")
	}
}

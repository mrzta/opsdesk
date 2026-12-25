package core

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSetExit(t *testing.T) {
	calls, status, answer := 0, 200, `{"ok":true,"result":{"new_config":true,"address":"203.0.113.7"}}`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		body, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/ops/app.set_exit" || string(body) != `{"exit":"home"}` {
			t.Errorf("got %s %s %s", r.Method, r.URL.Path, body)
		}
		if status == 307 {
			w.Header().Set("Location", "/api/v1/ops/app.set_exit")
		}
		w.WriteHeader(status)
		fmt.Fprint(w, answer)
	}))
	defer srv.Close()
	c, err := New(Settings{Address: srv.URL, PinSHA256: certFingerprint(srv.Certificate())}, "token")
	if err != nil {
		t.Fatal(err)
	}
	if nc, at, err := c.SetExit(context.Background(), "home"); err != nil || !nc || at != "203.0.113.7" {
		t.Fatal(nc, at, err)
	}
	for _, bad := range []struct {
		status int
		answer string
	}{{200, `{"ok":false,"error":{"message":"No."}}`}, {401, ""}, {503, "busy"}, {307, ""}} {
		status, answer, calls = bad.status, bad.answer, 0
		if _, _, err := c.SetExit(context.Background(), "home"); err == nil || calls != 1 {
			t.Errorf("%d: err=%v calls=%d", bad.status, err, calls)
		}
	}
}

package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"crypto/sha256"
	"encoding/hex"
)

func TestJoin(t *testing.T) {
	status, answer, asked := 200, `{"ok":true,"result":{"device":"pc","person":"anna","config":"[Interface]"}}`, map[string]string{}
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/people/join" {
			t.Error(r.Method, r.URL)
		}
		_ = json.NewDecoder(r.Body).Decode(&asked)
		w.WriteHeader(status)
		fmt.Fprint(w, answer)
	}))
	defer s.Close()
	sum := sha256.Sum256(s.Certificate().Raw)
	pin := hex.EncodeToString(sum[:])
	conf, where, err := Join(t.Context(), s.URL, pin, "token", " Anna", "LENOVO", "m1")
	if err != nil || conf != "[Interface]" || where.Address != s.URL || where.PinSHA256 != pin {
		t.Errorf("%q %+v %v", conf, where, err)
	}
	if asked["token"] != "token" || asked["device"] != "LENOVO" || asked["machine"] != machineOf("anna", "m1") || len(asked["machine"]) != 32 {
		t.Errorf("%v", asked)
	}
	// A server from before this, and a real no.
	for _, c := range []struct {
		status int
		answer string
		old    bool
	}{
		{400, `{"ok":false,"error":{"code":"bad_request","message":"CSRF token missing or invalid"}}`, true},
		{404, `{"ok":false,"error":{"code":"not_found","message":"Not found."}}`, true},
		{401, `{"error":"login required"}`, true},
		{410, `{"ok":false,"error":{"code":"ended","message":"This invitation has expired. Ask for a new one."}}`, false},
		{409, `{"ok":false,"error":{"code":"limit_reached","message":"You have 10 devices already."}}`, false},
	} {
		status, answer = c.status, c.answer
		if _, _, err := Join(t.Context(), s.URL, pin, "token", "anna", "pc", "m1"); err == nil || errors.Is(err, ErrNoJoin) != c.old {
			t.Errorf("%d: %v", c.status, err)
		}
	}
	// Another server gets nothing.
	asked = map[string]string{}
	if _, _, err := Join(t.Context(), s.URL, hex.EncodeToString(make([]byte, 32)), "token", "anna", "pc", "m1"); err == nil || len(asked) != 0 {
		t.Errorf("the token went to another certificate: %v %v", err, asked)
	}
}

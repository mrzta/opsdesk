package core

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The same as in internal/people/people_test.go of the server, and in the phone app's PersonTest.kt.
func TestTheProofIsTheServers(t *testing.T) {
	h := hello{ID: "00112233445566778899aabbccddeeff", Salt: "AAECAwQFBgcICQoLDA0ODw==", Rounds: 100_000, Nonce: "c2VydmVyLW5vbmNl"}
	proof, want, err := prove(" Anna ", "abcd-efgh jkmn-pqrs", "app-nonce-0123456789", h, "trusted")
	text := base64.StdEncoding.EncodeToString
	if err != nil || text(proof) != "RjmPZ2DGygQNznq2pg1MkfgHiKRuSFWOAs4q9OKGcdo=" || text(want) != "L/BU8VMYpmfLk1+Swyw+uqpdHdNh10UNyNYt7kr2tAk=" {
		t.Errorf("%v %s %s", err, text(proof), text(want))
	}
	h.Rounds = 1000
	if _, _, err := prove("anna", "x", "n", h, "trusted"); err == nil {
		t.Error("a server can ask for a proof that is easy to guess from")
	}
}

func TestSigningIn(t *testing.T) {
	var asked map[string]string
	sent, key, answer, status := "", "", "", http.StatusOK
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := map[string]string{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		for _, v := range body {
			sent += v + "\n"
		}
		switch r.URL.Path {
		case "/api/v1/people/hello":
			asked = body
			_, _ = w.Write([]byte(`{"ok":true,"result":{"id":"1","salt":"AAECAwQFBgcICQoLDA0ODw==","rounds":100000,"nonce":"n"}}`))
		case "/api/v1/people/login":
			key = body["key"]
			if answer != "" {
				w.WriteHeader(status)
				_, _ = w.Write([]byte(answer))
				return
			}
			_, want, _ := prove("anna", "ABCDEFGHJKMN", asked["nonce"], hello{"1", "AAECAwQFBgcICQoLDA0ODw==", 100_000, "n"}, asked["bound"])
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]string{"config": "[Interface]", "proof": base64.StdEncoding.EncodeToString(want)}})
		}
	}))
	defer s.Close()
	in := func() (string, Settings, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		return SignIn(ctx, s.URL, "Anna", "abcd-efgh-jkmn", "PC", "this-pc-guid")
	}
	conf, where, err := in()
	if err != nil || !ownKeyIn(conf, key) || where.Address != s.URL || len(where.PinSHA256) != 64 || asked["bound"] != where.PinSHA256 {
		t.Fatalf("%q %+v %v", conf, where, err)
	}
	// Long ones: a key that was made for this run has four letters of a short password in it once in a while.
	if strings.Contains(strings.ToUpper(sent), "ABCDEFGHJKMN") || strings.Contains(sent, "this-pc-guid") {
		t.Errorf("the password or this PC's own number is sent:\n%s", sent)
	}
	for _, c := range []struct {
		status       int
		answer, says string
	}{
		{403, `{"ok":false,"error":{"code":"wrong_login","message":"Wrong name or password."}}`, "Wrong name or password."},
		{401, `{"ok":false,"error":{"code":"unauthorized","message":"Sign in."}}`, errOlder.Error()},
		{404, `not found`, errOlder.Error()},
		{500, `oops`, "could not do it now"},
		{200, `{"ok":true,"result":{"config":"[Interface]","proof":"AAAA"}}`, errPosing.Error()},
	} {
		status, answer = c.status, c.answer
		if conf, _, err := in(); conf != "" || err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%d %s: %q %v", c.status, c.answer, conf, err)
		}
	}
}

package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mrzta/opsdesk/internal/people"
)

// box is a VPN server in memory: its devices, and which of them are on.
type box struct {
	mu      sync.Mutex
	devices []map[string]any
	online  map[string]bool
}

func (b *box) Call(_ context.Context, argv []string, _ []byte) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	at := func(name string) int {
		return slices.IndexFunc(b.devices, func(d map[string]any) bool { return d["name"] == name })
	}
	switch argv[0] {
	case "snapshot":
		peers := []map[string]any{}
		for _, d := range b.devices {
			if b.online[d["name"].(string)] {
				peers = append(peers, map[string]any{"pubkey": d["pubkey"], "handshake": time.Now().Unix(), "endpoint": "203.0.113.5:1", "rx": 1, "tx": 1})
			}
		}
		return json.Marshal(map[string]any{"interface": map[string]any{"name": "wg0", "up": true}, "clients": b.devices, "peers": peers})
	case "add":
		if at(argv[1]) >= 0 {
			return nil, errors.New("it is there")
		}
		b.devices = append(b.devices, map[string]any{"name": argv[1], "pubkey": "PUB-" + argv[1], "ip": "10.8.0.9", "enabled": true, "created": 1})
	case "conf":
		if at(argv[1]) < 0 {
			return nil, errors.New("not there")
		}
		return []byte("[Interface]\nPrivateKey = SECRET-" + argv[1] + "\n"), nil
	case "on", "off":
		if i := at(argv[1]); i >= 0 {
			b.devices[i]["enabled"] = argv[0] == "on"
		}
	case "remove":
		if i := at(argv[1]); i >= 0 {
			b.devices = slices.Delete(b.devices, i, i+1)
		}
	default:
		return []byte("{}"), nil
	}
	return []byte(`{"ok":true}`), nil
}

func (b *box) names() (all []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, d := range b.devices {
		if n := d["name"].(string); d["enabled"] == true {
			all = append(all, n)
		} else {
			all = append(all, n+" off")
		}
	}
	return all
}

// app is what the apps do: a stranger's requests, with nothing but the name and the password.
func app(t *testing.T, s *Server, name, password, device, machine string) (status int, conf string) {
	t.Helper()
	post := func(at string, body map[string]string) (int, map[string]any) {
		data, _ := json.Marshal(body)
		r, w := httptest.NewRequest(http.MethodPost, at, strings.NewReader(string(data))), httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		var out struct{ Result map[string]any }
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		if w.Header().Get("Set-Cookie") != "" {
			t.Error("a login for the apps gets a session")
		}
		return w.Code, out.Result
	}
	const nonce = "0123456789abcdef0123456789abcdef"
	code, h := post("/api/v1/people/hello", map[string]string{"name": name, "nonce": nonce, "bound": "trusted"})
	if code != http.StatusOK {
		return code, ""
	}
	hello := people.Hello{ID: h["id"].(string), Salt: h["salt"].(string), Rounds: int(h["rounds"].(float64)), Nonce: h["nonce"].(string)}
	proof, want, err := people.Prove(name, password, nonce, hello, "trusted")
	if err != nil {
		t.Fatal(err)
	}
	code, got := post("/api/v1/people/login", map[string]string{"name": name, "id": hello.ID, "proof": base64.StdEncoding.EncodeToString(proof), "device": device, "machine": machine})
	if code == http.StatusOK && got["proof"] != base64.StdEncoding.EncodeToString(want) {
		t.Error("the server does not prove that it knows the password")
	}
	conf, _ = got["config"].(string)
	return code, conf
}

func TestPeopleConnect(t *testing.T) {
	b := &box{online: map[string]bool{}}
	s := serverWith(t, b, 8, 1, "")
	op := func(id, in string) map[string]any {
		t.Helper()
		got, err := s.Registry.Execute(t.Context(), id, s.OpContext, json.RawMessage(in))
		if err != nil {
			t.Fatalf("%s %s: %v", id, in, err)
		}
		out, _ := got.(map[string]any)
		s.Fresh()
		return out
	}
	password, _ := op("people.add", `{"name":"anna"}`)["password"].(string)

	gets := func(when, name, password, device, machine, want string) {
		t.Helper()
		if code, conf := app(t, s, name, password, device, machine); conf != "[Interface]\nPrivateKey = SECRET-"+want+"\n" {
			t.Errorf("%s: %d %q", when, code, conf)
		}
		s.Fresh()
	}
	refused := func(when, name, password, machine string) {
		t.Helper()
		if code, conf := app(t, s, name, password, "x", machine); code != http.StatusForbidden || conf != "" {
			t.Errorf("%s: %d", when, code)
		}
	}
	on := func(when string, want ...string) {
		t.Helper()
		if got := b.names(); !slices.Equal(got, want) {
			t.Errorf("%s: %v", when, got)
		}
	}
	gets("the first PC", "anna", password, "LENOVO", "m1", "LENOVO")
	b.online["LENOVO"] = true
	gets("a second PC of the same name", " Anna", strings.ToLower(password), "lenovo", "m2", "lenovo-2")
	gets("the first one again, while it is on", "anna", password, "LENOVO", "m1", "LENOVO")
	gets("the first one with a new name", "anna", password, "study", "m1", "LENOVO")
	other, _ := op("people.add", `{"name":"bob"}`)["password"].(string)
	gets("somebody else at the first PC", "bob", other, "LENOVO", "m1", "LENOVO-3")
	gets("a name that is no name", "bob", other, "Zoë's Téléphone (perso) 2026", "m3", "Zo-s-T-l-phone")
	refused("another one's password", "anna", other, "m1")
	refused("the admin's name", "admin", password, "m1")

	// One device that the admin switched off, then all of a person's, and on again: that one stays off.
	op("clients.disable", `{"name":"lenovo-2"}`)
	refused("a device that is switched off", "anna", password, "m2")
	op("people.switch", `{"name":"anna","on":false}`)
	on("switched off", "LENOVO off", "lenovo-2 off", "LENOVO-3", "Zo-s-T-l-phone")
	refused("somebody who is switched off", "anna", password, "m1")
	op("people.switch", `{"name":"anna","on":true}`)
	on("switched on", "LENOVO", "lenovo-2 off", "LENOVO-3", "Zo-s-T-l-phone")
	list, _ := op("people.list", `{}`)["people"].([]map[string]any)
	if len(list) != 2 || len(list[0]["devices"].([]map[string]any)) != 2 || list[0]["on"] != true || list[0]["seen"] == int64(0) {
		t.Errorf("listed: %v", list)
	}

	// A device that was removed, and another one that is called the same now: that is not theirs.
	op("clients.remove", `{"name":"LENOVO","confirm":"LENOVO"}`)
	op("clients.add", `{"name":"LENOVO","profile":"full","expiry":"never"}`)
	gets("after its device was removed", "anna", password, "LENOVO", "m1", "LENOVO-4")
	op("people.remove", `{"name":"anna"}`)
	on("removed", "LENOVO-3", "Zo-s-T-l-phone", "LENOVO")
	refused("somebody who is removed", "anna", password, "m1")

	// No more devices than one person may have. One that is there already still gets in.
	for i := range 10 {
		code, _ := app(t, s, "bob", other, "pc", fmt.Sprint("more ", i))
		if s.Fresh(); (code == http.StatusOK) != (i < 8) {
			t.Errorf("device %d: %d", i+3, code)
		}
	}
	gets("with all devices in use", "bob", other, "LENOVO", "m1", "LENOVO-3")
}

func TestGuessingAPersonsPassword(t *testing.T) {
	s := serverWith(t, &box{online: map[string]bool{}}, 8, 1, "")
	if _, err := s.People.Add("anna"); err != nil {
		t.Fatal(err)
	}
	checked := 0
	for range 12 {
		if code, _ := app(t, s, "anna", "AAAA-BBBB-CCCC-DDDD", "x", "m"); code == http.StatusForbidden {
			checked++
		}
	}
	if checked > 5 {
		t.Errorf("%d guesses were checked", checked)
	}
}

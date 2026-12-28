package core

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mrzta/opsdesk/internal/pia"
	"github.com/mrzta/opsdesk/internal/secretbox"
)

type linkHelper struct {
	lost int
	sets []map[string]string
}

func (h *linkHelper) Call(_ context.Context, argv []string, stdin []byte) ([]byte, error) {
	if argv[0] != "provider-set" || strings.Contains(strings.Join(argv, " "), "=") {
		return nil, errors.New("not expected: " + strings.Join(argv, " "))
	}
	var link map[string]string
	err := json.Unmarshal(stdin, &link)
	h.sets = append(h.sets, link)
	return nil, err
}

func (h *linkHelper) JSON(_ context.Context, dst any, _ ...string) error {
	text, _ := json.Marshal(map[string]any{"nodes": []any{map[string]any{"name": "PIA-UK", "provider": "pia", "lost": h.lost}}})
	return json.Unmarshal(text, dst)
}

func TestALostProviderIsConnectedAgain(t *testing.T) {
	dir, h, now := t.TempDir(), &linkHelper{lost: 119}, time.Unix(1_800_000_000, 0)
	p := NewProviders(filepath.Join(dir, "vpn-providers.json"), dir, false)
	var answer error
	asked := 0
	p.connect = func(_ context.Context, user, password, place, _ string) (pia.Link, error) {
		asked++
		if user != "p1" || password != "word" || place != "uk" {
			t.Errorf("asked with %q %q", user, place)
		}
		return pia.Link{Pub: "P", Endpoint: "192.0.2.1:1337"}, answer
	}
	sealed, err := secretbox.Seal("word", piaPurpose, dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.save(providerData{Links: map[string]*savedLink{"PIA-UK": {Kind: "pia", Place: "uk"}}, PIA: &savedAccount{"p1", sealed}}); err != nil {
		t.Fatal(err)
	}
	step := func(wait time.Duration, wantAsked int, wantNote string) {
		t.Helper()
		now = now.Add(wait)
		if _, err := p.RenewLost(context.Background(), h, now); err != nil {
			t.Fatal(err)
		}
		if note := p.notes()["PIA-UK"]; asked != wantAsked || note != wantNote {
			t.Errorf("asked %d times, note %q", asked, note)
		}
	}
	step(0, 0, "") // not lost for long enough
	h.lost = 120
	step(0, 1, "")
	if len(h.sets) != 1 || h.sets[0]["pub"] != "P" || len(h.sets[0]["key"]) != 44 {
		t.Errorf("the helper got %v", h.sets)
	}
	step(299*time.Second, 1, "")
	answer = &pia.Error{Text: "Refused.", Refused: true}
	step(time.Second, 2, "Refused.")
	step(refusedWait*time.Second-time.Second, 2, "Refused.") // more tries could lock the account
	step(time.Second, 3, "Refused.")
	h.lost = 0
	step(0, 3, "")
}

func TestADirectConnectionNeedsAnAccountAndARealKey(t *testing.T) {
	dir := t.TempDir()
	p := NewProviders(filepath.Join(dir, "vpn-providers.json"), dir, false)
	d := providerData{Links: map[string]*savedLink{"PIA": {Kind: "pia", Place: "uk"}, "office": {Kind: "file"}}}
	if err := p.save(d); err != nil {
		t.Fatal(err)
	}
	if !d.direct("PIA") || d.direct("office") || d.direct("nowhere") {
		t.Error("only an account's exit can be reached without this server")
	}
	good := "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	for _, key := range []string{"", "bad", good + "\n", good} { // the last one: no account saved
		if _, err := p.connectDirectly(context.Background(), "PIA", key); err == nil {
			t.Errorf("%q was accepted", key)
		}
	}
	for _, step := range []struct{ device, node string }{{"phone", "PIA"}, {"nas", "office"}, {"phone", ""}} {
		if err := p.setDirect(step.device, step.node); err != nil {
			t.Fatal(err)
		}
	}
	if got := p.DirectExits(); len(got) != 1 || got["nas"] != "office" {
		t.Errorf("%v", got)
	}
}

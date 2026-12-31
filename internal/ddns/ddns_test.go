package ddns

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	goodToken = "cf_0123456789abcdefghijklmnopqrstuv"
	zoneID    = "0123456789abcdef0123456789abcdef"
)

// cloud is Cloudflare: the address it sees, and one zone with its records.
type cloud struct {
	*httptest.Server
	mu      sync.Mutex
	seen    string
	records []map[string]any
	calls   []string
	deny    bool
}

func newCloud(t *testing.T) *cloud {
	t.Helper()
	c := &cloud{seen: "203.0.113.7"}
	answer := func(w http.ResponseWriter, status int, result any, problem string) {
		out := map[string]any{"success": problem == "", "errors": []any{}, "result": result}
		if problem != "" {
			out["errors"] = []any{map[string]any{"code": 9109, "message": problem}}
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(out)
	}
	c.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if r.URL.Path == "/trace" {
			fmt.Fprintf(w, "fl=1\nh=1.1.1.1\nip=%s\nts=1\n", c.seen)
			return
		}
		c.calls = append(c.calls, r.Method+" "+r.URL.Path)
		if r.Header.Get("Authorization") != "Bearer "+goodToken || c.deny {
			answer(w, http.StatusForbidden, nil, "Authentication error for "+strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
			return
		}
		records := "/zones/" + zoneID + "/dns_records"
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			found := []any{}
			if r.URL.Query().Get("name") == "example.com" {
				found = append(found, map[string]any{"id": zoneID, "name": "example.com"})
			}
			answer(w, 200, found, "")
		case r.Method == http.MethodGet && r.URL.Path == records:
			found := []any{}
			for _, rec := range c.records {
				if rec["type"] == r.URL.Query().Get("type") && rec["name"] == r.URL.Query().Get("name") {
					found = append(found, rec)
				}
			}
			answer(w, 200, found, "")
		case r.Method == http.MethodPost && r.URL.Path == records:
			rec := map[string]any{}
			_ = json.NewDecoder(r.Body).Decode(&rec)
			rec["id"] = fmt.Sprintf("%032x", len(c.records)+1)
			c.records = append(c.records, rec)
			answer(w, 200, rec, "")
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, records+"/"):
			change := map[string]any{}
			_ = json.NewDecoder(r.Body).Decode(&change)
			for _, rec := range c.records {
				if rec["id"] == strings.TrimPrefix(r.URL.Path, records+"/") {
					for k, v := range change {
						rec[k] = v
					}
					answer(w, 200, rec, "")
					return
				}
			}
			answer(w, 404, nil, "Record does not exist.")
		default:
			answer(w, 404, nil, "No route for that URI")
		}
	}))
	t.Cleanup(c.Close)
	return c
}

func (c *cloud) changes() (out []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, call := range c.calls {
		if !strings.HasPrefix(call, "GET ") {
			out = append(out, call)
		}
	}
	return out
}

func (c *cloud) updater(names ...string) (*updater, *strings.Builder) {
	said := &strings.Builder{}
	u := newUpdater(Config{Token: goodToken, Names: names, API: c.URL, Seen4: c.URL + "/trace", Seen6: c.URL + "/trace",
		Log: func(format string, a ...any) { fmt.Fprintf(said, format+"\n", a...) }})
	return u, said
}

func TestTheNameFollowsTheAddress(t *testing.T) {
	c := newCloud(t)
	u, said := c.updater("vpn.home.example.com")
	now := time.Now()
	u.now = func() time.Time { return now }
	// There is no record yet: it is made, without Cloudflare's proxy, which only passes web pages on.
	if !u.Once(t.Context()) || len(c.records) != 1 {
		t.Fatalf("%v %s", c.records, said)
	}
	made := c.records[0]
	if made["type"] != "A" || made["name"] != "vpn.home.example.com" || made["content"] != "203.0.113.7" || made["proxied"] != false || made["ttl"] != float64(newTTL) {
		t.Errorf("%v", made)
	}
	// While nothing changes Cloudflare's API is left alone.
	before := len(c.calls)
	for range 5 {
		now = now.Add(5 * time.Minute)
		if !u.Once(t.Context()) {
			t.Fatal(said)
		}
	}
	if len(c.calls) != before {
		t.Errorf("asked again: %v", c.calls[before:])
	}
	// A new address: only the address of the record changes, and what the owner chose there stays.
	made["ttl"], made["comment"] = float64(300), "mine"
	c.seen = "198.51.100.9"
	if !u.Once(t.Context()) || made["content"] != "198.51.100.9" || made["ttl"] != float64(300) || made["comment"] != "mine" || len(c.records) != 1 {
		t.Errorf("%v %s", made, said)
	}
	if got := c.changes(); len(got) != 2 || !strings.HasPrefix(got[1], "PATCH ") {
		t.Errorf("%v", got)
	}
	// Somebody changes the record by hand: within the hour it is right again.
	made["content"] = "192.0.2.1"
	now = now.Add(again + time.Minute)
	if !u.Once(t.Context()) || made["content"] != "198.51.100.9" {
		t.Errorf("%v", made)
	}
	if !strings.Contains(said.String(), "is now 198.51.100.9") || strings.Contains(said.String(), goodToken) {
		t.Errorf("said: %s", said)
	}
}

// A wrong answer about the address must not take the name away from the server.
func TestOnlyAnAddressOfTheInternet(t *testing.T) {
	c := newCloud(t)
	u, said := c.updater("vpn.example.com")
	for _, wrong := range []string{"", "10.0.0.5", "192.168.1.1", "100.64.0.1", "127.0.0.1", "0.0.0.0", "2001:db8::1", "::ffff:203.0.113.7", "203.0.113.7.evil", "fe80::1%eth0"} {
		c.seen = wrong
		if u.Once(t.Context()) || len(c.calls) != 0 {
			t.Errorf("%q: %v", wrong, c.calls)
		}
	}
	if strings.Count(said.String(), "\n") != 1 { // said when it began, not every minute
		t.Errorf("said: %s", said)
	}
	c.seen = "203.0.113.7"
	if !u.Once(t.Context()) || !strings.Contains(said.String(), "it works again") {
		t.Errorf("said: %s", said)
	}
	// The other kind is asked for only when it is wanted, and gets its own record.
	u.IPv6 = true
	c.seen = "2606:4700::1"
	u.Once(t.Context()) // IPv4 has no answer now, IPv6 has
	if len(c.records) != 2 || c.records[1]["type"] != "AAAA" || c.records[1]["content"] != "2606:4700::1" || c.records[0]["content"] != "203.0.113.7" {
		t.Errorf("%v", c.records)
	}
}

func TestWhatIsNotChanged(t *testing.T) {
	c := newCloud(t)
	// A name in a zone that the token does not reach.
	u, said := c.updater("vpn.example.org")
	if u.Once(t.Context()) || len(c.changes()) != 0 || !strings.Contains(said.String(), "does not reach the zone") {
		t.Errorf("%v %s", c.changes(), said)
	}
	// Two records with the name: it can not know which one is the server.
	c.records = []map[string]any{
		{"id": strings.Repeat("a", 32), "type": "A", "name": "vpn.example.com", "content": "192.0.2.1"},
		{"id": strings.Repeat("b", 32), "type": "A", "name": "vpn.example.com", "content": "192.0.2.2"},
	}
	u, said = c.updater("vpn.example.com")
	if u.Once(t.Context()) || len(c.changes()) != 0 || !strings.Contains(said.String(), "2 A records") {
		t.Errorf("%v %s", c.changes(), said)
	}
	// Behind the proxy the VPN does not work: it says so, and still keeps the address right.
	c.records = []map[string]any{{"id": strings.Repeat("a", 32), "type": "A", "name": "vpn.example.com", "content": "192.0.2.1", "proxied": true}}
	u, said = c.updater("vpn.example.com")
	if !u.Once(t.Context()) || c.records[0]["content"] != "203.0.113.7" || c.records[0]["proxied"] != true || !strings.Contains(said.String(), "DNS only") {
		t.Errorf("%v %s", c.records, said)
	}
	// An id that would lead somewhere else in the API.
	c.records = []map[string]any{{"id": "../../user/tokens", "type": "A", "name": "vpn.example.com", "content": "192.0.2.1"}}
	c.calls = nil
	u, _ = c.updater("vpn.example.com")
	if u.Once(t.Context()) || len(c.changes()) != 0 {
		t.Errorf("%v", c.changes())
	}
	// A token that Cloudflare refuses: its words, without the token, and a try again later.
	c.deny = true
	u, said = c.updater("vpn.example.com")
	if u.Once(t.Context()) || !strings.Contains(said.String(), "Is the token still there") || strings.Contains(said.String(), goodToken) {
		t.Errorf("%s", said)
	}
	c.deny, c.records = false, nil
	if !u.Once(t.Context()) || len(c.records) != 1 {
		t.Errorf("%s", said)
	}
}

func TestTheTokenOnlyGoesToCloudflare(t *testing.T) {
	var got []string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = append(got, r.Header.Get("Authorization")) }))
	defer other.Close()
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/trace" {
			io.WriteString(w, "ip=203.0.113.7\n")
			return
		}
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer first.Close()
	if Once(t.Context(), Config{Token: goodToken, Names: []string{"vpn.example.com"}, API: first.URL, Seen4: first.URL + "/trace"}) || len(got) != 0 {
		t.Errorf("the token went along: %v", got)
	}
}

func TestSettings(t *testing.T) {
	file := func(name string) ([]byte, error) {
		if name == "/run/secrets/cloudflare_token" {
			return []byte(goodToken + "\n"), nil
		}
		return nil, errors.New("no such file")
	}
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	c, err := FromEnv(env(map[string]string{"DDNS_NAME": " VPN.Example.com. , nas.example.com", "CLOUDFLARE_API_TOKEN_FILE": "/run/secrets/cloudflare_token",
		"DDNS_IPV6": "1", "DDNS_EVERY": "10m"}), file)
	if err != nil || strings.Join(c.Names, " ") != "vpn.example.com nas.example.com" || c.Token != goodToken || !c.IPv6 || c.Every != 10*time.Minute {
		t.Fatalf("%+v %v", c, err)
	}
	if c, err := FromEnv(env(map[string]string{"DDNS_NAME": "vpn.example.com", "CLOUDFLARE_API_TOKEN": goodToken}), file); err != nil || c.Every != usual || c.IPv6 {
		t.Errorf("%+v %v", c, err)
	}
	for name, wrong := range map[string]map[string]string{
		"no name":      {"CLOUDFLARE_API_TOKEN": goodToken},
		"not a name":   {"DDNS_NAME": "https://vpn.example.com/x", "CLOUDFLARE_API_TOKEN": goodToken},
		"an address":   {"DDNS_NAME": "203.0.113.7", "CLOUDFLARE_API_TOKEN": goodToken},
		"no token":     {"DDNS_NAME": "vpn.example.com"},
		"no file":      {"DDNS_NAME": "vpn.example.com", "CLOUDFLARE_API_TOKEN_FILE": "/nowhere", "CLOUDFLARE_API_TOKEN": goodToken},
		"not a token":  {"DDNS_NAME": "vpn.example.com", "CLOUDFLARE_API_TOKEN": "a b\r\nX-Other: 1"},
		"too often":    {"DDNS_NAME": "vpn.example.com", "CLOUDFLARE_API_TOKEN": goodToken, "DDNS_EVERY": "1s"},
		"not a switch": {"DDNS_NAME": "vpn.example.com", "CLOUDFLARE_API_TOKEN": goodToken, "DDNS_IPV6": "maybe"},
	} {
		if _, err := FromEnv(env(wrong), file); err == nil || strings.Contains(err.Error(), goodToken) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// What did not work is tried again after a minute, and it ends when it is told to.
func TestRun(t *testing.T) {
	c := newCloud(t)
	c.deny = true
	var rests []time.Duration
	ctx, stop := context.WithCancel(t.Context())
	Run(ctx, Config{Token: goodToken, Names: []string{"vpn.example.com"}, API: c.URL, Seen4: c.URL + "/trace", Every: 5 * time.Minute,
		Sleep: func(d time.Duration) bool {
			rests = append(rests, d)
			c.mu.Lock()
			c.deny = false
			c.mu.Unlock()
			if len(rests) == 3 {
				stop()
			}
			return len(rests) < 3
		}})
	if len(rests) != 3 || rests[0] != shortest || rests[1] != 5*time.Minute || len(c.records) != 1 {
		t.Errorf("%v %v", rests, c.records)
	}
}

// Names of several zones, each with a token of its own, from a list in which the tokens are sealed.
func TestAListOfNames(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	other := "cf_ANOTHER789abcdefghijklmnopqrstuv"
	one, err := Seal(key, goodToken)
	two, err2 := Seal(key, other)
	again, _ := Seal(key, goodToken)
	if err != nil || err2 != nil || one == again || strings.Contains(one+two, goodToken) || strings.Contains(two, other) {
		t.Fatalf("%v %v %s %s", err, err2, one, again)
	}
	files := map[string]string{
		"/list": "# mine\nHome.Example.com,nas.example.com  " + one + "\n\nvpn.another.org\t" + two + "\n",
		"/key":  base64.StdEncoding.EncodeToString(key) + "\n",
	}
	read := func(name string) ([]byte, error) {
		if text, ok := files[name]; ok {
			return []byte(text), nil
		}
		return nil, errors.New("no such file")
	}
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	c, err := FromEnv(env(map[string]string{"DDNS_LIST": "/list", "DDNS_KEY_FILE": "/key"}), read)
	if err != nil || strings.Join(c.Names, " ") != "home.example.com nas.example.com vpn.another.org" ||
		c.tokenFor("nas.example.com") != goodToken || c.tokenFor("vpn.another.org") != other {
		t.Fatalf("%+v %v", c.Names, err)
	}
	// A name beside the list has the token of the environment.
	c, err = FromEnv(env(map[string]string{"DDNS_LIST": "/list", "DDNS_KEY_FILE": "/key", "DDNS_NAME": "old.example.com", "CLOUDFLARE_API_TOKEN": goodToken}), read)
	if err != nil || len(c.Names) != 4 || c.tokenFor("old.example.com") != goodToken || c.tokenFor("vpn.another.org") != other {
		t.Errorf("%+v %v", c.Names, err)
	}
	// A token as it is, without a key.
	files["/open"] = "home.example.com " + goodToken
	if c, err := FromEnv(env(map[string]string{"DDNS_LIST": "/open"}), read); err != nil || c.tokenFor("home.example.com") != goodToken {
		t.Errorf("%v", err)
	}
	wrongKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	changed := one[:len(one)-2] + "AA"
	for name, wrong := range map[string]map[string]string{
		"no key":       {"/list": files["/list"]},
		"another key":  {"/list": files["/list"], "/key": wrongKey},
		"not a key":    {"/list": files["/list"], "/key": "abc"},
		"changed":      {"/list": "home.example.com " + changed, "/key": files["/key"]},
		"twice":        {"/list": "home.example.com " + one + "\nhome.example.com " + two, "/key": files["/key"]},
		"only a name":  {"/list": "home.example.com", "/key": files["/key"]},
		"not a name":   {"/list": "home " + one, "/key": files["/key"]},
		"not a token":  {"/list": "home.example.com short", "/key": files["/key"]},
		"nothing":      {"/list": "# nothing\n", "/key": files["/key"]},
		"no such list": {"/key": files["/key"]},
	} {
		files = wrong
		vars := map[string]string{"DDNS_LIST": "/list", "DDNS_KEY_FILE": "/key"}
		if name == "no key" {
			delete(vars, "DDNS_KEY_FILE")
		}
		if _, err := FromEnv(env(vars), read); err == nil || strings.Contains(err.Error(), goodToken) || strings.Contains(err.Error(), other) {
			t.Errorf("%s: %v", name, err)
		}
	}
	files = map[string]string{"/key": base64.StdEncoding.EncodeToString(key)}
	if got, err := SealWith("/key", " "+goodToken+"\n", read); err != nil || !strings.HasPrefix(got, "sealed:") {
		t.Errorf("%s %v", got, err)
	} else if back, err := Open(key, got); err != nil || back != goodToken {
		t.Errorf("%s %v", back, err)
	}
	if _, err := SealWith("/key", "not a token", read); err == nil {
		t.Error("sealed what is not a token")
	}
	if _, err := SealWith("", goodToken, read); err == nil {
		t.Error("sealed without a key")
	}
}

// Every name is changed with its own token, and one that is refused does not stop the other.
func TestEveryNameItsToken(t *testing.T) {
	seen := map[string][]string{} // token: the zones it asked for
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/trace" {
			io.WriteString(w, "ip=203.0.113.7\n")
			return
		}
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		mu.Lock()
		defer mu.Unlock()
		switch {
		case tok == "cf_REFUSED789abcdefghijklmnopqrstuv":
			w.WriteHeader(403)
			io.WriteString(w, `{"success":false,"errors":[{"code":9109,"message":"Invalid access token"}],"result":null}`)
		case r.URL.Path == "/zones":
			seen[tok] = append(seen[tok], r.URL.Query().Get("name"))
			fmt.Fprintf(w, `{"success":true,"errors":[],"result":[{"id":%q,"name":%q}]}`, zoneID, r.URL.Query().Get("name"))
		case r.Method == http.MethodGet:
			io.WriteString(w, `{"success":true,"errors":[],"result":[]}`)
		default:
			seen[tok] = append(seen[tok], r.Method)
			io.WriteString(w, `{"success":true,"errors":[],"result":{}}`)
		}
	}))
	defer srv.Close()
	said := &strings.Builder{}
	other := "cf_ANOTHER789abcdefghijklmnopqrstuv"
	ok := Once(t.Context(), Config{Names: []string{"a.example.com", "b.another.org", "c.third.net"}, Token: goodToken,
		Tokens: map[string]string{"b.another.org": other, "c.third.net": "cf_REFUSED789abcdefghijklmnopqrstuv"},
		API:    srv.URL, Seen4: srv.URL + "/trace", Log: func(format string, a ...any) { fmt.Fprintf(said, format+"\n", a...) }})
	if ok || strings.Join(seen[goodToken], " ") != "a.example.com POST" || strings.Join(seen[other], " ") != "b.another.org POST" {
		t.Errorf("%v %v", ok, seen)
	}
	if !strings.Contains(said.String(), "c.third.net was not changed") || strings.Contains(said.String(), "cf_") {
		t.Errorf("said: %s", said)
	}
}

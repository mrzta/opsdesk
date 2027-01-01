package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mrzta/opsdesk/internal/auth"
	"github.com/mrzta/opsdesk/internal/people"
)

// box is a VPN server in memory: its devices, and which of them are on.
type box struct {
	mu      sync.Mutex
	devices []map[string]any
	online  map[string]bool
	next    map[string]string // the keys that wait until they connect
	lost    bool              // it does what it is asked, and its answer does not arrive
}

// connects is what the root helper does when a device has connected with the key that waits.
func (b *box) connects(name string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, d := range b.devices {
		if key := b.next[name]; d["name"] == name && key != "" {
			was, _ := d["was"].(string)
			d["pubkey"], d["was"] = key, strings.TrimSpace(d["pubkey"].(string)+" "+was)
			delete(b.next, name)
		}
	}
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
		pub := "PUB-" + argv[1]
		if len(argv) > 3 {
			pub = argv[3]
		}
		b.devices = append(b.devices, map[string]any{"name": argv[1], "pubkey": pub, "ip": "10.8.0.9", "enabled": true, "created": 1})
	case "conf":
		if at(argv[1]) < 0 {
			return nil, errors.New("not there")
		}
		if pub, _ := b.devices[at(argv[1])]["pubkey"].(string); !strings.HasPrefix(pub, "PUB-") { // the device made it
			return []byte("[Interface]\nAddress = of " + argv[1] + "\n"), nil
		}
		return []byte("[Interface]\nPrivateKey = SECRET-" + argv[1] + "\n"), nil
	case "client-key":
		i := at(argv[1])
		if i < 0 || slices.ContainsFunc(b.devices, func(d map[string]any) bool { return d["pubkey"] == argv[2] }) {
			return nil, errors.New("that key is already in use")
		}
		if b.next == nil {
			b.next = map[string]string{}
		}
		if b.next[argv[1]] = argv[2]; b.lost {
			return nil, errors.New("helper unavailable: i/o timeout")
		}
		return []byte("[Interface]\nAddress = of " + argv[1] + "\n"), nil
	case "on", "off":
		if i := at(argv[1]); i >= 0 {
			b.devices[i]["enabled"] = argv[0] == "on"
		}
	case "remove":
		if i := at(argv[1]); i >= 0 {
			b.devices = slices.Delete(b.devices, i, i+1)
		}
	case "info":
		return []byte(`{"full_endpoint":"203.0.113.5:51820","split_endpoint":"192.168.1.5:51820","vpn_subnet":"10.8.0.0/24"}`), nil
	default:
		return []byte("{}"), nil
	}
	return []byte(`{"ok":true}`), nil
}

// hangsUp is a browser that goes away as soon as the device is there.
type hangsUp struct {
	*box
	gone context.CancelFunc
	lost []string
}

func (h *hangsUp) Call(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		h.lost = append(h.lost, argv[0])
		return nil, err
	}
	if argv[0] == "add" {
		defer h.gone()
	}
	return h.box.Call(ctx, argv, stdin)
}

// A change goes on when whoever asked for it is gone: a device that was added gets its rules too.
func TestAChangeIsNotLeftHalfDone(t *testing.T) {
	ctx, gone := context.WithCancel(t.Context())
	h := &hangsUp{box: &box{online: map[string]bool{}}, gone: gone}
	s := serverWith(t, h, 8, 1, "")
	s.passwordOnly = true
	if _, err := s.People.Add("anna"); err != nil {
		t.Fatal(err)
	}
	admin, _ := s.Accounts.Load()
	sid, err := s.Sessions.Create("a browser", "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	r, w, cookie := httptest.NewRequest(http.MethodPost, "/api/v1/ops/clients.add", strings.NewReader(`{"name":"tv","profile":"full","expiry":"never","person":"anna"}`)), httptest.NewRecorder(), httptest.NewRecorder()
	s.CookieCodec.WriteCookie(cookie, auth.SessionData{SID: sid, User: "admin", FP: auth.Fingerprint(admin), CSRF: "c"})
	r.Header = http.Header{"Cookie": {cookie.Header().Get("Set-Cookie")}, "X-Csrf-Token": {"c"}, "Content-Type": {"application/json"}}
	s.Handler().ServeHTTP(w, r.WithContext(ctx))
	if ctx.Err() == nil || w.Code != http.StatusOK || len(h.lost) > 0 || !slices.Equal(h.names(), []string{"tv"}) {
		t.Errorf("%d %s: %v was not done", w.Code, w.Body, h.lost)
	}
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
	return appWith(t, s, name, password, device, machine, "")
}

// appWith is that with a key which the app made: one from before 4.16 has none.
func appWith(t *testing.T, s *Server, name, password, device, machine, key string) (status int, conf string) {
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
	code, got := post("/api/v1/people/login", map[string]string{"name": name, "id": hello.ID, "proof": base64.StdEncoding.EncodeToString(proof), "device": device, "machine": machine, "key": key})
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

// The apps make the key themselves: the server hands out no private one, and whoever held an earlier key of the device is out.
func TestTheAppsOwnKey(t *testing.T) {
	b := &box{online: map[string]bool{}}
	s := serverWith(t, b, 8, 1, "")
	admin := s.OpContext
	admin.SessionID, _ = s.Sessions.Create("test", "192.0.2.1")
	op := func(id, in string) map[string]any {
		t.Helper()
		got, err := s.Registry.Execute(t.Context(), id, admin, json.RawMessage(in))
		if err != nil {
			t.Fatalf("%s %s: %v", id, in, err)
		}
		out, _ := got.(map[string]any)
		s.Fresh()
		return out
	}
	key := func(letter string) string { return strings.Repeat(letter, 42) + "A=" }
	password, _ := op("people.add", `{"name":"anna"}`)["password"].(string)
	device := func(when, name, pub string) {
		t.Helper()
		s.Fresh()
		list, _ := op("people.list", `{}`)["people"].([]map[string]any)
		theirs, _ := list[0]["devices"].([]map[string]any)
		if len(b.devices) != 1 || b.devices[0]["name"] != name || b.devices[0]["pubkey"] != pub || len(theirs) != 1 {
			t.Fatalf("%s: %v, of anna %v", when, b.devices, theirs)
		}
		if e := s.Meta.Load()[name]; e["pubkey"] != pub || e["person"] != "anna" {
			t.Errorf("%s: known as %v", when, e)
		}
	}
	const settings = "[Interface]\nAddress = of pixel\n"
	if code, conf := appWith(t, s, "anna", password, "pixel", "m1", key("F")); code != 200 || conf != settings {
		t.Fatalf("a new device: %d %q", code, conf)
	}
	device("a new device", "pixel", key("F"))
	if code, conf := appWith(t, s, "anna", password, "pixel", "m1", key("G")); code != 200 || conf != settings {
		t.Fatalf("the same one again: %d %q", code, conf)
	}
	if b.devices[0]["pubkey"] != key("F") {
		t.Fatal("the key that works ended before the new one was used: whoever cannot connect with that has no VPN")
	}
	b.connects("pixel")
	device("the same one again", "pixel", key("G"))
	for _, bad := range []string{"x", key("G") + "\n", key("G")[:43]} {
		if code, conf := appWith(t, s, "anna", password, "pixel", "m1", bad); code != 400 || conf != "" {
			t.Errorf("%q: %d %q", bad, code, conf)
		}
	}
	if code, conf := appWith(t, s, "anna", password, "pixel", "m1", key("G")); code == 200 || conf != "" {
		t.Errorf("a key that is in use: %d %q", code, conf)
	}
	device("after the refused ones", "pixel", key("G"))

	// However it goes, the device stays theirs: its key is one that they hold, so switching them off must reach it. Here an answer of the helper is lost, they
	// try again twice, and the page looks at the devices all the time. Then the key that waited last connects.
	b.lost = true
	if code, _ := appWith(t, s, "anna", password, "pixel", "m1", key("K")); code == 200 {
		t.Error("no answer, and still it went well")
	}
	b.lost = false
	op("clients.list", `{}`)
	b.connects("pixel") // so the key of the lost answer works after all
	op("clients.list", `{}`)
	if e := s.Meta.Load()["pixel"]; e["person"] != "anna" || e["machine"] != "m1" || e["pubkey"] != key("K") {
		t.Errorf("after a lost answer: %v", e)
	}
	var both sync.WaitGroup
	for _, letter := range []string{"L", "M"} {
		both.Go(func() { _, _ = appWith(t, s, "anna", password, "pixel", "m1", key(letter)) })
	}
	both.Wait()
	op("clients.list", `{}`)
	last := b.next["pixel"]
	b.connects("pixel")
	device("two at once", "pixel", last)
	// Neither do many keys that the helper refuses, of which nothing is kept: one that waits connects after that, and one that the device had says nothing.
	if code, _ := appWith(t, s, "anna", password, "pixel", "m1", key("Q")); code != 200 {
		t.Fatal(code)
	}
	for range 3 {
		if code, _ := appWith(t, s, "anna", password, "pixel", "m1", last); code == 200 {
			t.Fatal("a key that is in use")
		}
		if code, _ := appWith(t, s, "anna", password, "pixel", "m1", strings.Repeat("a", 42)+"B="); code != 400 {
			t.Fatal("no key has this end:", code)
		}
	}
	b.connects("pixel")
	device("after many refused ones", "pixel", key("Q"))
	op("people.switch", `{"name":"anna","on":false}`)
	if got := b.names(); len(got) != 1 || got[0] != "pixel off" {
		t.Errorf("anna is switched off, and her devices are %v", got)
	}
	op("people.switch", `{"name":"anna","on":true}`)
	// Nobody can get a private key out of the server for it, and an app from before this hears why.
	if _, err := s.Registry.Execute(t.Context(), "clients.get_config", s.OpContext, json.RawMessage(`{"name":"pixel"}`)); err == nil || !strings.Contains(err.Error(), "made its own key") {
		t.Errorf("the admin's download: %v", err)
	}
	if code, conf := app(t, s, "anna", password, "pixel", "m1"); code != http.StatusConflict || conf != "" {
		t.Errorf("an older app: %d %q", code, conf)
	}

	// The link of a device that the admin made: its key was made here, and ends when the app uses the link. A second link for it opens nothing.
	op("people.remove", `{"name":"anna"}`)
	op("clients.add", `{"name":"tablet","profile":"full","expiry":"never"}`)
	first, _ := op("invites.create", `{"name":"tablet"}`)["token"].(string)
	join := func(token, key string) (int, string) {
		body, _ := json.Marshal(map[string]string{"token": token, "device": "phone", "machine": "m9", "key": key})
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, "https://203.0.113.5:8090/api/v1/people/join", strings.NewReader(string(body))))
		s.Fresh()
		return w.Code, w.Body.String()
	}
	if code, body := join(first, "x"); code != 400 {
		t.Errorf("a key that is none: %d %s", code, body)
	}
	if code, body := join(first, key("H")); code != 200 || strings.Contains(body, "PrivateKey") || !strings.Contains(body, "of tablet") {
		t.Errorf("the link of a device: %d %s", code, body)
	}
	// Until it has connected the admin can make another link, for when the answer got lost.
	again, _ := op("invites.create", `{"name":"tablet"}`)["token"].(string)
	if code, body := join(again, key("H")); code != 200 {
		t.Errorf("another link: %d %s", code, body)
	}
	b.connects("tablet")
	s.Fresh()
	if b.devices[0]["name"] != "tablet" || b.devices[0]["pubkey"] != key("H") {
		t.Errorf("%v", b.devices)
	}
	op("clients.add", `{"name":"laptop","profile":"full","expiry":"never"}`)
	left, _ := op("invites.create", `{"name":"laptop"}`)["token"].(string)
	b.devices[1]["pubkey"] = key("J") // it was set up with a code meanwhile
	if code, _ := join(left, key("I")); code != http.StatusForbidden || b.devices[1]["pubkey"] != key("J") {
		t.Errorf("a link that was left over takes a device with its own key: %d %v", code, b.devices)
	}
	if _, err := s.Registry.Execute(t.Context(), "invites.create", admin, json.RawMessage(`{"name":"tablet"}`)); err == nil || !strings.Contains(err.Error(), "made its own key") {
		t.Errorf("a link that opens nothing: %v", err)
	}
}

func TestGuessingAPersonsPassword(t *testing.T) {
	s := serverWith(t, &box{online: map[string]bool{}}, 8, 1, "")
	password, err := s.People.Add("anna")
	if err != nil {
		t.Fatal(err)
	}
	guess := func(from, word string) int {
		t.Helper()
		asked := s.Handler()
		login := func(at string, body map[string]string) *httptest.ResponseRecorder {
			data, _ := json.Marshal(body)
			r, w := httptest.NewRequest(http.MethodPost, at, strings.NewReader(string(data))), httptest.NewRecorder()
			r.RemoteAddr = netip.AddrPortFrom(netip.MustParseAddr(from), 40000).String()
			asked.ServeHTTP(w, r)
			return w
		}
		const nonce = "0123456789abcdef0123456789abcdef"
		var said struct {
			Result struct {
				ID, Salt, Nonce string
				Rounds          int
			}
		}
		_ = json.Unmarshal(login("/api/v1/people/hello", map[string]string{"name": "anna", "nonce": nonce, "bound": "trusted"}).Body.Bytes(), &said)
		proof, _, err := people.Prove("anna", word, nonce, people.Hello{ID: said.Result.ID, Salt: said.Result.Salt, Rounds: said.Result.Rounds, Nonce: said.Result.Nonce}, "trusted")
		if err != nil {
			t.Fatal(err)
		}
		return login("/api/v1/people/login", map[string]string{"name": "anna", "id": said.Result.ID, "proof": base64.StdEncoding.EncodeToString(proof), "device": "x", "machine": "m"}).Code
	}
	// One address, and one IPv6 connection with all the addresses that it has.
	for name, from := range map[string]func(i int) string{
		"one address":            func(int) string { return "203.0.113.9" },
		"one network of 2^64":    func(i int) string { return fmt.Sprintf("2001:db8:1:2:%x::1", i+1) },
		"the same, as a whole":   func(i int) string { return fmt.Sprintf("2001:db8:1:2::%x", i+1) },
		"another one is another": func(int) string { return "2001:db8:1:3::1" },
	} {
		checked := 0
		for i := range 12 {
			if guess(from(i), "AAAA-BBBB-CCCC-DDDD") == http.StatusForbidden {
				checked++
			}
		}
		if checked > 5 {
			t.Errorf("%s: %d guesses were checked", name, checked)
		}
	}
	// Whoever guesses from many addresses does not keep her out.
	for i := range 40 {
		guess(fmt.Sprintf("198.51.100.%d", i+1), "AAAA-BBBB-CCCC-DDDD")
	}
	if code := guess("192.0.2.7", password); code != http.StatusOK {
		t.Errorf("anna can not get in while others guess: %d", code)
	}
}

// While a device is made for an invitation, the helper fails or somebody is switched off: nothing may stay that nobody holds, or that somebody holds who
// may not.
func TestAnInvitationThatGoesWrong(t *testing.T) {
	h := &hooked{box: &box{online: map[string]bool{}}}
	s := serverWith(t, h, 8, 1, "")
	must := func(id, in string) map[string]any {
		t.Helper()
		got, err := s.Registry.Execute(t.Context(), id, s.OpContext, json.RawMessage(in))
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		out, _ := got.(map[string]any)
		s.Fresh()
		return out
	}
	invite := func(name string) string {
		t.Helper()
		must("people.add", `{"name":"`+name+`"}`)
		token, _ := must("people.invite", `{"name":"`+name+`"}`)["token"].(string)
		return token
	}
	join := func(token, machine string) (int, string) {
		body, _ := json.Marshal(map[string]string{"token": token, "device": "phone", "machine": machine})
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, "https://203.0.113.5:8090/api/v1/people/join", strings.NewReader(string(body))))
		return w.Code, w.Body.String()
	}

	before, anna := len(h.names()), invite("anna")
	h.hook = func(argv []string) error {
		if argv[0] == "conf" {
			return context.Canceled // whoever asked hung up, after the device was made
		}
		return nil
	}
	for i := range 12 {
		if code, body := join(anna, fmt.Sprintf("m%d", i)); code != 502 || len(h.names()) != before {
			t.Fatalf("try %d: %d %s, devices %v", i, code, body, h.names())
		}
	}
	h.hook = nil
	if code, body := join(anna, "m0"); code != 200 || len(h.names()) != before+1 {
		t.Errorf("the link was used up for nothing: %d %s", code, body)
	}

	before, bob := len(h.names()), invite("bob")
	h.hook = func(argv []string) error {
		if argv[0] == "add" {
			h.hook = nil
			must("people.switch", `{"name":"bob","on":false}`)
		}
		return nil
	}
	if code, body := join(bob, "mb"); code != 403 || strings.Contains(body, "PrivateKey") || len(h.names()) != before {
		t.Errorf("switched off while the device was made: %d %s, devices %v", code, body, h.names())
	}
	if state := s.OpContext.Invites.Lookup(bob).State(); state != "revoked" {
		t.Errorf("the link came back to life: %s", state)
	}
}

// hooked is the box with something in between.
type hooked struct {
	*box
	hook func(argv []string) error
}

func (h *hooked) Call(ctx context.Context, argv []string, in []byte) ([]byte, error) {
	if h.hook != nil {
		if err := h.hook(argv); err != nil {
			return nil, err
		}
	}
	return h.box.Call(ctx, argv, in)
}

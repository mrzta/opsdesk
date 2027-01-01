package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/argon2"

	"github.com/mrzta/opsdesk/internal/auth"
	"github.com/mrzta/opsdesk/internal/config"
	"github.com/mrzta/opsdesk/internal/core"
	"github.com/mrzta/opsdesk/internal/helper"
	"github.com/mrzta/opsdesk/internal/pia"
)

// testdata/operations.txt holds one case on each line: requests to the real handler, one after the other, with && between
// them, and after => the status of each and a hash. The hash is of all that they do: the answers, what they ask the root
// helper and the internet, what they log, and what changes in the state folder. When one differs, the test prints all of
// that as it is now. A step with ! changes something first: see set. After a change that is meant, record them again:
//
//	go test ./internal/server -run Operations -update
//
// The clock starts at noon on 28 December 2026 and moves only when somebody waits, so every time is as recorded.
// A random value is written as <its key and a number>, in a request too. Each area (===) has a new server.

var (
	update = flag.Bool("update", false, "record the operations again")
	//go:embed testdata/world.json
	worldJSON []byte

	noon   = time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	random = regexp.MustCompile(`^((odk_)?[\w-]{43,}|[\w-]{22}|[\w-]{32}|[0-9a-f]{16}|(tok|inv)-[0-9a-f]{8,16}|[\dA-Z]{4}(-[\dA-Z]{4}){3}|` +
		`[\da-z]{4}(-[\da-z]{4}){3}|[2-7A-Z]{4}( [2-7A-Z]{4}){7}|[\w+/]{43}=)$`)
	digest    = regexp.MustCompile(`\b[0-9a-f]{64}\b`)
	sealed    = regexp.MustCompile(`enc:v1:[\w+/]+=*|\$argon2id\$[^"]*`)
	csrfField = regexp.MustCompile(`name="csrf" value="([\w-]+)"`)
	made      = regexp.MustCompile(`<(2fa|new|use) ?([^>]*)>`)
)

const (
	password = "correct horse battery staple"
	traffic  = `SELECT 'samples '||ts||' '||client||' '||rx||' '||tx||' '||handshake||' '||online FROM samples
		UNION SELECT 'hourly '||client||' '||hour||' '||rx||' '||tx FROM hourly UNION SELECT 'daily '||client||' '||day||' '||rx||' '||tx FROM daily
		UNION SELECT 'events '||id||' '||ts||' '||type||' '||coalesce(client, '-')||' '||coalesce(detail, '-') FROM events
		UNION SELECT 'kv '||key||' '||value FROM kv`
)

func TestMain(m *testing.M) {
	if strings.HasPrefix(filepath.Base(os.Args[0]), "qrencode") { // its stand-in says what the code would hold
		text, _ := io.ReadAll(os.Stdin)
		fmt.Printf("<svg>%s: %s</svg>", strings.Join(os.Args[1:], " "), text)
		os.Exit(0)
	}
	time.Local = time.UTC
	// The world's server has a name, and the answer of the real DNS is not the same everywhere.
	core.LookHost = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.5"), netip.MustParseAddr("2001:db8::5")}, nil
	}
	os.Exit(m.Run())
}

func TestOperations(t *testing.T) {
	const file = "testdata/operations.txt"
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	tools, name, link := t.TempDir(), "qrencode", os.Symlink
	if runtime.GOOS == "windows" {
		name, link = "qrencode.exe", os.Link
	}
	if err := link(os.Args[0], filepath.Join(tools, name)); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", tools+string(os.PathListSeparator)+os.Getenv("PATH"))

	recorded := strings.ReplaceAll(string(data), "\r\n", "\n")
	areas := strings.Split(recorded, "\n=== ")
	for i, area := range areas[1:] {
		dir := t.TempDir()
		synctest.Test(t, func(t *testing.T) { areas[i+1] = play(t, dir, area, recorded) })
	}
	if *update {
		if err := os.WriteFile(file, []byte(strings.Join(areas, "\n=== ")), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// world is what is around the server: the root helper, the internet and its log.
type world struct {
	Helper, Internet map[string]json.RawMessage
	fail             map[string]bool // commands of the helper
	links            map[string]any
	mu               sync.Mutex
	seen, later      []string // later: not for the request itself, so in no order
}

func (w *world) note(kind, text string, input []byte) {
	if len(input) > 0 {
		text += " < " + string(input)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if text = kind + " " + strings.TrimSpace(text); kind == "later: helper" {
		w.later = append(w.later, text)
	} else {
		w.seen = append(w.seen, text)
	}
}

func (w *world) Write(line []byte) (int, error) {
	if !bytes.HasPrefix(line, []byte("op=")) { // the answer says the same
		w.note("log", string(line), nil)
	}
	return len(line), nil
}

func (w *world) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
	}
	w.note("internet", r.Method+" "+r.URL.String()+" "+r.Header.Get("Authorization"), body)
	out := httptest.NewRecorder()
	if json.Compact(out.Body, w.Internet[r.URL.Scheme+"://"+r.URL.Host+r.URL.Path]) != nil {
		out.WriteHeader(http.StatusNotFound)
	}
	return out.Result(), nil
}

func (w *world) Call(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	kind, text := "helper", strings.Join(argv, " ")
	if ctx.Value(ctxRequestID) == nil { // an old answer is good enough for now, but asked for again
		kind = "later: helper"
	}
	if len(strings.Fields(text)) != len(argv) {
		text = fmt.Sprintf("%q", argv)
	}
	if text != "secrets-seal" { // once in the life of the program
		w.note(kind, text, stdin)
	}
	if w.fail[argv[0]] || argv[0] == "client-key-confirm" && argv[3] != "10.8.0.9" { // not through the new connection
		return nil, &helper.HelperError{Message: "it is busy"}
	}
	nodes, exits := w.links["nodes"].([]any), w.links["exits"].(map[string]any)
	switch argv[0] {
	case "links-status":
		return json.Marshal(w.links)
	case "provider-set":
		var link map[string]string
		_ = json.Unmarshal(stdin, &link)
		w.links["nodes"] = append(nodes, map[string]any{"name": argv[1], "provider": link["provider"], "place": link["place"], "exit": true, "lost": 0, "devices": []string{}, "lans": []string{}})
	case "provider-remove":
		w.links["nodes"] = slices.DeleteFunc(nodes, func(n any) bool { return n.(map[string]any)["name"] == argv[1] })
		maps.DeleteFunc(exits, func(_ string, node any) bool { return node == argv[1] })
	case "exit-set", "exit-direct":
		delete(exits, argv[1])
		state := map[string]string{"exit-set": "own", "exit-direct": "direct"}[argv[0]]
		w.links["dns"] = map[string]any{argv[1]: map[string]any{"state": state, "servers": []string{"192.168.1.5"}}}
		if len(argv) > 2 {
			exits[argv[1]] = argv[2]
		}
	}
	answer, ok := w.Helper[argv[0]]
	if !ok {
		return []byte(`{"ok":true}`), nil
	}
	if json.Unmarshal(answer, &text) == nil {
		return []byte(text), nil
	}
	return answer, nil
}

type player struct {
	world
	t             *testing.T
	srv           *Server
	web           http.Handler
	dir, recorded string
	out           strings.Builder // all that this case does
	statuses      string
	values, names map[string]string // name: random value, and back
	count         map[string]int
	with          http.Header
	files         map[string]string
	passkeys      map[string]crypto.Signer

	from, cookie, csrf, challenge string
}

func play(t *testing.T, dir, area, recorded string) string {
	time.Sleep(time.Until(noon))
	title, cases, _ := strings.Cut(area, "\n")
	p := &player{
		t: t, dir: dir, recorded: recorded, with: http.Header{}, from: "192.0.2.7", count: map[string]int{},
		values: map[string]string{"<password>": password}, names: map[string]string{}, passkeys: map[string]crypto.Signer{},
	}
	p.must(json.Unmarshal(worldJSON, &p.world))
	p.must(json.Unmarshal(p.Helper["links-status"], &p.links))
	before := http.DefaultTransport
	http.DefaultTransport = p
	log.SetFlags(0)
	log.SetOutput(p)
	defer func() {
		http.DefaultTransport = before
		log.SetOutput(os.Stderr)
	}()

	t.Chdir(dir)
	cfg := config.Config{State: dir, ActionLog: filepath.Join(dir, "actions.log"), Auth: "password", ServerName: "home", AppPort: 8090, Version: "4.2.0"}
	if strings.Contains(title, "auth=none") {
		cfg.Auth = "none"
	}
	_, cfg.CanonicalURL, _ = strings.Cut(title, "canonical=")
	p.set("file", `clients.json {"clients": {"phone": {"tunnel": "full", "type": "phone"}, "nas": {"tunnel": "split", "type": "server"}}}`)
	if !strings.Contains(title, "first-run") {
		sum := argon2.IDKey([]byte(password), []byte("salt"), 1, 8, 1, 32) // a quick one
		p.set("file", fmt.Sprintf(`admin.json {"user": "admin", "hash": "$argon2id$v=19$m=8,t=1,p=1$c2FsdA$%s"}`, base64.RawStdEncoding.EncodeToString(sum)))
	}
	p.srv = New(cfg, p)
	p.srv.passwordOnly = true
	if strings.Contains(title, "demo") { // no provider is asked
		p.srv.Providers = core.NewProviders(filepath.Join(dir, "vpn-providers.json"), dir)
		p.srv.Providers.Places = func(context.Context) ([]pia.Place, error) { return places, nil }
		p.srv.Providers.Connect = connectNowhere
	}
	p.web = p.srv.Handler()
	if cfg.Auth == "password" && !strings.Contains(title, "signed-out") {
		p.ask("GET /login")
		p.ask("POST /login username=admin&password=" + url.QueryEscape(password))
	}
	p.files = p.read()

	now := title + "\n"
	for line := range strings.Lines(cases) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			now += line + "\n"
			continue
		}
		steps, want, _ := strings.Cut(line, " => ")
		p.out.Reset()
		p.statuses = ""
		for step := range strings.SplitSeq(steps, " && ") {
			if change, ok := strings.CutPrefix(step, "! "); ok {
				what, rest, _ := strings.Cut(change, " ")
				p.set(what, rest)
			} else {
				p.ask(p.filled(step))
			}
			p.changes()
		}
		sum := sha256.Sum256([]byte(p.out.String()))
		got := fmt.Sprintf("%s%x", p.statuses, sum[:4])
		if now += steps + " => " + got + "\n"; got != want && !*update {
			t.Errorf("%s: %s\n  recorded as %s, and now it is %s:\n%s", title, steps, want, got, p.out.String())
		}
	}
	for path, value := range p.files {
		if strings.Contains(value, password) && !strings.HasPrefix(path, "admin.json") {
			t.Errorf("the password is in %s", path)
		}
	}
	return strings.TrimSuffix(now, "\n")
}

func (p *player) must(err error) {
	if err != nil {
		p.t.Helper()
		p.t.Fatal(err)
	}
}

// set changes something for the next requests.
func (p *player) set(what, rest string) {
	name, text, _ := strings.Cut(rest, " ")
	switch what {
	case "from": // this address
		p.from = rest
	case "with": // these headers, separated by |
		p.with = http.Header{}
		for h := range strings.SplitSeq(p.filled(rest), " | ") {
			if name, value, ok := strings.Cut(h, ": "); ok {
				p.with.Set(name, value)
			}
		}
	case "fail": // these commands of the root helper
		p.fail = map[string]bool{}
		for command := range strings.FieldsSeq(rest) {
			p.fail[command] = true
		}
	case "helper": // answers this
		p.Helper[name] = json.RawMessage(text)
		if name == "links-status" {
			p.must(json.Unmarshal([]byte(text), &p.links))
		}
	case "wait":
		d, err := time.ParseDuration(rest)
		p.must(err)
		time.Sleep(d)
	case "file": // in the state folder
		if plain, err := strconv.Unquote(text); err == nil {
			text = plain
		}
		path := filepath.Join(p.dir, name)
		p.must(os.MkdirAll(filepath.Dir(path), 0o700))
		p.must(os.WriteFile(path, []byte(text), 0o600))
		p.must(os.Chtimes(path, noon, noon))
	case "sql": // in history.db
		db, err := sql.Open("sqlite", filepath.Join(p.dir, "history.db"))
		p.must(err)
		_, err = db.Exec(rest)
		p.must(err)
		p.must(db.Close())
	case "token": // of an app: its scope and its device
		token, saved, err := p.srv.AppTokens.Create("App", name, text, 0)
		p.must(err)
		p.line(p.shown(compact(map[string]any{"token": token, "id": saved.ID})))
	case "jobs": // the work of one minute
		p.line(p.shown(compact(p.srv.Collect(context.WithValue(p.t.Context(), ctxRequestID, "jobs")))))
	case "run": // the jobs, for so long
		d, err := time.ParseDuration(rest)
		p.must(err)
		ctx, stop := context.WithTimeout(p.t.Context(), d)
		p.srv.RunJobs(ctx)
		stop()
	default:
		p.t.Fatalf("! %s is unknown", what)
	}
}

// filled is a request with its random values, codes of the authenticator app and answers of passkeys.
func (p *player) filled(line string) string {
	line = made.ReplaceAllStringFunc(line, func(m string) string {
		x := made.FindStringSubmatch(m)
		if x[1] != "2fa" {
			return p.passkey(x[1] == "new", strings.Fields(x[2]))
		}
		secret := strings.ReplaceAll(p.values[fmt.Sprintf("<key %d>", p.count["key"])], " ", "")
		code, err := auth.TOTPCode(secret, time.Now().Unix()/auth.TOTPStep)
		p.must(err)
		return code
	})
	for name, value := range p.values {
		line = strings.ReplaceAll(line, name, value)
	}
	return line
}

// passkey answers the last challenge as a browser does: with a new one, or with a signature.
func (p *player) passkey(isNew bool, words []string) string {
	how := map[string]string{"origin": "https://opsdesk.example.org:8090", "rp": "opsdesk.example.org", "flags": map[bool]string{true: "69", false: "5"}[isNew]}
	for _, w := range words[1:] {
		k, v, _ := strings.Cut(w, "=")
		how[k] = v
	}
	alg, key := map[string]int{"phone": -7, "laptop": -257, "stick": -8}[words[0]], p.passkeys[words[0]]
	if key == nil {
		switch alg {
		case -7:
			key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		case -257:
			key, _ = rsa.GenerateKey(rand.Reader, 2048)
		case -8:
			_, key, _ = ed25519.GenerateKey(rand.Reader)
		}
		p.passkeys[words[0]] = key
	}
	flags, _ := strconv.Atoi(how["flags"])
	count, _ := strconv.Atoi(how["count"])
	id, rp := sha256.Sum256([]byte(words[0])), sha256.Sum256([]byte(how["rp"]))
	device, kind := append(rp[:], byte(flags), 0, 0, 0, byte(count)), "webauthn.get"
	if isNew {
		device, kind = slices.Concat(device, make([]byte, 17), []byte{32}, id[:]), "webauthn.create"
	}
	client, _ := json.Marshal(map[string]any{"type": kind, "challenge": p.challenge, "origin": how["origin"], "crossOrigin": false})
	b64 := base64.RawURLEncoding.EncodeToString
	out := map[string]any{"id": b64(id[:]), "clientDataJSON": b64(client), "authenticatorData": b64(device)}
	if isNew {
		der, err := x509.MarshalPKIXPublicKey(key.Public())
		p.must(err)
		out["publicKey"], out["publicKeyAlgorithm"], out["transports"] = b64(der), alg, []string{"internal", "Not A Transport"}
		return compact(out)
	}
	sum := sha256.Sum256(client)
	signed, hash := slices.Concat(device, sum[:], []byte(how["forge"])), crypto.Hash(0)
	if alg != -8 {
		sum, hash = sha256.Sum256(signed), crypto.SHA256
		signed = sum[:]
	}
	signature, err := key.Sign(rand.Reader, signed, hash)
	p.must(err)
	out["signature"] = b64(signature)
	return compact(out)
}

func (p *player) ask(line string) {
	method, at, _ := strings.Cut(line, " ")
	body := ""
	if method == http.MethodGet || method == http.MethodPost {
		at, body, _ = strings.Cut(at, " ")
	} else { // an operation: a GET, or a POST with its input
		at, body, method = "/api/v1/ops/"+method, at, http.MethodGet
		if body != "" {
			method = http.MethodPost
		}
	}
	if plain, err := strconv.Unquote(body); err == nil {
		body = plain
	}
	r := httptest.NewRequest(method, at, strings.NewReader(body))
	r.RemoteAddr, r.Host = p.from+":5000", "home.example"
	if p.srv.Config.CanonicalURL != "" {
		r.Host = strings.TrimPrefix(p.srv.Config.CanonicalURL, "https://")
	}
	r.Header = http.Header{"Accept": {"application/json"}, "Cookie": {p.cookie}, "X-Csrf-Token": {p.csrf}}
	if !strings.HasPrefix(body, "{") {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	maps.Copy(r.Header, p.with)
	if host := r.Header.Get("Host"); host != "" {
		r.Host = host
	}
	ctx, stop := context.WithTimeout(r.Context(), 21*time.Second) // the live stream has no end
	defer stop()
	w := httptest.NewRecorder()
	p.web.ServeHTTP(w, r.WithContext(ctx))

	text := w.Body.String()
	if w.Header().Get("Content-Encoding") == "gzip" {
		plain, err := gzip.NewReader(w.Body)
		p.must(err)
		data, err := io.ReadAll(plain)
		p.must(err)
		text = string(data)
	}
	p.statuses += strconv.Itoa(w.Code) + " "
	if m := csrfField.FindStringSubmatch(text); m != nil {
		p.learn("csrf", m[1])
	}
	p.line(strconv.Itoa(w.Code) + " " + p.shown(text))
	p.headers(w.Header())
}

// shown is a text as it is, or JSON with its random values learned and its keys in order.
func (p *player) shown(text string) string {
	var v any
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	if dec.Decode(&v) != nil || dec.More() {
		return text
	}
	return compact(p.look("", v))
}

// learn gives a random value a name, unless the recording has it as it is.
func (p *player) learn(key, value string) {
	if key == "challenge" {
		p.challenge = value
	}
	if key == "csrf" && p.with.Get("Cookie") == "" {
		p.csrf, p.values["<csrf>"] = value, value
	}
	if p.names[value] != "" || strings.Contains(p.recorded, value) {
		return
	}
	p.count[key]++
	name := fmt.Sprintf("<%s %d>", key, p.count[key])
	p.names[value], p.values[name] = name, value
	plain := strings.NewReplacer(" ", "", "-", "").Replace(value)
	if key == "key" { // in the address for the authenticator app
		p.names[plain] = name
	}
	if raw, err := base64.RawURLEncoding.DecodeString(value); err == nil && len(raw) == 16 { // a passkey's user, as it is saved
		p.names[hex.EncodeToString(raw)] = name
	}
	for _, text := range []string{value, plain} {
		sum := sha256.Sum256([]byte(text))
		p.names[hex.EncodeToString(sum[:])] = "<sha256 of " + name[1:]
	}
}

// look learns the random values in an answer or a file, and shows the text of a QR code.
func (p *player) look(key string, v any) any {
	switch x := v.(type) {
	case string:
		if svg, ok := strings.CutPrefix(x, "data:image/svg+xml;base64,"); ok {
			data, _ := base64.StdEncoding.DecodeString(svg)
			return string(data)
		}
		if random.MatchString(x) {
			p.learn(key, x)
		}
	case []any:
		for i := range x {
			x[i] = p.look(key, x[i])
		}
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(x)) {
			x[k] = p.look(k, x[k])
			if name := p.names[k]; name != "" { // or the order would be random
				x[name] = x[k]
				delete(x, k)
			}
		}
	}
	return v
}

func (p *player) named(text string) string {
	text = sealed.ReplaceAllString(text, "<sealed>")
	for _, value := range slices.SortedFunc(maps.Keys(p.names), func(a, b string) int { return len(b) - len(a) }) {
		text = strings.ReplaceAll(text, value, p.names[value])
	}
	return digest.ReplaceAllStringFunc(text, func(m string) string { p.learn("sha256", m); return p.names[m] })
}

func (p *player) line(text string) { p.out.WriteString("    " + p.named(text) + "\n") }

func compact(v any) string {
	var out strings.Builder
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return strings.TrimSpace(out.String())
}

// headers writes them, and what is in the session cookie.
func (p *player) headers(h http.Header) {
	cookies := h.Values("Set-Cookie")
	for _, k := range []string{"X-Request-Id", "Server-Timing", "Content-Length", "Set-Cookie"} { // the first two are never the same
		h.Del(k)
	}
	p.line("headers " + compact(h))
	for _, cookie := range cookies {
		cookie, how, _ := strings.Cut(cookie, "; ")
		if p.with.Get("Cookie") == "" {
			p.cookie = cookie
		}
		p.line("cookie " + how + " " + p.shown(compact(p.srv.CookieCodec.Decode(strings.TrimPrefix(cookie, "__Host-opsdeskvpn=")))))
	}
}

// changes writes what the server asked and logged, and what is different in the state folder.
func (p *player) changes() {
	synctest.Wait()
	slices.Sort(p.later)
	for _, line := range append(p.seen, p.later...) {
		if what, input, ok := strings.Cut(line, " < "); ok {
			line = what + " < " + p.shown(input)
		}
		p.line(line)
	}
	p.seen, p.later = nil, nil
	before := p.files
	p.files = p.read()
	var lines []string
	for k, v := range p.files {
		if was, ok := before[k]; !ok || was != v {
			lines = append(lines, p.named(k+" "+v))
		}
	}
	for k := range before {
		if _, ok := p.files[k]; !ok {
			lines = append(lines, p.named("gone: "+k))
		}
	}
	slices.Sort(lines)
	for _, line := range lines {
		p.line(line)
	}
}

// read is what the files of the state folder hold: each JSON file, each line of a log, each row of the history.
func (p *player) read() map[string]string {
	out := map[string]string{}
	p.must(filepath.WalkDir(p.dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		st, err := d.Info()
		if errors.Is(err, fs.ErrNotExist) { // history.db-wal, which goes when the file is closed
			return nil
		}
		if err != nil || runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
			p.t.Errorf("others can read %s: %v", path, err)
		}
		data, _ := os.ReadFile(path)
		switch name, _ := filepath.Rel(p.dir, path); filepath.Ext(name) {
		case ".json":
			out[name] = p.shown(string(data))
		case ".log":
			for i, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
				_, line, _ = strings.Cut(line, " ") // without its time
				out[fmt.Sprintf("%s %04d", name, i)] = line
			}
		case ".db":
			db, err := sql.Open("sqlite", path)
			p.must(err)
			defer db.Close()
			rows, err := db.Query(traffic)
			p.must(err)
			defer rows.Close()
			for rows.Next() {
				var row string
				p.must(rows.Scan(&row))
				out[name+" "+row] = ""
			}
		case "":
			if name != "secret_key" {
				out[name] = string(data)
			}
		}
		return nil
	}))
	return out
}

// places and connectNowhere stand in for Private Internet Access.
var places = []pia.Place{
	{ID: "uk", Name: "UK London", Country: "GB"},
	{ID: "uk_manchester", Name: "UK Manchester", Country: "GB"},
	{ID: "nl_amsterdam", Name: "Netherlands", Country: "NL"},
	{ID: "us_new_york_city", Name: "US New York", Country: "US"},
}

func connectNowhere(_ context.Context, _, _, place, publicKey string) (pia.Link, error) {
	for _, d := range places {
		if d.ID == place {
			place = d.Name
		}
	}
	return pia.Link{Pub: publicKey, Endpoint: "203.0.113.9:1337", Address: "10.20.30.40", Ask: "10.0.0.243", Place: place}, nil
}

package root

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

var (
	goodKey     = strings.Repeat("g", 40) // example.org
	otherKey    = strings.Repeat("o", 40) // example.net
	readOnlyKey = strings.Repeat("r", 40) // example.net, but only to look
)

// certCall has one domain, whose key is in cloudflare.token in plain text, and a Cloudflare that knows three keys.
// left are the test records that were not removed.
func certCall(t *testing.T) (c *Call, left map[string]bool) {
	t.Helper()
	c, left = testCall(t), map[string]bool{}
	may := map[string]map[string]bool{goodKey: {"example.org": true}, otherKey: {"example.net": true}, readOnlyKey: {"example.net": false}}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		zones, known := may[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		name, part := r.URL.Query().Get("name"), strings.Split(r.URL.Path, "/")
		edit, sees := zones[name]
		switch {
		case !known:
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"success":false}`)
		case r.URL.Path == "/user/tokens/verify":
			fmt.Fprint(w, `{"success":true,"result":{"status":"active"}}`)
		case r.Method == "GET" && sees:
			fmt.Fprintf(w, `{"success":true,"result":[{"id":"%s-%v","name":%q}]}`, name, edit, name)
		case r.Method == "GET":
			fmt.Fprint(w, `{"success":true,"result":[]}`)
		case r.Method == "POST" && strings.HasSuffix(part[2], "-false"):
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"success":false,"errors":[{"message":"Authentication error"}]}`)
		case r.Method == "POST":
			var made struct{ Type, Name, Content string }
			if err := json.NewDecoder(r.Body).Decode(&made); err != nil || made.Type != "TXT" || !strings.HasPrefix(made.Content, `"opsdesk-`) {
				t.Error(made, err)
			}
			left[made.Name] = true
			fmt.Fprintf(w, `{"success":true,"result":{"id":%q}}`, made.Name)
		default:
			delete(left, part[4])
			fmt.Fprint(w, `{"success":true}`)
		}
	}))
	t.Cleanup(api.Close)
	c.Cloudflare = api.URL
	st := &zoneState{Enabled: true, Zone: "int.example.org", Records: []record{
		{"nas.int.example.org", "10.8.0.20", "A", "manual", "nas"}, {"phone.int.example.org", "10.8.0.2", "A", "auto", "phone"},
		{"files.lab.example.net", "10.8.0.21", "A", "manual", "files"}, {"files.lab.example.org", "10.8.0.21", "A", "manual", "files"},
	}}
	for path, text := range map[string]string{c.tokenFile(""): "CLOUDFLARE_DNS_API_TOKEN=" + goodKey + "\n", c.dnsConf(): "# on\n"} {
		if err := writeNew(path, text, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(c.saveZone(st), os.MkdirAll(c.Run, 0o700)); err != nil {
		t.Fatal(err)
	}
	dnsRuns(t, c)
	return c, left
}

// expect runs a command that is refused with this text, or with "" one that works, and returns its answer.
func expect(t *testing.T, c *Call, refused, stdin string, argv ...string) (out map[string]any) {
	t.Helper()
	data, err := c.Do(argv, strings.NewReader(stdin))
	c.refreshZone()
	if err == nil {
		err = json.Unmarshal(data, &out)
	}
	if refused == "" && err != nil || refused != "" && (err == nil || !strings.Contains(err.Error(), refused)) {
		t.Errorf("%v: %v, not %q", argv, err, refused)
	}
	if stdin != "" && (strings.Contains(string(data), stdin) || err != nil && strings.Contains(err.Error(), stdin)) {
		t.Errorf("%v shows the key", argv)
	}
	return out
}

func TestDomainsEachWithAKeyThatWorks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("runs a program")
	}
	c, left := certCall(t)
	const lab = "zone=lab.example.net"
	for _, x := range []struct {
		refused, key string
		argv         []string
	}{
		{"", "", []string{"domain-add", "zone=Lab.Example.org."}}, // a saved key is found for it
		{"none of your saved Cloudflare keys can change lab.example.net", "", []string{"domain-add", lab}},
		{"cannot see lab.example.net", goodKey, []string{"domain-add", lab}},
		{"can see example.net but not change its records (Authentication error)", readOnlyKey, []string{"domain-add", lab}},
		{"does not accept", strings.Repeat("x", 40), []string{"domain-add", lab}},
		{"does not look like a Cloudflare API key", "short", []string{"domain-add", lab}},
		{"does not look like a Cloudflare API key", strings.Repeat("x", 300), []string{"domain-add", lab}},
		{"", otherKey, []string{"domain-add", lab, "devices=1"}},
		{"already one of your domains", "", []string{"domain-add", lab}},
		{"", "", []string{"domain-add", "zone=home.test.example", "nokey=1"}},
		{"none of your saved", "", []string{"domain-key", "zone=home.test.example"}},
		{"not one of your domains", "", []string{"domain-key", "zone=a.example"}},
		{"", otherKey, []string{"domain-key", lab}},
		{"'a b' is not a domain name", "", []string{"domain-add", "zone=a b"}},
		{"bad argument 'zone=b.example'", "", []string{"domain-add", lab, "zone=b.example"}},
		{"bad argument 'devices=1'", "", []string{"domain-key", lab, "devices=1"}},
		{"only a further domain", "", []string{"domain-set", "zone=int.example.org", "devices=1"}},
		{"only a further domain", "", []string{"domain-set", lab, "devices=2"}},
		{"", "", []string{"domain-set", lab, "devices=0"}},
		{"not a further domain", "", []string{"domain-remove", "zone=int.example.org"}},
		{"has no certificate yet", "", []string{"cert-files", lab}},
	} {
		expect(t, c, x.refused, x.key, x.argv...)
	}
	if len(left) > 0 {
		t.Error("test records stay behind:", left)
	}
	saved := c.tokenFile("lab.example.net")
	if text := readText(saved); strings.Contains(text, otherKey) || !strings.Contains(text, "=enc:v1:") {
		t.Error(text)
	}
	for zone, want := range map[string]string{"int.example.org": goodKey, "lab.example.org": goodKey, "lab.example.net": otherKey} {
		if key, err := c.savedKey(c.tokenFile(zone)); key != want {
			t.Error(zone, err)
		}
	}
	var rows []string
	for _, d := range expect(t, c, "", "", "domains-status")["domains"].([]any) {
		d := d.(map[string]any)
		rows = append(rows, fmt.Sprintf("%v %v %v %v %v", d["zone"], d["main"], d["devices"], d["has_key"], d["names"]))
	}
	if got := strings.Join(rows, "\n"); got != "int.example.org true true true 1\nlab.example.org false false true 1\n"+
		"lab.example.net false false true 1\nhome.test.example false false false 0" {
		t.Error(got)
	}

	// Removing one takes its names, key and certificate, and nothing else.
	c.renewed("lab.example.net", false, "rate limited")
	c.renewed("lab.example.org", true, "ok")
	if _, err := c.install("lab.example.net", "BEGIN CERTIFICATE", "PRIVATE KEY"); err != nil {
		t.Fatal(err)
	}
	expect(t, c, "", "", "domain-remove", lab)
	cert, key := c.certPaths("lab.example.net")
	if exists(saved) || exists(cert) || exists(key) || !exists(c.tokenFile("lab.example.org")) || !exists(c.tokenFile("int.example.org")) {
		t.Error("the wrong files are gone")
	}
	kept := ""
	for _, r := range c.loadZone().Records {
		if r.Source == "manual" {
			kept += r.Domain + " "
		}
	}
	if all := c.renewals(); len(all.Zones) != 1 || kept != "nas.int.example.org files.lab.example.org " {
		t.Error(all, kept)
	}

	st := c.loadZone()
	st.Enabled = false
	_ = c.saveZone(st)
	expect(t, c, "internal names are off", "", "domain-add", "zone=b.example")
	_ = os.Remove(filepath.Join(c.Run, "opsdesk-vpn-dnsmasq.pid"))
	st.Enabled = true
	_ = c.saveZone(st)
	expect(t, c, "is not running; run: docker compose up -d", "", "domain-add", "zone=b.example")
}

func TestDomainsStayWhenDNSRefuses(t *testing.T) {
	c, _ := certCall(t)
	before := readText(c.zoneFile())
	broke := errors.New("dnsmasq refuses it")
	err := c.changeZones(func(st *zoneState) { st.Zone, st.Records = "b.example", nil }, func() error {
		if c.zone != "b.example" || readText(c.zoneFile()) == before {
			t.Error("the new domain is not there when it is applied")
		}
		return broke
	})
	if err != broke || readText(c.zoneFile()) != before {
		t.Error(err, readText(c.zoneFile()))
	}
}

func TestFirstDomain(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("runs a program")
	}
	c, _ := certCall(t)
	_ = os.Remove(c.zoneFile())
	c.refreshZone()
	if got := expect(t, c, "", "", "cert-token-test"); got["ok"] != true || got["detail"] != "token is valid and active" {
		t.Error(got) // with no domain yet there is nothing to change with it
	}
	expect(t, c, "no internal DNS zone is set", "", "cert-renew")
	expect(t, c, "", goodKey, "domain-add", "zone=new.example.org")
	if st := c.loadZone(); st.Zone != "new.example.org" || !st.Enabled {
		t.Error(st)
	}
	if got := expect(t, c, "", "", "cert-token-test"); got["ok"] != true || got["detail"] != "the key can change example.org" {
		t.Error(got)
	}
	// What the certificate page saves is the same key.
	expect(t, c, "a valid email address", "", "cert-settings-save", "email=nobody")
	expect(t, c, "Cloudflare API token", "a b", "cert-settings-save", "email=ops@example.org")
	if got := expect(t, c, "", otherKey, "cert-settings-save", "email=ops@example.org"); got["token_configured"] != true {
		t.Error(got)
	}
	if key, err := c.savedKey(c.tokenFile(c.zone)); key != otherKey {
		t.Error(err)
	}
	if got := expect(t, c, "", "", "cert-token-test"); got["ok"] != false {
		t.Error(got)
	}
	_ = os.Remove(filepath.Join(c.Etc, "cloudflare.token"))
	if got := expect(t, c, "", "", "cert-settings-save", "email=ops@example.org", "clear_token=1"); got["token_configured"] != false {
		t.Error(got)
	}
	expect(t, c, "Cloudflare token not found", "", "cert-token-test")
}

func TestSavedKey(t *testing.T) {
	c := testCall(t)
	path := c.tokenFile("a.example")
	for text, want := range map[string]string{
		"CLOUDFLARE_DNS_API_TOKEN=abc\n": "abc", "# a note\n\nCLOUDFLARE_API_TOKEN = \"abc\"\r\n": "abc", "token='abc'": "abc", "\n abc \n": "abc",
		"OTHER=x\ntoken=abc\n": "abc", "": "", "# only a note\n": "", "token=": "", "token=a b": "", "a b": "", "token=enc:v1:AAAA": "",
	} {
		_ = writeNew(path, text, 0o600)
		if key, err := c.savedKey(path); key != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q, %v", text, key, err)
		}
	}
	if runtime.GOOS == "linux" {
		_ = writeNew(path, "token=abc", 0o640)
		if _, err := c.savedKey(path); err == nil || !strings.Contains(err.Error(), "must be root-owned and mode 0600") {
			t.Error(err)
		}
	}
}

func TestCloudflareAnswers(t *testing.T) {
	c := testCall(t)
	var status int
	var text string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status == http.StatusFound {
			w.Header().Set("Location", "/elsewhere")
		}
		if r.URL.Path == "/elsewhere" {
			t.Error("the key went elsewhere")
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, text)
	}))
	c.Cloudflare = api.URL
	for _, x := range []struct {
		status       int
		text         string
		active, edit string
	}{
		{403, `{}`, "Cloudflare refused the token (HTTP 403)", "cannot see"},
		{302, ``, "Cloudflare refused the token (HTTP 302)", "cannot see"},
		{200, `[]`, "unexpected reply from Cloudflare", "cannot see"},
		{200, `{"success":true,"result":{"status":"expired"}}`, "token is expired", "cannot see"},
		{200, strings.Repeat(" ", 256<<10) + "{}", "reply was cut off (over 262144 bytes).", "cut off"},
		{200, `{"success":false,"result":[{"id":"../x","name":"example.org"}],"errors":["?",{"message":"no"}]}`, "token is not valid", "(; no)"},
	} {
		status, text = x.status, x.text
		if _, err := c.active(goodKey); err == nil || !strings.Contains(err.Error(), x.active) {
			t.Errorf("%d %.80s: %v", x.status, x.text, err)
		}
		if _, err := c.mayEdit(goodKey, "a.example.org"); err == nil || !strings.Contains(err.Error(), x.edit) {
			t.Errorf("%d %.80s: %v", x.status, x.text, err)
		}
	}
	api.Close()
	if _, err := c.active(goodKey); err == nil || !strings.HasPrefix(err.Error(), "Cloudflare not reachable: ") || strings.Contains(err.Error(), goodKey) {
		t.Error(err)
	}
}

// testCert is a certificate for *.zone and zone, and its key.
func testCert(t *testing.T, zone string, until time.Time) (cert, key string) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{Country: []string{"US"}, Organization: []string{"Let's Encrypt"}, CommonName: "R13"}}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: zone}, NotAfter: until,
		DNSNames: []string{"*." + zone, zone}, IPAddresses: []net.IP{net.IPv4(10, 8, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, issuer, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := x509.MarshalPKCS8PrivateKey(private)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}))
}

func TestCertStatus(t *testing.T) {
	c, _ := certCall(t)
	c.refreshZone()
	if got := expect(t, c, "", "", "cert-status"); got["present"] != false || got["zone"] != "int.example.org" {
		t.Error(got)
	}
	cert, key := testCert(t, "int.example.org", time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC))
	if isNew, err := c.install(c.zone, cert, key); !isNew || err != nil {
		t.Error(err)
	}
	got := expect(t, c, "", "", "cert-status")
	for k, want := range map[string]any{
		"subject": "CN=int.example.org", "issuer": "C=US, O=Let's Encrypt, CN=R13", "not_after": "Jun  1 00:00:00 2027 GMT",
		"sans": "DNS:*.int.example.org, DNS:int.example.org, IP Address:10.8.0.1", "not_after_epoch": 1811808000.0, "present": true,
	} {
		if got[k] != want {
			t.Errorf("%s: %v", k, got[k])
		}
	}
	row := expect(t, c, "", "", "domains-status")["domains"].([]any)[0].(map[string]any)
	if row["present"] != true || row["self_signed"] != false || row["not_after_epoch"] != 1811808000.0 {
		t.Error(row)
	}
	if files := expect(t, c, "", "", "cert-files", "zone=int.example.org"); files["cert"] != cert || files["key"] != key {
		t.Error("not the files that were installed")
	}
}

func TestCertRenew(t *testing.T) {
	c, _ := certCall(t)
	expect(t, c, "certificate renewal failed: lego is not installed", "", "cert-renew")
	if runtime.GOOS != "linux" {
		t.Skip("lego is a shell script here")
	}
	expect(t, c, "", "", "domain-add", "zone=lab.example.org")
	expect(t, c, "", otherKey, "domain-add", "zone=lab.example.net")
	cert, key := testCert(t, "int.example.org", time.Now().Add(time.Hour))
	made := filepath.Join(c.acmeDir(), "certificates")
	for path, text := range map[string]string{filepath.Join(c.State, "new.crt"): cert, filepath.Join(c.State, "new.key"): key} {
		_ = writeNew(path, text, 0o600)
	}
	script := `#!/bin/sh
PATH=/usr/bin:/bin zone=${10} at=` + c.State + `
echo "$zone $CLOUDFLARE_DNS_API_TOKEN $*" >> $at/asked
[ "$zone" != lab.example.org ] || { echo rate limited >&2; exit 1; }
mkdir -p ` + made + `
name=_.$zone; [ "$zone" != lab.example.net ] || name=_$zone
cp $at/new.crt "` + made + `/$name.crt"; cp $at/new.key "` + made + `/$name.key"
`
	if err := writeNew(filepath.Join(c.Tools[0], "lego"), script, 0o755); err != nil {
		t.Fatal(err)
	}
	expect(t, c, "lab.example.org: certificate renewal failed: rate limited", "", "cert-renew") // the others are done
	asked := readText(filepath.Join(c.State, "asked"))
	for _, want := range []string{"int.example.org " + goodKey, "lab.example.org " + goodKey, "lab.example.net " + otherKey,
		"run --accept-tos --email admin@int.example.org --dns cloudflare --domains *.int.example.org --domains int.example.org --path "} {
		if !strings.Contains(asked, want) {
			t.Errorf("%s was not asked for: %s", want, asked)
		}
	}
	for _, zone := range []string{"int.example.org", "lab.example.net"} {
		certFile, keyFile := c.certPaths(zone)
		if st, err := os.Stat(keyFile); err != nil || st.Mode().Perm() != 0o600 || readText(certFile) != cert {
			t.Error(zone, err)
		}
	}
	if all := c.renewals(); !*all.OK || !*all.Zones["lab.example.net"].OK || *all.Zones["lab.example.org"].OK || all.Zones["lab.example.org"].Detail != "rate limited\n" {
		t.Errorf("%+v", all)
	}
	if got := expect(t, c, "", "", "cert-renew", "zone=int.example.org"); got["changed"] != false {
		t.Error(got)
	}
	_ = writeNew(c.certConf(), "email=nobody\n", 0o600)
	expect(t, c, "cert email is missing/invalid", "", "cert-renew", "zone=int.example.org")
	_ = os.Chmod(c.certConf(), 0o644)
	expect(t, c, "must be root-owned and mode 0600", "", "cert-renew", "zone=int.example.org")
}

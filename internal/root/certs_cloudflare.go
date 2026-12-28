package root

// The Cloudflare keys: where they are kept, and what each may change.

import (
	"cmp"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const keyPurpose = "cloudflare.token"

var (
	typedKeyRe = regexp.MustCompile(`^[A-Za-z0-9_-]{20,200}$`)
	// A line NAME=key, or the key alone.
	savedKeyRe = regexp.MustCompile(`(?m)^[ \t]*(?:(?:CLOUDFLARE_DNS_API_TOKEN|CLOUDFLARE_API_TOKEN|token)[ \t]*=[ \t]*["']?([^\s"']+)["']?|([^\s#=]+))[ \t\r]*$`)
)

func (h *Helper) keyDir() string { return filepath.Join(h.Etc, "cloudflare.d") }

// tokenFile is where a domain's key is kept. The main domain's has always been in cloudflare.token.
func (c *Call) tokenFile(zone string) string {
	own := filepath.Join(c.keyDir(), zone+".token")
	if zone == c.zone && !exists(own) {
		return filepath.Join(c.Etc, "cloudflare.token")
	}
	return own
}

func (c *Call) savedKey(path string) (string, error) {
	st, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", die("Cloudflare token not found: %s", path)
	case err != nil:
		return "", err
	case !rootOnly(st):
		return "", die("Cloudflare token file %s must be root-owned and mode 0600", path)
	}
	m := savedKeyRe.FindStringSubmatch(readText(path))
	if m == nil {
		return "", die("Cloudflare token file %s is empty or malformed", path)
	}
	key, err := c.unseal(m[1]+m[2], keyPurpose)
	if err != nil {
		return "", die("%v", err)
	}
	return key, nil
}

func (c *Call) saveKey(zone, key string) error {
	sealed, err := c.seal(key, keyPurpose)
	if err == nil {
		err = os.MkdirAll(c.keyDir(), 0o700)
	}
	if err != nil {
		return err
	}
	return writeNew(c.tokenFile(zone), "# Cloudflare API key (Zone: Read and DNS: Edit), set in OpsDesk.\n"+
		"CLOUDFLARE_DNS_API_TOKEN="+sealed+"\n", 0o600)
}

// typedKey is the key on stdin, or "".
func (c *Call) typedKey(what string) (string, error) {
	text, err := io.ReadAll(io.LimitReader(c.in, 257))
	key := strings.TrimSpace(string(text))
	if err == nil && key != "" && !typedKeyRe.MatchString(key) {
		err = die("that does not look like a Cloudflare API %s (letters, digits, - and _)", what)
	}
	return key, err
}

// saveKeyFor keeps the key on stdin for a domain, or without one a saved key; either only when it works there.
func (c *Call) saveKeyFor(zone string) error {
	key, err := c.typedKey("key")
	if err != nil {
		return err
	}
	if key != "" {
		_, err = c.mayEdit(key, zone)
	} else if key = c.fittingKey(zone); key == "" {
		err = die("none of your saved Cloudflare keys can change %s: paste one that can", zone)
	}
	if err != nil {
		return err
	}
	return c.saveKey(zone, key)
}

// fittingKey is a saved key that can change a domain, or "".
func (c *Call) fittingKey(zone string) string {
	files, _ := filepath.Glob(filepath.Join(c.keyDir(), "keys", "k-*.token")) // from before version 4
	for _, z := range c.zones() {
		files = append(files, c.tokenFile(z))
	}
	others, _ := filepath.Glob(filepath.Join(c.keyDir(), "*.token"))
	tried := map[string]bool{}
	for _, path := range append(files, others...) {
		key, err := c.savedKey(path)
		if err != nil || tried[key] {
			continue
		}
		if _, err := c.mayEdit(key, zone); err == nil {
			return key
		}
		tried[key] = true
	}
	return ""
}

func (c *Call) cmdCertTokenTest([]string) error {
	key, err := c.savedKey(c.tokenFile(c.zone))
	if err != nil {
		return err
	}
	var detail string
	if c.zone == "" {
		detail, err = c.active(key)
	} else {
		detail, err = c.mayEdit(key, c.zone)
	}
	if err != nil {
		detail = err.Error()
	}
	return c.answer(map[string]any{"ok": err == nil, "detail": detail})
}

type cloudflareAnswer struct {
	Success bool
	Errors  []struct{ Message string }
	Result  json.RawMessage
	status  int
}

// cloudflare asks its API. The key goes there and nowhere else, so a redirect is not followed. An answer that makes
// no sense is one without success.
func (h *Helper) cloudflare(key, method, path, body string) (a cloudflareAnswer, err error) {
	const most = 256 << 10
	req, err := http.NewRequest(method, h.Cloudflare+path, strings.NewReader(body))
	if err != nil {
		return a, err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	client := http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := client.Do(req)
	var data []byte
	if err == nil {
		defer r.Body.Close()
		a.status = r.StatusCode
		data, err = io.ReadAll(io.LimitReader(r.Body, most+1))
	}
	if err == nil && len(data) > most {
		err = fmt.Errorf("Cloudflare's reply was cut off (over %d bytes).", most) //nolint:staticcheck // a whole sentence
	}
	if err != nil {
		return a, die("%.200s", "Cloudflare not reachable: "+err.Error())
	}
	_ = json.Unmarshal(data, &a)
	return a, nil
}

// active asks whether a key is one at all, for as long as there is no domain to try it on.
func (h *Helper) active(key string) (string, error) {
	a, err := h.cloudflare(key, "GET", "/user/tokens/verify", "")
	var token struct{ Status string }
	_ = json.Unmarshal(a.Result, &token)
	switch {
	case err != nil:
		return "", err
	case a.status/100 != 2:
		return "", die("Cloudflare refused the token (HTTP %d)", a.status)
	case a.Result == nil:
		return "", die("unexpected reply from Cloudflare")
	case a.Success && token.Status == "active":
		return "token is valid and active", nil
	}
	return "", die("token is %s", cmp.Or(token.Status, "not valid"))
}

// mayEdit says whether a key can change a domain's records, as Let's Encrypt needs. It adds a small test record and
// removes it again: a key can be valid and still not be allowed to.
func (h *Helper) mayEdit(key, domain string) (string, error) {
	var found []struct{ ID, Name string }
	for at := domain; len(found) == 0; _, at, _ = strings.Cut(at, ".") {
		if !strings.Contains(at, ".") {
			return "", die("this Cloudflare key cannot see %s: it needs Zone: Read and DNS: Edit for that domain", domain)
		}
		a, err := h.cloudflare(key, "GET", "/zones?name="+at, "")
		if err != nil {
			return "", err
		}
		if a.status == http.StatusBadRequest || a.status == http.StatusUnauthorized {
			return "", die("Cloudflare does not accept this key")
		}
		_ = json.Unmarshal(a.Result, &found)
	}
	name, records := cmp.Or(found[0].Name, domain), "/zones/"+url.PathEscape(found[0].ID)+"/dns_records"
	a, err := h.cloudflare(key, "POST", records,
		fmt.Sprintf(`{"type":"TXT","name":"_opsdesk-check.%s","content":"\"opsdesk-%s\"","ttl":60}`, domain, rand.Text()))
	if err != nil {
		return "", err
	}
	if !a.Success {
		var why []string
		for _, e := range a.Errors {
			why = append(why, e.Message)
		}
		return "", die("this Cloudflare key can see %s but not change its records (%.120s)",
			name, cmp.Or(strings.Join(why, "; "), fmt.Sprintf("HTTP %d", a.status)))
	}
	var made struct{ ID string }
	_ = json.Unmarshal(a.Result, &made)
	a, err = h.cloudflare(key, "DELETE", records+"/"+url.PathEscape(made.ID), "")
	if err != nil {
		return "", err
	}
	if !a.Success {
		log.Printf("the test record _opsdesk-check.%s could not be removed from Cloudflare (HTTP %d)", domain, a.status)
	}
	return "the key can change " + name, nil
}

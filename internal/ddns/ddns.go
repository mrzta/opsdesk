// Package ddns keeps a name at Cloudflare pointing at the machine it runs on, for one whose address on the internet changes: a server at
// home. It asks Cloudflare which address it is seen with, and changes the A record (and AAAA, when asked) of the name when that is another one.
//
// It is a program of its own (cmd/cloudflare-ddns, the image in ddns/), and knows nothing of the VPN. The token is one of Cloudflare for
// this zone alone (Zone, DNS, Edit); it is only ever sent to Cloudflare's API, and never logged.
package ddns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	cloudflare = "https://api.cloudflare.com/client/v4"
	// Cloudflare's own resolver answers with the address it sees. By address, so that the question can only go out over IPv4 or over IPv6.
	seen4 = "https://1.1.1.1/cdn-cgi/trace"
	seen6 = "https://[2606:4700:4700::1111]/cdn-cgi/trace"

	usual    = 5 * time.Minute
	shortest = time.Minute
	again    = time.Hour // the record is looked at once more, also when the address is the same: somebody can change it by hand
	newTTL   = 60        // seconds, for a record that is made here
)

// Config is what it needs to know.
type Config struct {
	Token  string            // for every name that has none of its own
	Tokens map[string]string // name: the token for it, when the names are in zones of several accounts or tokens
	Names  []string          // vpn.example.com
	IPv6   bool              // the AAAA record as well
	Every  time.Duration     // how often the address is looked at

	API, Seen4, Seen6 string                   // "": Cloudflare's
	Client            *http.Client             // nil: one of its own
	Log               func(string, ...any)     // nil: nothing is said
	Sleep             func(time.Duration) bool // nil: until ctx ends; false ends Run
}

var (
	name  = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)
	token = regexp.MustCompile(`^[A-Za-z0-9_-]{20,200}$`)
	id    = regexp.MustCompile(`^[0-9a-f]{32}$`) // of a zone or a record: it becomes part of an address
)

// FromEnv reads the settings: DDNS_NAME (several with commas) with CLOUDFLARE_API_TOKEN_FILE or CLOUDFLARE_API_TOKEN, or DDNS_LIST, a file
// with a list of names that each have a token (list.go), or both. And DDNS_IPV6 and DDNS_EVERY.
func FromEnv(get func(string) string, read func(string) ([]byte, error)) (Config, error) {
	c := Config{Every: usual}
	names, err := parseNames(get("DDNS_NAME"))
	if err != nil {
		return c, fmt.Errorf("DDNS_NAME has to be a name like home.example.com, and not: %.100s", err.Error())
	}
	c.Names = names
	if file := get("DDNS_LIST"); file != "" {
		if err := c.readList(file, get("DDNS_KEY_FILE"), read); err != nil {
			return c, err
		}
	}
	if len(c.Names) == 0 {
		return c, errors.New("there is no name to keep up to date: set DDNS_NAME, like DDNS_NAME=home.example.com")
	}
	c.Token = strings.TrimSpace(get("CLOUDFLARE_API_TOKEN"))
	if file := get("CLOUDFLARE_API_TOKEN_FILE"); file != "" {
		text, err := read(file)
		if err != nil {
			return c, fmt.Errorf("the token of Cloudflare could not be read from %s: is the file there, and may this program read it?", file)
		}
		c.Token = strings.TrimSpace(string(text))
	}
	if len(names) > 0 && !token.MatchString(c.Token) {
		return c, errors.New("there is no API token of Cloudflare in CLOUDFLARE_API_TOKEN or in the file of CLOUDFLARE_API_TOKEN_FILE: make one at dash.cloudflare.com, My Profile, API Tokens, with the template \"Edit zone DNS\" for your zone")
	}
	switch strings.ToLower(strings.TrimSpace(get("DDNS_IPV6"))) {
	case "", "0", "false", "no", "off":
	case "1", "true", "yes", "on":
		c.IPv6 = true
	default:
		return c, errors.New("DDNS_IPV6 is 1 or nothing")
	}
	if every := strings.TrimSpace(get("DDNS_EVERY")); every != "" {
		d, err := time.ParseDuration(every)
		if err != nil || d < shortest || d > 24*time.Hour {
			return c, errors.New("DDNS_EVERY is a time like 5m, from 1m to 24h")
		}
		c.Every = d
	}
	return c, nil
}

// parseNames reads names with commas between them. The error is the one that is not a name.
func parseNames(text string) (names []string, err error) {
	for _, n := range strings.Split(text, ",") {
		n = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")
		switch {
		case n == "":
		case !name.MatchString(n) || len(n) > 253:
			return nil, errors.New(n)
		default:
			names = append(names, n)
		}
	}
	return names, nil
}

// tokenFor is the token that may change this name.
func (c *Config) tokenFor(name string) string {
	if own := c.Tokens[name]; own != "" {
		return own
	}
	return c.Token
}

func (c *Config) defaults() {
	if c.API == "" {
		c.API, c.Seen4, c.Seen6 = cloudflare, seen4, seen6
	}
	if c.Every <= 0 {
		c.Every = usual
	}
	if c.Log == nil {
		c.Log = func(string, ...any) {}
	}
	if c.Client == nil {
		// Never to another host than the one that was asked: the token would go with it.
		c.Client = &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
}

// kind is one of the two records.
type kind struct {
	record string // A or AAAA
	seen   string
}

// updater remembers what it did, so that Cloudflare is only asked when something may have changed.
type updater struct {
	Config
	zones map[string]string // name: its zone
	set   map[string]netip.Addr
	at    map[string]time.Time
	said  map[string]string
	now   func() time.Time
}

// Run keeps the names up to date until ctx ends.
func Run(ctx context.Context, c Config) {
	u := newUpdater(c)
	u.Log("keeping %s up to date at Cloudflare, looking every %s", strings.Join(u.Names, ", "), u.Every)
	sleep := u.Sleep
	if sleep == nil {
		sleep = func(d time.Duration) bool {
			select {
			case <-ctx.Done():
				return false
			case <-time.After(d):
				return true
			}
		}
	}
	for {
		rest := u.Every
		if !u.Once(ctx) {
			rest = shortest // what did not work is tried again soon
		}
		if ctx.Err() != nil || !sleep(rest) {
			return
		}
	}
}

// Once looks at the address and changes what has to change. false: something did not work.
func Once(ctx context.Context, c Config) bool { return newUpdater(c).Once(ctx) }

func newUpdater(c Config) *updater {
	c.defaults()
	return &updater{Config: c, zones: map[string]string{}, set: map[string]netip.Addr{}, at: map[string]time.Time{}, said: map[string]string{}, now: time.Now}
}

func (u *updater) Once(ctx context.Context) bool {
	kinds := []kind{{"A", u.Seen4}}
	if u.IPv6 {
		kinds = append(kinds, kind{"AAAA", u.Seen6})
	}
	ok := true
	for _, k := range kinds {
		ip, err := u.address(ctx, k)
		if err != nil {
			u.problem(k.record, "the address of this server on the internet is not known: "+err.Error())
			ok = false
			continue
		}
		u.problem(k.record, "")
		for _, n := range u.Names {
			key := k.record + " " + n
			if u.set[key] == ip && u.now().Sub(u.at[key]) < again {
				continue
			}
			if err := u.point(ctx, k.record, n, ip); err != nil {
				u.problem(key, n+" was not changed: "+err.Error())
				delete(u.set, key)
				ok = false
				continue
			}
			u.problem(key, "")
			u.set[key], u.at[key] = ip, u.now()
		}
	}
	return ok
}

// problem says what is wrong once, and once that it is over.
func (u *updater) problem(about, text string) {
	was := u.said[about]
	switch {
	case text == was:
		return
	case text == "":
		u.Log("%s: it works again", about)
	default:
		u.Log("[warn] %s", text)
	}
	u.said[about] = text
}

// address is the one that Cloudflare sees this server with. Only one of the internet counts: a wrong answer must not take the name away.
func (u *updater) address(ctx context.Context, k kind) (netip.Addr, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.seen, nil)
	if err != nil {
		return netip.Addr{}, err
	}
	resp, err := u.Client.Do(req)
	if err != nil {
		return netip.Addr{}, plain(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if resp.StatusCode != http.StatusOK {
		return netip.Addr{}, fmt.Errorf("Cloudflare answered %d", resp.StatusCode)
	}
	for _, line := range strings.Split(string(body), "\n") {
		text, found := strings.CutPrefix(strings.TrimSpace(line), "ip=")
		if !found {
			continue
		}
		ip, err := netip.ParseAddr(text)
		if err != nil || ip.Zone() != "" || !public(ip) || ip.Is4() != (k.record == "A") {
			return netip.Addr{}, errors.New("Cloudflare answered with an address that is not one of the internet")
		}
		return ip, nil
	}
	return netip.Addr{}, errors.New("Cloudflare did not say an address")
}

func public(ip netip.Addr) bool {
	shared := netip.MustParsePrefix("100.64.0.0/10") // a provider's own network: nobody reaches a server there
	return ip.IsValid() && ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.Is4In6() && !shared.Contains(ip)
}

// plain is an error of the network without the address that was asked, in a few words.
func plain(err error) error {
	var u *url.Error
	if errors.As(err, &u) {
		err = u.Err
	}
	var n net.Error
	if errors.As(err, &n) && n.Timeout() {
		return errors.New("no answer in time")
	}
	return err
}

type record struct {
	ID      string `json:"id"`
	Content string `json:"content"`
	Proxied bool   `json:"proxied"`
}

// point makes the record of that name say this address. A record that is right is left alone, and of one that is there only the address
// changes: how long it counts, and whether Cloudflare stands in between, stay as the owner chose.
func (u *updater) point(ctx context.Context, kind, name string, ip netip.Addr) error {
	token := u.tokenFor(name)
	zone, err := u.zone(ctx, token, name)
	if err != nil {
		return err
	}
	var found []record
	query := url.Values{"type": {kind}, "name": {name}}
	if err := u.call(ctx, token, http.MethodGet, "/zones/"+zone+"/dns_records?"+query.Encode(), nil, &found); err != nil {
		return err
	}
	switch {
	case len(found) > 1:
		return fmt.Errorf("it has %d %s records at Cloudflare, and only one can follow this server: delete the others there", len(found), kind)
	case len(found) == 0:
		made := map[string]any{"type": kind, "name": name, "content": ip.String(), "ttl": newTTL, "proxied": false, "comment": "cloudflare-ddns keeps this up to date"}
		if err := u.call(ctx, token, http.MethodPost, "/zones/"+zone+"/dns_records", made, nil); err != nil {
			return err
		}
		u.Log("%s: new %s record, %s", name, kind, ip)
		return nil
	}
	have := found[0]
	if have.Proxied {
		u.problem("proxied "+kind+" "+name, name+" goes through Cloudflare's proxy (the orange cloud): that passes web pages on and nothing else, so for a VPN, SSH or a game switch it to \"DNS only\" there")
	} else {
		u.problem("proxied "+kind+" "+name, "")
	}
	if was, err := netip.ParseAddr(have.Content); err == nil && was == ip {
		return nil
	}
	if !id.MatchString(have.ID) {
		return errors.New("Cloudflare gave an answer that is not understood")
	}
	if err := u.call(ctx, token, http.MethodPatch, "/zones/"+zone+"/dns_records/"+have.ID, map[string]any{"content": ip.String()}, nil); err != nil {
		return err
	}
	u.Log("%s: %s is now %s, and was %.45s", name, kind, ip, have.Content)
	return nil
}

// zone is the one that the name is in: the longest that the token may see. vpn.home.example.com is asked for as itself, then as
// home.example.com, then as example.com.
func (u *updater) zone(ctx context.Context, token, name string) (string, error) {
	if found := u.zones[name]; found != "" {
		return found, nil
	}
	for rest := name; strings.Contains(rest, "."); _, rest, _ = strings.Cut(rest, ".") {
		var all []struct{ ID, Name string }
		if err := u.call(ctx, token, http.MethodGet, "/zones?"+url.Values{"name": {rest}}.Encode(), nil, &all); err != nil {
			return "", err
		}
		if len(all) == 1 && strings.EqualFold(all[0].Name, rest) && id.MatchString(all[0].ID) {
			u.zones[name] = all[0].ID
			return all[0].ID, nil
		}
	}
	return "", errors.New("the token does not reach the zone of this name at Cloudflare: make one with \"Edit zone DNS\" for that zone")
}

// call asks Cloudflare's API. What it says about a no is for the person; the token is in nothing that comes back.
func (u *updater) call(ctx context.Context, token, method, path string, send, result any) error {
	var body io.Reader
	if send != nil {
		text, err := json.Marshal(send)
		if err != nil {
			return err
		}
		body = bytes.NewReader(text)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.API+path, body)
	if err != nil {
		return errors.New("the request could not be made")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if send != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := u.Client.Do(req)
	if err != nil {
		return fmt.Errorf("Cloudflare does not answer: %w", plain(err))
	}
	defer resp.Body.Close()
	var got struct {
		Success bool
		Errors  []struct {
			Code    int
			Message string
		}
		Result json.RawMessage
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err := json.Unmarshal(raw, &got); err != nil {
		return fmt.Errorf("Cloudflare answered %d, and not as its API does", resp.StatusCode)
	}
	if !got.Success || resp.StatusCode/100 != 2 {
		said := fmt.Sprintf("Cloudflare said no (%d)", resp.StatusCode)
		if len(got.Errors) > 0 {
			said = fmt.Sprintf("Cloudflare said: %.200s (%d)", strings.ReplaceAll(got.Errors[0].Message, token, "…"), got.Errors[0].Code)
		}
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			said += ". Is the token still there, and is it for this zone, with Zone, DNS, Edit?"
		}
		return errors.New(said)
	}
	if result == nil {
		return nil
	}
	if err := json.Unmarshal(got.Result, result); err != nil {
		return errors.New("Cloudflare gave an answer that is not understood")
	}
	return nil
}

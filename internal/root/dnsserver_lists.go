package root

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// ---- dns-settings.json: what the DNS page saves, and what became of it

type dnsSettings struct {
	dnsChoices
	BlockedCount int            `json:"blocked_count"`
	ListCounts   map[string]int `json:"list_counts"`
	ListsUpdated int64          `json:"lists_updated,omitzero"`
	ListsError   string         `json:"lists_error,omitzero"`
}

type dnsChoices struct {
	Upstreams []string `json:"upstreams"` // whom dnsmasq asks: addresses, also with #port
	Blocking  bool     `json:"blocking"`
	Nightly   bool     `json:"nightly"` // the lists are fetched again every night
	Lists     []string `json:"lists"`
	Allow     []string `json:"allow"` // never blocked, with all below them
}

type listPreset struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	URL   string `json:"url"`
}

// HaGeZi's lists are no longer at GitHub, where every server had them from: the address answers 404, and a server with only that list
// blocked nothing. They are at the project's own mirror at GitLab, with the same names. A list that somebody has from the old place
// is fetched from the new one.
const (
	hageziWas = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/"
	hageziNow = "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/"
)

var listPresets = []listPreset{
	{"hagezi-pro", "HaGeZi Multi PRO (ads, tracking, malware; recommended)", "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/wildcard/pro-onlydomains.txt"},
	{"hagezi-light", "HaGeZi Multi LIGHT (fewer blocks, almost never breaks a site)", "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/wildcard/light-onlydomains.txt"},
	{"hagezi-ultimate", "HaGeZi Multi ULTIMATE (strictest; can break some sites)", "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/wildcard/ultimate-onlydomains.txt"},
	{"stevenblack", "StevenBlack unified hosts (ads and malware)", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"},
}

func (h *Helper) dnsSettingsFile() string { return filepath.Join(h.State, "dns-settings.json") }

func (h *Helper) dnsSettings() *dnsSettings {
	st := &dnsSettings{
		dnsChoices: dnsChoices{Blocking: true, Nightly: true, Lists: []string{listPresets[0].URL}, Allow: []string{}},
		ListCounts: map[string]int{},
	}
	readJSON(h.dnsSettingsFile(), st)
	for i, address := range st.Lists {
		if rest, moved := strings.CutPrefix(address, hageziWas); moved {
			st.Lists[i] = hageziNow + rest
		}
	}
	if len(st.Upstreams) == 0 {
		st.Upstreams = []string{"9.9.9.9", "149.112.112.112"} // Quad9: it also refuses known malware
	}
	return st
}

func (h *Helper) saveDNSSettings(st *dnsSettings) error {
	return writeJSON(h.dnsSettingsFile(), st, 0o644)
}

// check refuses what dnsmasq must not get, and brings the rest in one form.
func (st *dnsChoices) check() (err error) {
	if st.Upstreams, err = each(st.Upstreams, checkUpstream); err != nil {
		return err
	}
	if len(st.Upstreams) == 0 {
		return die("give at least one upstream DNS server")
	}
	st.Upstreams = st.Upstreams[:min(6, len(st.Upstreams))]
	if st.Lists, err = each(st.Lists, checkListAddress); err != nil {
		return err
	}
	if len(st.Lists) > 8 {
		return die("at most 8 blocklists")
	}
	if st.Allow, err = each(st.Allow, func(text string) (string, error) {
		if d := dnsDomain(text); d != "" {
			return d, nil
		}
		return "", die("bad domain in the allowlist: %s", quoted(text))
	}); err != nil {
		return err
	}
	if len(st.Allow) > 500 {
		return die("at most 500 allowed domains")
	}
	slices.Sort(st.Allow)
	return nil
}

// each checks every item that is not empty and keeps one of those that are the same.
func each(list []string, check func(string) (string, error)) ([]string, error) {
	out := []string{}
	for _, text := range list {
		if strings.TrimSpace(text) == "" {
			continue
		}
		item, err := check(text)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(out, item) {
			out = append(out, item)
		}
	}
	return out, nil
}

// checkUpstream: an address, also with #port as dnsmasq writes it.
func checkUpstream(text string) (string, error) {
	shown := quoted(fmt.Sprintf("%.60s", text))
	host, port, _ := strings.Cut(strings.TrimSpace(text), "#")
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Zone() != "" { // a zone can hold anything, new lines too
		return "", die("bad upstream DNS server %s (want an IP address, optionally #port)", shown)
	}
	if plain := ip.Unmap(); plain.IsLoopback() || plain.IsUnspecified() {
		return "", die("upstream DNS server %s would ask this server itself", ip)
	}
	if port != "" && !validPort(port) {
		return "", die("bad port in %s", shown)
	}
	return strings.TrimSuffix(ip.String()+"#"+port, "#"), nil
}

var listAddressRe = regexp.MustCompile(`^https://[A-Za-z0-9.-]{1,253}(:\d{1,5})?/[A-Za-z0-9._~%/+=&?-]{0,500}$`)

func checkListAddress(text string) (string, error) {
	text = strings.TrimSpace(text)
	if i := slices.IndexFunc(listPresets, func(p listPreset) bool { return p.ID == text }); i >= 0 {
		return listPresets[i].URL, nil
	}
	if !listAddressRe.MatchString(text) {
		return "", die("bad blocklist address %s (want an https:// address)", quoted(text))
	}
	return text, nil
}

// ---- the blocklists

const (
	listMaxBytes = 64 << 20
	listMaxNames = 2_000_000
)

// listFile keeps the names of one list, sorted, one on a line.
func (h *Helper) listFile(address string) string {
	sum := sha256.Sum256([]byte(address))
	return filepath.Join(h.dnsDir(), "lists", hex.EncodeToString(sum[:12])+".txt")
}

// listsMissing: ad blocking is on, and a list was never fetched.
func (h *Helper) listsMissing(st *dnsSettings) bool {
	return st.Blocking && slices.ContainsFunc(st.Lists, func(address string) bool { return !exists(h.listFile(address)) })
}

// listed are the names on all the lists, sorted, and how many each list has.
func (h *Helper) listed(st *dnsSettings) (names []string, counts map[string]int) {
	counts = map[string]int{}
	for _, address := range st.Lists {
		list := strings.Fields(readText(h.listFile(address)))
		names, counts[address] = append(names, list...), len(list)
	}
	slices.Sort(names)
	return slices.Compact(names), counts
}

// fetchLists downloads every list again. One that fails keeps its last copy, and is named in what this returns.
func (h *Helper) fetchLists(st *dnsSettings) (failed []string) {
	failed = []string{}
	for _, address := range st.Lists {
		if err := h.fetchList(address); err != nil {
			kept := "last copy kept"
			if !exists(h.listFile(address)) {
				kept = "no copy yet, nothing blocked from it"
			}
			failed = append(failed, fmt.Sprintf("%s: %.120s (%s)", address, err, kept))
		}
	}
	st.ListsUpdated, st.ListsError = time.Now().Unix(), fmt.Sprintf("%.600s", strings.Join(failed, "; "))
	return failed
}

func (h *Helper) fetchList(address string) error {
	onlyHTTPS := func(to *http.Request, before []*http.Request) error {
		if to.URL.Scheme != "https" {
			return errors.New("not an https:// address")
		}
		if len(before) > 9 {
			return errors.New("too many redirects")
		}
		return nil
	}
	req, err := http.NewRequest(http.MethodGet, address, nil)
	if err == nil {
		err = onlyHTTPS(req, nil)
	}
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "opsdesk-vpn")
	web := http.Client{Transport: h.Web, Timeout: 2 * time.Minute, CheckRedirect: onlyHTTPS}
	resp, err := web.Do(req)
	if err != nil {
		return errors.Unwrap(err) // without the address, which is named already
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP Error %d: %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	body := &io.LimitedReader{R: resp.Body, N: listMaxBytes + 1}
	names, err := parseBlocklist(body)
	switch {
	case err != nil:
		return err
	case body.N == 0:
		return fmt.Errorf("larger than %d MiB", listMaxBytes>>20)
	case len(names) == 0:
		return errors.New("no domain names in it")
	}
	return writeNew(h.listFile(address), strings.Join(names, "\n")+"\n", 0o644)
}

// A line of dnsmasq's ("local=/ads.example/", "address=/ads.example/0.0.0.0") or an adblock rule ("||ads.example^").
var listRuleRe = regexp.MustCompile(`^(?:(?:local|address|server)=/([^/]*)/.*|\|\|([^/$^]*)\^[^/$]*)$`)

// parseBlocklist reads the names from a list while it comes in, whatever its form: those above, a name on each line, or
// a hosts file ("0.0.0.0 ads.example"). Only names come out: nothing else of a list ever gets to dnsmasq.
func parseBlocklist(list io.Reader) (names []string, err error) {
	for lines := bufio.NewReader(list); err == nil; {
		var line string
		line, err = lines.ReadString('\n')
		if i := strings.IndexAny(line, "#!"); i >= 0 {
			line = line[:i]
		}
		words := strings.Fields(line)
		if m := listRuleRe.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			words = []string{m[1] + m[2]}
		} else if len(words) > 1 {
			if _, err := netip.ParseAddr(words[0]); err != nil {
				continue
			}
			words = words[1:]
		}
		for _, word := range words {
			if d := dnsDomain(word); d != "" && d != "localhost.localdomain" && len(names) < listMaxNames {
				names = append(names, d)
			}
		}
	}
	if err != io.EOF {
		return nil, err
	}
	slices.Sort(names)
	return slices.Compact(names), nil
}

package core

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mrzta/opsdesk/internal/helper"
	"github.com/mrzta/opsdesk/internal/jsonstate"
	"github.com/mrzta/opsdesk/internal/pia"
	"github.com/mrzta/opsdesk/internal/secretbox"
)

// A public VPN provider as an exit node: Private Internet Access with your own account, or any other one with
// the WireGuard file it gives you. The account is saved encrypted, never returned and never logged. A
// connection that stops answering is made again.

const (
	renewAfter   = 120      // seconds without an answer before the connection is made again
	renewWait    = 300      // between two tries
	refusedWait  = 6 * 3600 // after the provider refused the account: more tries could lock it
	providerFile = 8192     // the largest WireGuard file
	piaPurpose   = "vpn.pia.password"
)

var (
	exitNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)
	notNameRe  = regexp.MustCompile(`[^A-Za-z0-9]+`)
	fileHostRe = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$`)
)

type savedLink struct {
	Kind    string            `json:"kind"`
	Place   string            `json:"place,omitempty"`
	Host    string            `json:"host,omitempty"`
	Port    string            `json:"port,omitempty"`
	Link    map[string]string `json:"link,omitempty"`
	Problem string            `json:"problem,omitempty"`
	Next    float64           `json:"next,omitempty"`
}

type savedAccount struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type providerData struct {
	Links  map[string]*savedLink `json:"links"`
	PIA    *savedAccount         `json:"pia,omitempty"`
	Direct map[string]string     `json:"direct,omitempty"` // where older versions noted who connects to an exit by itself
}

// Providers keeps the public VPNs in vpn-providers.json.
type Providers struct {
	path, state string
	mu          sync.Mutex
	// What is asked at Private Internet Access; a test stands in for it.
	Places  func(ctx context.Context) ([]pia.Place, error)
	Connect func(ctx context.Context, user, password, place, publicKey string) (pia.Link, error)
}

// NewProviders keeps them in path.
func NewProviders(path, state string) *Providers {
	client := &pia.Client{}
	return &Providers{path: path, state: state, Places: client.Places, Connect: client.Connect}
}

func (p *Providers) load() providerData {
	var d providerData
	if p != nil {
		_, _ = jsonstate.ReadJSON(p.path, &d)
	}
	if d.Links == nil {
		d.Links = map[string]*savedLink{}
	}
	return d
}

func (p *Providers) save(d providerData) error { return jsonstate.WriteJSON(p.path, d) }

func (p *Providers) account(d providerData) (user, password string) {
	if d.PIA == nil {
		return "", ""
	}
	return d.PIA.Username, secretbox.UnsealOrBlank(d.PIA.Password, piaPurpose, p.state)
}

// notes is why an exit could not be connected again.
func (p *Providers) notes() map[string]string {
	out := map[string]string{}
	for name, x := range p.load().Links {
		out[name] = x.Problem
	}
	return out
}

// byItself is whether a device can connect to this exit node by itself, so that its traffic never passes this server.
// A provider's file holds one key for one connection, so only an account can do that. The link itself says so, not
// what is saved here: that can be gone, as after a backup came back, and then such an exit would be taken for one that
// only this server reaches.
func byItself(links map[string]any, node string) bool {
	return slices.ContainsFunc(rows(links["nodes"]), func(n map[string]any) bool { return n["name"] == node && n["provider"] == "pia" })
}

const accountGone = "Your Private Internet Access account is not saved on this server, as after a backup came back. Press Add, and add it again with the same place"

// adopt notes the exits of a provider that are there without a note, as after a backup came back. name is the one for
// the place that is added now: that exit is used again, with the devices that have chosen it.
func (p *Providers) adopt(ctx context.Context, d *providerData, links map[string]any, place string) (name string) {
	ids := map[string]string{}
	for _, n := range rows(links["nodes"]) {
		node := str(n["name"])
		if n["provider"] != "pia" || d.Links[node] != nil {
			continue
		}
		if len(ids) == 0 {
			places, err := p.Places(ctx)
			if err != nil {
				return ""
			}
			for _, x := range places {
				ids[x.Name] = x.ID
			}
		}
		if id := ids[str(n["place"])]; id != "" {
			if d.Links[node] = (&savedLink{Kind: "pia", Place: id}); id == place && name == "" {
				name = node
			}
		}
	}
	return name
}

// LockDirect gives the helper what older versions noted here: from now on it carries nothing of those devices.
func (p *Providers) LockDirect(ctx context.Context, hc helper.Client) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	d := p.load()
	if len(d.Direct) == 0 {
		return nil
	}
	var failed error
	for device, node := range d.Direct {
		if d.Links[node] != nil {
			if _, err := hc.Call(ctx, []string{"exit-direct", device, node}, nil); err != nil && err.Error() != "no such client" {
				failed = err // tried again in a minute
				continue
			}
		}
		delete(d.Direct, device)
	}
	return errors.Join(failed, p.save(d))
}

// connectDirectly makes a device's own key known at the exit node: what the device needs to connect there
// itself. Its private key never comes here, and the account never goes to the device.
func (p *Providers) connectDirectly(ctx context.Context, name, publicKey string) (pia.Link, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(publicKey)
	if err != nil || len(raw) != 32 || !keyRe.MatchString(publicKey) {
		return pia.Link{}, fail("invalid_input", "The device's key is not valid.", 400)
	}
	d := p.load()
	place := ""
	if x := d.Links[name]; x != nil {
		place = x.Place
	}
	user, password := p.account(d)
	if user == "" || password == "" {
		return pia.Link{}, fail("provider_failed", accountGone+".", 502)
	}
	link, err := p.Connect(ctx, user, password, place, publicKey)
	if err != nil {
		return link, fail("provider_failed", err.Error(), 502)
	}
	return link, nil
}

func newWireGuardKey() (private, public string, err error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	b64 := base64.StdEncoding.EncodeToString
	return b64(key.Bytes()), b64(key.PublicKey().Bytes()), nil
}

// piaLink is a new connection of this server's own, as the helper takes it.
func (p *Providers) piaLink(ctx context.Context, user, password, place string) (map[string]string, error) {
	private, public, err := newWireGuardKey()
	if err != nil {
		return nil, err
	}
	got, err := p.Connect(ctx, user, password, place, public)
	if err != nil {
		return nil, err
	}
	return map[string]string{
		"pub": got.Pub, "endpoint": got.Endpoint, "address": got.Address, "ask": got.Ask, "place": got.Place,
		"key": private, "provider": "pia",
	}, nil
}

func ipv4(text string) string {
	at, _, _ := strings.Cut(strings.TrimSpace(text), "/")
	if ip, err := netip.ParseAddr(at); err == nil && ip.Is4() {
		return ip.String()
	}
	return ""
}

func firstIPv4(text, otherwise string) string {
	for part := range strings.SplitSeq(text, ",") {
		if ip := ipv4(part); ip != "" {
			return ip
		}
	}
	return otherwise
}

func lookupIPv4(ctx context.Context, host string) (string, error) {
	if ip := ipv4(host); ip != "" {
		return ip, nil
	}
	found, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil || len(found) == 0 {
		return "", fail("bad_file", "The provider's server "+host[:min(len(host), 80)]+" was not found.", 400)
	}
	return found[0].Unmap().String(), nil
}

// providerFileOf is what the link needs from a provider's WireGuard file, with "host" and "port" of its server.
// Only these values are read; anything else in it, such as commands to run, is never used.
func providerFileOf(text string) (map[string]string, error) {
	bad := func(why string) error {
		return fail("bad_file", "This is not a WireGuard file OpsDesk can use: "+why+".", 400)
	}
	if len([]rune(text)) > providerFile {
		return nil, bad("it is too long")
	}
	got, part, peers := map[string]string{}, "", 0
	for raw := range strings.Lines(strings.ReplaceAll(text, "\r", "\n")) {
		line, _, _ := strings.Cut(raw, "#")
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			part = strings.ToLower(strings.TrimSpace(strings.Trim(line, "[]")))
			if part == "peer" {
				peers++
			}
		} else if key, value, ok := strings.Cut(line, "="); ok {
			at := part + " " + strings.ToLower(strings.TrimSpace(key))
			value = strings.TrimSpace(value)
			if got[at] != "" && value != "" {
				value = got[at] + ", " + value
			}
			got[at] = value
		}
	}
	if peers != 1 {
		return nil, bad("it must name exactly one server")
	}
	key, pub, psk := got["interface privatekey"], got["peer publickey"], got["peer presharedkey"]
	if !keyRe.MatchString(key) || !keyRe.MatchString(pub) || psk != "" && !keyRe.MatchString(psk) {
		return nil, bad("a key is missing or damaged")
	}
	if !slices.Contains(strings.Split(strings.ReplaceAll(got["peer allowedips"], " ", ""), ","), "0.0.0.0/0") {
		return nil, bad("it does not carry all internet traffic")
	}
	address := firstIPv4(got["interface address"], "")
	if address == "" {
		return nil, bad("it has no IPv4 address")
	}
	i := max(0, strings.LastIndex(got["peer endpoint"], ":"))
	host, port := got["peer endpoint"][:i], strings.TrimPrefix(got["peer endpoint"][i:], ":")
	if !fileHostRe.MatchString(host) || !portRe.MatchString(port) {
		return nil, bad("the server's address is missing")
	}
	return map[string]string{
		"key": key, "psk": psk, "pub": pub, "address": address, "ask": firstIPv4(got["interface dns"], "1.1.1.1"),
		"host": host, "port": port,
	}, nil
}

func freeName(wanted string, taken []string) string {
	base := strings.Trim(notNameRe.ReplaceAllString(wanted, "-"), "-")
	base = base[:min(len(base), 26)]
	if base == "" {
		base = "VPN"
	}
	name := base
	for i := 2; slices.ContainsFunc(taken, func(t string) bool { return strings.EqualFold(t, name) }); i++ {
		name = base + "-" + strconv.Itoa(i)
	}
	return name
}

// setProvider hands a link to the helper; its keys go on stdin, never on a command line.
func setProvider(ctx context.Context, hc helper.Client, name string, link map[string]string) error {
	data, err := json.Marshal(link)
	if err != nil {
		return err
	}
	_, err = hc.Call(ctx, []string{"provider-set", name}, data)
	return err
}

// RegisterProviders registers adding and removing public VPNs.
func RegisterProviders(r *Registry) {
	define(r, "links.provider_places", ModeRead, "The places Private Internet Access offers, and whether an account is saved.",
		"provider_failed", "places:list[dict[str, str]], account:bool", providerPlaces)
	define(r, "links.provider_add", ModeWrite, "Add a public VPN provider as an exit node, with an account or with its WireGuard file.",
		"bad_file invalid_input provider_failed helper_failed", "name:str", providerAdd)
	define(r, "links.provider_remove", ModeWrite, "Remove an exit node; its devices go out through this server again.",
		"helper_failed", "name:str", providerRemove)
}

func providerPlaces(ctx context.Context, op OpContext, _ struct{}) (any, error) {
	found, err := op.Providers.Places(ctx)
	if err != nil {
		return nil, fail("provider_failed", err.Error(), 502)
	}
	places := []map[string]string{}
	for _, p := range found {
		places = append(places, map[string]string{"id": p.ID, "name": p.Name, "country": p.Country})
	}
	user, password := op.Providers.account(op.Providers.load())
	return map[string]any{"places": places, "account": user != "" && password != ""}, nil
}

type providerAddInput struct {
	Kind     string `json:"kind"` // pia or file
	Place    string `json:"place" def:""`
	Username string `json:"username" def:""` // pia; empty: the saved account
	Password string `json:"password" def:"" secret:"1"`
	Name     string `json:"name" def:""`            // file: what to call it
	File     string `json:"file" def:"" secret:"1"` // it holds a private key
}

func providerAdd(ctx context.Context, op OpContext, in providerAddInput) (any, error) {
	p := op.Providers
	p.mu.Lock()
	defer p.mu.Unlock()
	d := p.load()
	name, err := addProvider(ctx, op, &d, in)
	var refused *pia.Error
	var known *OpError
	switch {
	case errors.As(err, &refused):
		op.logFor("vpn_provider", in.Place, "error: "+err.Error(), field{Key: "what", Value: "add"})
		status := 502
		if refused.Refused {
			status = 400
		}
		return nil, fail("provider_failed", err.Error(), status)
	case errors.As(err, &known):
		return nil, err
	case err != nil:
		what := in.Name
		if what == "" {
			what = in.Place
		}
		op.logFor("vpn_provider", what, "error: "+err.Error(), field{Key: "what", Value: "add"})
		return nil, fail("helper_failed", err.Error(), 400)
	}
	if err := p.save(d); err != nil {
		return nil, err
	}
	op.dropState("net")
	op.logFor("vpn_provider", name, "", field{Key: "what", Value: "add"})
	return map[string]any{"name": name}, nil
}

func addProvider(ctx context.Context, op OpContext, d *providerData, in providerAddInput) (string, error) {
	p := op.Providers
	snap, err := op.Snapshot(ctx)
	if err != nil {
		return "", err
	}
	st, err := op.helperJSON(ctx, "links-status")
	if err != nil {
		return "", err
	}
	var taken []string
	for _, x := range append(rows(snap["clients"]), rows(st["nodes"])...) {
		taken = append(taken, str(x["name"]))
	}
	var name string
	var link map[string]string
	switch in.Kind {
	case "pia":
		user, password := strings.TrimSpace(in.Username), in.Password
		if user == "" && password == "" {
			user, password = p.account(*d)
		}
		if user == "" || password == "" || in.Place == "" {
			return "", fail("invalid_input", "Type your username and password, and choose a place.", 400)
		}
		if link, err = p.piaLink(ctx, user, password, in.Place); err != nil {
			return "", err
		}
		sealed, err := secretbox.Seal(password, piaPurpose, p.state)
		if err != nil {
			return "", err
		}
		if name = p.adopt(ctx, d, st, in.Place); name == "" {
			name = freeName("PIA "+link["place"], taken)
		}
		d.PIA = &savedAccount{user, sealed}
		d.Links[name] = &savedLink{Kind: "pia", Place: in.Place}
	case "file":
		if link, err = providerFileOf(in.File); err != nil {
			return "", err
		}
		name = strings.TrimSpace(in.Name)
		if !exitNameRe.MatchString(name) {
			return "", fail("invalid_input", "Give it a name with letters, numbers and dashes.", 400)
		}
		if slices.ContainsFunc(taken, func(t string) bool { return strings.EqualFold(t, name) }) {
			return "", fail("invalid_input", "Something already has that name.", 400)
		}
		host, port := link["host"], link["port"]
		delete(link, "host")
		delete(link, "port")
		ip, err := lookupIPv4(ctx, host)
		if err != nil {
			return "", err
		}
		link["provider"], link["place"] = "file", host
		again := maps.Clone(link)
		delete(again, "key")
		delete(again, "psk")
		link["endpoint"] = ip + ":" + port
		d.Links[name] = &savedLink{Kind: "file", Host: host, Port: port, Link: again}
	default:
		return "", fail("invalid_input", "Choose a provider or a file.", 400)
	}
	return name, setProvider(ctx, op.Helper, name, link)
}

type providerRemoveInput struct {
	Name string `json:"name"`
}

func providerRemove(ctx context.Context, op OpContext, in providerRemoveInput) (any, error) {
	p := op.Providers
	p.mu.Lock()
	defer p.mu.Unlock()
	st, err := op.helperJSON(ctx, "links-status")
	if err == nil {
		argv := []string{"provider-remove", in.Name}
		for _, n := range rows(st["nodes"]) {
			if n["name"] == in.Name && !truthy(n["provider"]) { // linked before 4.0
				argv = []string{"link-set", in.Name, `{"exit": false, "lans": []}`}
			}
		}
		_, err = op.helperJSON(ctx, argv...)
	}
	if err != nil {
		op.logFor("vpn_provider", in.Name, "error: "+err.Error(), field{Key: "what", Value: "remove"})
		return nil, fail("helper_failed", err.Error(), 400)
	}
	d := p.load()
	delete(d.Links, in.Name)
	account := false
	for _, x := range d.Links {
		account = account || x.Kind == "pia"
	}
	if !account { // the last one gone: the account is not kept
		d.PIA = nil
	}
	if err := p.save(d); err != nil {
		return nil, err
	}
	op.dropState("net")
	op.logFor("vpn_provider", in.Name, "", field{Key: "what", Value: "remove"})
	return map[string]any{"name": in.Name}, nil
}

// RenewLost connects again to a provider that stopped answering, once a minute. A provider forgets a key after a
// while, and servers come and go; a new key at another server of the same place solves both.
func (p *Providers) RenewLost(ctx context.Context, hc helper.Client, now time.Time) ([]string, error) {
	if len(p.load().Links) == 0 {
		return nil, nil
	}
	var st map[string]any
	if err := hc.JSON(ctx, &st, "links-status"); err != nil {
		return nil, err
	}
	lost := map[string]bool{}
	for _, n := range rows(st["nodes"]) {
		lost[str(n["name"])] = truthy(n["provider"]) && asInt64(n["lost"]) >= renewAfter
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	d := p.load()
	before, _ := json.Marshal(d)
	at := float64(now.UnixNano()) / 1e9
	var done []string
	for _, name := range slices.Sorted(maps.Keys(d.Links)) {
		saved := d.Links[name]
		if !lost[name] {
			saved.Problem, saved.Next = "", 0
			continue
		}
		if at < saved.Next {
			continue
		}
		saved.Next, saved.Problem = at+renewWait, ""
		err := p.renew(ctx, hc, d, name, saved)
		var refused *pia.Error
		switch {
		case err == nil:
			done = append(done, name)
			log.Printf("public VPN %s stopped answering: connected again", name)
			continue
		case errors.As(err, &refused):
			saved.Problem = err.Error()
			if refused.Refused {
				saved.Next = at + refusedWait
			}
		default:
			saved.Problem = fmt.Sprintf("It could not be connected again: %v", err)
		}
		log.Printf("public VPN %s: %s", name, saved.Problem)
	}
	if after, _ := json.Marshal(d); string(after) != string(before) {
		return done, p.save(d)
	}
	return done, nil
}

func (p *Providers) renew(ctx context.Context, hc helper.Client, d providerData, name string, saved *savedLink) error {
	if saved.Kind == "pia" {
		user, password := p.account(d)
		if user == "" || password == "" {
			return &pia.Error{Text: "The account is not saved here. Remove it and add it again.", Refused: true}
		}
		link, err := p.piaLink(ctx, user, password, saved.Place)
		if err != nil {
			return err
		}
		return setProvider(ctx, hc, name, link)
	}
	ip, err := lookupIPv4(ctx, saved.Host)
	if err != nil {
		return err
	}
	link := maps.Clone(saved.Link)
	link["endpoint"] = ip + ":" + saved.Port
	return setProvider(ctx, hc, name, link)
}

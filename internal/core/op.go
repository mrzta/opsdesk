// Package core is what OpsDesk can do: the operations behind /api/v1, each with its inputs and refusals. The page and
// both apps use the same ones.
package core

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/mrzta/opsdesk/internal/apptokens"
	"github.com/mrzta/opsdesk/internal/auth"
	"github.com/mrzta/opsdesk/internal/config"
	"github.com/mrzta/opsdesk/internal/dnsfilter"
	"github.com/mrzta/opsdesk/internal/domain"
	"github.com/mrzta/opsdesk/internal/helper"
	"github.com/mrzta/opsdesk/internal/history"
	"github.com/mrzta/opsdesk/internal/invites"
	"github.com/mrzta/opsdesk/internal/jsonstate"
	"github.com/mrzta/opsdesk/internal/passkey"
	"github.com/mrzta/opsdesk/internal/people"
	"github.com/mrzta/opsdesk/internal/updates"
)

// OpContext is what an operation works with. The first part is the same for the life of the server, the second is
// about who asks.
type OpContext struct {
	Config     config.Config
	Helper     *helper.CachedClient
	Status     *Status
	History    *history.Store
	Rates      *RateTracker
	Accounts   *auth.AccountStore
	Auth       *auth.AuthService
	Sessions   *auth.SessionStore
	AppTokens  *apptokens.Store
	ActionLog  *ActionLog
	Meta       *Meta
	Invites    *invites.Store
	Cache      *Cache
	Challenges *passkey.Challenges
	PCs        *PCStore
	People     *people.Store
	Providers  *Providers
	Updates    *updates.Service
	Mail       *Mailbox
	Hidden     *dnsfilter.Filter
	Domain     *domain.Keeper

	AppToken   *apptokens.Token // the app that asks; nil for a person
	CallerIP   string
	Inside     func() bool // whether the request came through the VPN; nil when there is none
	Straight   bool        // the app of the device that asks connects to an exit node by itself when it is told to
	CallerUser string
	SessionID  string
}

// NewOpContext opens everything in the state folder.
func NewOpContext(cfg config.Config, hc helper.Caller) OpContext {
	cached := helper.NewCachedClient(hc)
	accounts, sessions := auth.NewAccountStore(cfg.AdminFile()), auth.NewSessionStore(cfg.SessionsFile())
	return OpContext{
		Config: cfg, Helper: cached, Status: &Status{helper: cached}, History: history.New(cfg.Path("history.db")), Rates: NewRateTracker(),
		Accounts: accounts, Sessions: sessions, Auth: auth.NewAuthService(accounts, sessions, cfg.Auth != "none"),
		AppTokens: apptokens.NewStore(cfg.AppTokensFile()), ActionLog: &ActionLog{Path: cfg.ActionLog},
		Meta: NewMeta(cfg.Path("clients.json"), cached), Invites: invites.NewStore(cfg.Path("invites.json")), Cache: &Cache{},
		Challenges: &passkey.Challenges{}, PCs: NewPCStore(cfg.Path("pc-vpn.json")), People: people.New(cfg.Path("people.json")),
		Providers: NewProviders(cfg.Path("vpn-providers.json"), cfg.State), Updates: updates.New(cfg),
		Mail: NewMailbox(cfg.Path("mail.json"), cfg.State), Hidden: dnsfilter.New(),
		Domain: domain.New(cfg.Domain, cfg.Authority, cfg.DomainDir()),
	}
}

// PublicURL is the address at which browsers trust this server, or "": the name for which it has a certificate, or what the owner set for a proxy.
func (o OpContext) PublicURL() string { return cmp.Or(o.Domain.URL(), o.Config.CanonicalURL) }

// trustedAt is whether browsers trust the server that answers at this address.
func (o OpContext) trustedAt(origin string) bool {
	return origin != "" && (strings.EqualFold(origin, o.Domain.URL()) || strings.EqualFold(origin, o.Config.CanonicalURL))
}

func (o OpContext) nowSecs() float64 { return float64(time.Now().UnixNano()) / 1e9 }

func (o OpContext) now() int64 { return time.Now().Unix() }

func (o OpContext) actor() string {
	switch {
	case o.CallerUser != "":
		return o.CallerUser
	case o.Config.Auth == "none":
		return "internal"
	}
	return "-"
}

// Log writes a line about no device in particular.
func (o OpContext) Log(action, result string, extra ...Field) { o.logFor(action, "", result, extra...) }

// logFor writes a line about name: a device, or an app.
func (o OpContext) logFor(action, name, result string, extra ...Field) {
	o.ActionLog.Record(action, o.actor(), o.CallerIP, name, result, extra...)
}

// Fresh forgets what was read before a change, so that the change shows at once.
func (o OpContext) Fresh() {
	o.Status.forget(false)
	o.Helper.Invalidate("")
}

func (o OpContext) dropState(keys ...string) {
	o.Fresh()
	o.Cache.Drop(keys...)
}

// Snapshot is the devices and what WireGuard says of them.
func (o OpContext) Snapshot(ctx context.Context) (map[string]any, error) {
	return o.Status.snapshot(ctx)
}

// findClient is the device of this name, or nil.
func (o OpContext) findClient(ctx context.Context, name string) (map[string]any, error) {
	snap, err := o.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	for _, c := range rows(snap["clients"]) {
		if c["name"] == name {
			return c, nil
		}
	}
	return nil, nil
}

// FromDevice is whether the request comes through the VPN from this device.
func (o OpContext) FromDevice(ctx context.Context, name string) bool {
	client, err := o.findClient(ctx, name)
	return err == nil && client != nil && client["ip"] == o.CallerIP
}

// helperTold asks the root helper, with something on stdin: secrets never go on a command line.
func (o OpContext) helperTold(ctx context.Context, stdin []byte, argv ...string) (map[string]any, error) {
	data, err := o.Helper.Call(ctx, argv, stdin)
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	return out, json.Unmarshal(data, &out)
}

func (o OpContext) helperJSON(ctx context.Context, argv ...string) (map[string]any, error) {
	return o.helperTold(ctx, nil, argv...)
}

func (o OpContext) helperText(ctx context.Context, argv ...string) (string, error) {
	out, err := o.Helper.Call(ctx, argv, nil)
	return string(out), err
}

// order is one call of the root helper: what to log when it fails, and what to say.
type order struct {
	action string // of the log line, or "": none
	sorry  string // before the helper's own words
	stdin  []byte
	extra  []field // logged with a failure
}

func (o OpContext) order(ctx context.Context, x order, argv ...string) (map[string]any, error) {
	res, err := o.helperTold(ctx, x.stdin, argv...)
	if err != nil {
		if x.action != "" {
			o.Log(x.action, "error: "+err.Error(), x.extra...)
		}
		return nil, fail("helper_failed", x.sorry+err.Error(), 502)
	}
	return res, nil
}

// helperFailed is how a refusal of the root helper reaches the caller.
func helperFailed(err error) error {
	var known *OpError
	var refused *helper.HelperError
	if !errors.As(err, &known) && errors.As(err, &refused) {
		return fail("helper_failed", err.Error(), 502)
	}
	return err
}

// netStatus is what the server lets through; with "error" when it cannot say.
func (o OpContext) netStatus(ctx context.Context) map[string]any {
	st, err := o.helperJSON(ctx, "net-status")
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	if src := st["c2c_source"]; src == "app" || src == "wg0.conf" {
		st["client_to_client"] = true
	}
	return st
}

func (o OpContext) netApply(ctx context.Context, lan, c2c bool, subnet string, chosen []string, exact bool) (map[string]any, error) {
	args := []string{"net-apply", "lan=" + onOff(lan), "c2c=" + onOff(c2c)}
	if subnet != "" {
		args = append(args, "lan_subnet="+subnet)
	}
	for _, n := range chosen {
		args = append(args, "client="+n)
	}
	if exact {
		args = append(args, "clients=exact")
	}
	return o.helperJSON(ctx, args...)
}

// vpnBase is the server's address inside the VPN, which every device reaches without DNS.
func (o OpContext) vpnBase(ctx context.Context) string {
	info, _ := o.helperJSON(ctx, "info")
	host := shown(o.Config.ServerName, "localhost")
	if p, err := netip.ParsePrefix(str(info["vpn_subnet"])); err == nil {
		at := p.Masked().Addr()
		if p.Bits() < at.BitLen()-1 {
			at = at.Next()
		}
		host = at.String()
	}
	return "https://" + net.JoinHostPort(host, strconv.Itoa(o.Config.AppPort))
}

// What the root helper answers has no fixed shape here: a part it leaves out reads as nothing.

var (
	str     = jsonstate.Text
	asInt64 = jsonstate.Int
	dict    = jsonstate.Map
	rows    = jsonstate.Maps
)

func texts(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, item := range list {
		out = append(out, str(item))
	}
	return out
}

func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case float64:
		return x != 0
	case int64:
		return x != 0
	case []any:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	}
	return true
}

// shown is a value from the helper as text; missing or empty: otherwise.
func shown(v any, otherwise string) string {
	if !truthy(v) {
		return otherwise
	}
	if n, ok := v.(float64); ok {
		return strconv.FormatFloat(n, 'f', -1, 64)
	}
	return str(v)
}

func has(m map[string]any, key string, otherwise any) any {
	if v, ok := m[key]; ok {
		return v
	}
	return otherwise
}

func joined(names []string) string { return shown(strings.Join(names, ","), "-") }

func onOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

package core

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mrzta/opsdesk/internal/helper"
)

const failRetry = 5 * time.Second

// Cache keeps slow answers for a while (opsdesk/services/cache.py). An answer that could not be fetched is
// empty, and is tried again soon.
type Cache struct {
	mu   sync.Mutex
	rows map[string]*cacheRow
}

type cacheRow struct {
	mu    sync.Mutex // concurrent misses share one fetch
	val   map[string]any
	until time.Time
}

func (c *Cache) row(key string) *cacheRow {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.rows == nil {
		c.rows = map[string]*cacheRow{}
	}
	if c.rows[key] == nil {
		c.rows[key] = &cacheRow{}
	}
	return c.rows[key]
}

// Get is the value of key, fetched at most once per ttl. Without a cache it is fetched every time.
func (c *Cache) Get(key string, ttl time.Duration, fetch func() (map[string]any, error)) map[string]any {
	if c == nil {
		val, _ := fetch()
		return val
	}
	row := c.row(key)
	row.mu.Lock()
	defer row.mu.Unlock()
	if time.Now().Before(row.until) {
		return row.val
	}
	val, err := fetch()
	if err != nil {
		val, ttl = nil, min(ttl, failRetry)
	}
	row.val, row.until = val, time.Now().Add(ttl)
	return val
}

// Drop forgets keys.
func (c *Cache) Drop(keys ...string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, k := range keys {
		delete(c.rows, k)
	}
}

// dropState forgets what was read before a change, so that the change shows at once.
func (o OpContext) dropState(keys ...string) {
	if o.DropState != nil {
		o.DropState()
	}
	o.Cache.Drop(keys...)
}

func (o OpContext) actor() string {
	switch {
	case o.CallerUser != "":
		return o.CallerUser
	case o.Config.Auth == "none":
		return "internal"
	}
	return "-"
}

func (o OpContext) now() int64 { return int64(o.nowSecs()) }

func (o OpContext) helperJSON(ctx context.Context, argv ...string) (map[string]any, error) {
	if o.Helper == nil {
		return nil, &helper.HelperError{Message: "helper not configured"}
	}
	out := map[string]any{}
	if err := o.Helper.JSON(ctx, &out, argv...); err != nil {
		return nil, err
	}
	return out, nil
}

func (o OpContext) helperText(ctx context.Context, argv ...string) (string, error) {
	if o.Helper == nil {
		return "", &helper.HelperError{Message: "helper not configured"}
	}
	out, err := o.Helper.Call(ctx, argv, nil)
	return string(out), err
}

func (o OpContext) findClient(ctx context.Context, name string) (map[string]any, error) {
	if o.FindClient == nil {
		return nil, &helper.HelperError{Message: "helper not configured"}
	}
	return o.FindClient(ctx, name)
}

// netStatus is what the server lets through; with "error" when it cannot say.
func (o OpContext) netStatus(ctx context.Context) map[string]any {
	st, err := o.helperJSON(ctx, "net-status")
	if err != nil {
		return map[string]any{
			"error": err.Error(), "lan_access": false, "client_to_client": false, "lan_subnet": "",
			"default_lan_subnet": "", "split_clients": []any{}, "c2c_source": "off",
		}
	}
	if src := str(st["c2c_source"]); src == "app" || src == "wg0.conf" {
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

// zoneReconcile brings the devices' names in line, where those are on. Best effort.
func (o OpContext) zoneReconcile(ctx context.Context) {
	if zs, err := o.helperJSON(ctx, "zone-status"); err == nil && truthy(zs["enabled"]) && truthy(zs["ready"]) {
		_, _ = o.helperJSON(ctx, "zone-reconcile")
	}
}

// vpnBase is the server's address inside the VPN, which every device reaches without DNS.
func (o OpContext) vpnBase(ctx context.Context) string {
	info, _ := o.helperJSON(ctx, "info")
	host := o.Config.ServerName
	if p, err := netip.ParsePrefix(str(info["vpn_subnet"])); err == nil {
		at := p.Masked().Addr()
		if p.Bits() < at.BitLen()-1 {
			at = at.Next()
		}
		host = at.String()
	}
	if host == "" {
		host = "localhost"
	}
	scheme := "https"
	if o.Config.Backend == "fake" {
		scheme = "http"
	}
	if strings.Contains(host, ":") {
		return scheme + "://" + host + ":" + strconv.Itoa(o.Config.AppPort)
	}
	return scheme + "://" + net.JoinHostPort(host, strconv.Itoa(o.Config.AppPort))
}

// helperFailed is how a refusal of the root helper reaches the caller.
func helperFailed(err error) error {
	var known *OpError
	if errors.As(err, &known) {
		return err
	}
	var refused *helper.HelperError
	if errors.As(err, &refused) {
		return fail("helper_failed", err.Error(), 502)
	}
	return err
}

func onOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

func str(v any) string {
	s, _ := v.(string)
	return s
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
	case json.Number:
		return x != "0"
	}
	return true
}

func rows(v any) []map[string]any {
	if made, ok := v.([]map[string]any); ok { // by this program rather than read from JSON
		return made
	}
	list, _ := v.([]any)
	out := make([]map[string]any, 0, len(list))
	for _, item := range list {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func texts(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, item := range list {
		out = append(out, str(item))
	}
	return out
}

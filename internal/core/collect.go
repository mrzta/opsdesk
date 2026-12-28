package core

import (
	"context"
	"log"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/mrzta/opsdesk/internal/history"
)

// helperSealed is whether the root helper has encrypted its saved credentials since this program started.
var helperSealed sync.Once

// Collect is the work of every minute: traffic, devices whose time is up, new lines of the system log, newer
// versions, credentials that are still in plain text, and exit nodes that stopped answering. A part that fails is
// logged and never stops the rest.
func Collect(ctx context.Context, op OpContext) map[string]any {
	events, expired := []history.Event{}, []string{}
	op.CallerUser, op.CallerIP = "opsdesk", "-"
	try := func(what string, err error) {
		if err != nil {
			log.Printf("jobs: %s: %v", what, err)
		}
	}
	if snap, err := op.Snapshot(ctx); err != nil {
		try("reading the devices", err)
	} else {
		st, _ := op.helperJSON(ctx, "status") // not the remembered one: a restart must show
		if events, err = op.History.Collect(snap, asInt64(st["since"]), op.now(), int64(op.Config.OnlineSecs)); err != nil {
			try("traffic history", err)
			events = []history.Event{}
		}
		expired = op.expireDevices(ctx, snap)
	}
	_, err := op.Logs.ReadSystem(op.Config.SystemLog, op.Config.Version, op.nowSecs())
	try("system log", err)
	op.Updates.RefreshApp(ctx, 3600)
	op.Updates.Daily(ctx)
	_, err = op.Updates.Seal()
	try("encrypting the update token", err)
	_, err = op.Accounts.Seal()
	try("encrypting the two-factor secret", err)
	helperSealed.Do(func() { // when it fails, the next start tries again
		_, err := op.helperJSON(ctx, "secrets-seal")
		try("encrypting the Cloudflare token", err)
	})
	try("devices that go to their exit by themselves", op.Providers.LockDirect(ctx, op.Helper))
	_, err = op.Providers.RenewLost(ctx, op.Helper, time.Unix(op.now(), 0))
	try("public VPN", err)
	return map[string]any{"events": events, "expired": expired}
}

// expireDevices switches off devices whose time is up, once each: whoever switches one on again means it.
func (o OpContext) expireDevices(ctx context.Context, snap map[string]any) []string {
	out, on := []string{}, map[string]bool{}
	for _, c := range rows(snap["clients"]) {
		on[str(c["name"])] = truthy(c["enabled"])
	}
	saved := o.Meta.Load()
	names := make([]string, 0, len(saved))
	for name := range saved {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		end := asInt64(saved[name]["expires_at"])
		if end == 0 || end > o.now() || truthy(saved[name]["expired_at"]) {
			continue
		}
		if on[name] {
			if _, err := o.helperText(ctx, "off", name); err != nil {
				log.Printf("jobs: switching off %s: %v", name, err)
				continue
			}
		}
		// Its invite would hand out a profile that cannot connect.
		if err := o.Invites.RevokeClient(name); err != nil {
			log.Printf("jobs: the invite of %s: %v", name, err)
			continue
		}
		o.Meta.MarkExpired(name)
		o.logFor("expire", name, "ok", field{Key: "expires", Value: strconv.FormatInt(end, 10)})
		if err := o.History.Add(o.now(), "client_expired", name, "Expired and disabled automatically"); err != nil {
			log.Printf("jobs: history of %s: %v", name, err)
		}
		out = append(out, name)
	}
	if len(out) > 0 {
		o.dropState()
	}
	return out
}

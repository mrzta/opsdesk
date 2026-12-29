package core

import (
	"context"
	"log"
	"maps"
	"slices"
	"time"

	"github.com/mrzta/opsdesk/internal/history"
)

// Collect is the work of every minute: traffic, devices whose time is up, newer versions, credentials that are still
// in plain text, exit nodes that stopped answering, and the news about all that. A part that fails is logged and never stops the rest.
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
		if events, err = op.History.Collect(snap, asInt64(st["since"]), op.now(), onlineSecs); err != nil {
			try("traffic history", err)
			events = []history.Event{}
		}
		expired = op.expireDevices(ctx, snap)
	}
	try("the names of the devices", op.tellNames(ctx, newNames{}))
	op.Updates.RefreshApp(ctx, 3600)
	op.Updates.Daily(ctx)
	try("encrypting the update token", op.Updates.Seal())
	try("encrypting the two-factor secret", op.Accounts.Seal())
	try("encrypting the mail addresses", op.Mail.Seal())
	try("devices that go to their exit by themselves", op.Providers.LockDirect(ctx, op.Helper))
	_, err := op.Providers.RenewLost(ctx, op.Helper, time.Unix(op.now(), 0))
	try("public VPN", err)
	try("mail", op.mailNews(ctx, events, expired))
	return map[string]any{"events": events, "expired": expired}
}

// expireDevices switches off devices whose time is up, once each: whoever switches one on again means it.
func (o OpContext) expireDevices(ctx context.Context, snap map[string]any) []string {
	out, on := []string{}, map[string]bool{}
	for _, c := range rows(snap["clients"]) {
		on[str(c["name"])] = truthy(c["enabled"])
	}
	saved := o.Meta.Load()
	for _, name := range slices.Sorted(maps.Keys(saved)) {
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
		if _, err := o.Invites.RevokeClient(name); err != nil {
			log.Printf("jobs: the invite of %s: %v", name, err)
			continue
		}
		_ = o.Meta.Set(name, func(e map[string]any) { e["expired_at"] = o.now() })
		o.logFor("expire", name, "ok", field{Key: "expires", Value: end})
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

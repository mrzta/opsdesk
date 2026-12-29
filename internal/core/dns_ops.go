package core

import (
	"context"
	"encoding/json"
	"strconv"
)

const rawOut = ", raw:dict[str, Any]"

// RegisterDNS registers the settings of the DNS server.
func RegisterDNS(r *Registry) {
	define(r, "dns.server_save", ModeWrite, "Save one section (upstreams, blocking, or allowlist) of dnsmasq DNS server settings.",
		"invalid_part helper_failed", "blocked:int, list_errors:tuple[str, ...]"+rawOut, dnsServerSave)
}

type dnsServerInput struct {
	Part      string   `json:"part"`
	Upstreams []string `json:"upstreams" def:""`
	Blocking  bool     `json:"blocking" def:"false"`
	Nightly   bool     `json:"nightly" def:"false"`
	Lists     []string `json:"lists" def:""`
	Allow     []string `json:"allow" def:""`
}

func dnsServerSave(ctx context.Context, op OpContext, in dnsServerInput) (any, error) {
	list := func(l []string) []string { return append([]string{}, l...) } // never null
	var settings map[string]any
	switch in.Part {
	case "upstreams":
		settings = map[string]any{"upstreams": list(in.Upstreams)}
	case "blocking":
		settings = map[string]any{"blocking": in.Blocking, "nightly": in.Nightly, "lists": list(in.Lists)}
	case "allow":
		settings = map[string]any{"allow": list(in.Allow)}
	default:
		return nil, fail("invalid_part", "Unknown settings.", 400)
	}
	data, err := json.Marshal(settings)
	if err != nil {
		return nil, err
	}
	part := field{Key: "part", Value: in.Part}
	res, err := op.order(ctx, order{action: "dns_server_save", sorry: "DNS settings not saved: ", stdin: data, extra: []field{part}}, "dns-server-save")
	if err != nil {
		return nil, err
	}
	op.Helper.Invalidate("")
	blocked := asInt64(res["blocked"])
	op.Log("dns_server_save", "ok", part, field{Key: "blocked", Value: strconv.FormatInt(blocked, 10)})
	return map[string]any{"blocked": blocked, "list_errors": texts(res["list_errors"]), "raw": res}, nil
}

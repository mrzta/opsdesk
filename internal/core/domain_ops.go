package core

import (
	"context"
	"strings"
	"time"
)

// Internal domains, each with its own names, Cloudflare key and Let's Encrypt certificate. The first one is the
// main one: this app's own address is in it. The helper keeps the keys, tests each against Cloudflare before
// saving it, and never prints them.

// RegisterDomains registers them.
func RegisterDomains(r *Registry) {
	out := "domain:str, has_key:bool, changed:bool"
	define(r, "domains.list", ModeRead, "Internal domains with their names, Cloudflare key (has_key only) and certificate.",
		"helper_failed", "enabled:bool, domains:list[dict[str, Any]], time:int", domainsList)
	define(r, "domains.add", ModeWrite, "Add an internal domain after testing its Cloudflare key (or, without one, the saved keys).",
		"helper_failed", out, func(ctx context.Context, op OpContext, in domainAddInput) (any, error) {
			argv := []string{"domain-add", in.Domain}
			if in.NoCertificate {
				argv = append(argv, "nokey=1")
			}
			if in.Devices {
				argv = append(argv, "devices=1")
			}
			return domainResult(op.domain(ctx, in.Token, 0, nil, argv...))
		})
	define(r, "domains.set", ModeWrite, "Choose whether device names answer in a further domain too.",
		"helper_failed", out, func(ctx context.Context, op OpContext, in domainSetInput) (any, error) {
			on := "devices=0"
			if in.Devices {
				on = "devices=1"
			}
			res, err := op.domain(ctx, "", 0, []field{{Key: "devices", Value: onOff(in.Devices)}}, "domain-set", in.Domain, on)
			delete(res, "has_key")
			return domainResult(res, err)
		})
	define(r, "domains.set_key", ModeWrite, "Replace a domain's Cloudflare key; it is kept only when it can change that domain.",
		"helper_failed", out, func(ctx context.Context, op OpContext, in domainKeyInput) (any, error) {
			res, err := op.domain(ctx, in.Token, 0, nil, "domain-key", in.Domain)
			if err == nil {
				res["has_key"] = true
			}
			return domainResult(res, err)
		})
	define(r, "domains.remove", ModeWrite, "Remove a further domain with its names, key and certificate.",
		"helper_failed", out, func(ctx context.Context, op OpContext, in domainInput) (any, error) {
			res, err := op.domain(ctx, "", 0, nil, "domain-remove", in.Domain)
			delete(res, "has_key")
			return domainResult(res, err)
		})
	define(r, "domains.certificate", ModeWrite, "Get or renew one domain's Let's Encrypt certificate (*.domain and domain).",
		"helper_failed", out, func(ctx context.Context, op OpContext, in domainInput) (any, error) {
			res, err := op.domain(ctx, "", 330*time.Second, nil, "cert-renew", in.Domain)
			if err != nil {
				return nil, err
			}
			return map[string]any{"domain": in.Domain, "has_key": true, "changed": truthy(res["changed"])}, nil
		})
	define(r, "domains.certificate_files", ModeWrite, "A domain's certificate and private key as text, to use on another machine (logged).",
		"helper_failed", "domain:str, certificate:str, private_key:str", func(ctx context.Context, op OpContext, in domainInput) (any, error) {
			res, err := op.domain(ctx, "", 0, nil, "cert-files", in.Domain)
			if err != nil {
				return nil, err
			}
			return map[string]any{"domain": str(res["zone"]), "certificate": str(res["cert"]), "private_key": str(res["key"])}, nil
		})
}

type domainInput struct {
	Domain string `json:"domain"`
}

type domainAddInput struct {
	Domain        string `json:"domain"`
	Token         string `json:"token" def:"" secret:"1"`
	NoCertificate bool   `json:"no_certificate" def:"false"`
	Devices       bool   `json:"devices" def:"false"`
}

type domainSetInput struct {
	Domain  string `json:"domain"`
	Devices bool   `json:"devices" def:"false"`
}

type domainKeyInput struct {
	Domain string `json:"domain"`
	Token  string `json:"token" def:"" secret:"1"`
}

func domainResult(res map[string]any, err error) (any, error) {
	if err != nil {
		return nil, err
	}
	return map[string]any{"domain": str(res["zone"]), "has_key": truthy(res["has_key"]), "changed": false}, nil
}

// domain runs one helper command (argv: the command, the domain, the rest) and logs it. The key goes on stdin.
func (o OpContext) domain(ctx context.Context, key string, timeout time.Duration, note []field, argv ...string) (map[string]any, error) {
	zone, action := domainName(argv[1]), strings.ReplaceAll(argv[0], "-", "_")
	argv[1] = "zone=" + zone
	defer o.dropState("cert-status", "zone-status", "domains-status")
	said := field{Key: "domain", Value: zone}
	res, err := o.order(ctx, order{action: action, status: 400, stdin: []byte(strings.TrimSpace(key)), timeout: timeout, extra: []field{said}}, argv...)
	if err != nil {
		return nil, err
	}
	o.logAction(action, "ok", append([]field{said}, note...)...)
	return res, nil
}

func domainsList(ctx context.Context, op OpContext, _ none) (any, error) {
	res, err := op.order(ctx, order{sorry: "Could not read the domains: "}, "domains-status")
	if err != nil {
		return nil, err
	}
	return map[string]any{"enabled": truthy(res["enabled"]), "domains": orEmpty(res["domains"]), "time": op.now()}, nil
}

package core

import (
	"context"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
)

// The ending of the names is the owner's choice, and none is assumed. It can be one that only exists here, or a domain of theirs: then
// only the exact names are answered here, and everything else in that domain is asked where it really is.

var endingRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

// goodEnding brings an ending in its form. alone: nobody on the internet can have it.
func goodEnding(text string) (ending string, alone bool, err error) {
	no := func(why string) (string, bool, error) { return "", false, fail("invalid_ending", why, 400) }
	ending = strings.Trim(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(text)), "*"), ".")
	if ending == "" {
		return "", false, nil
	}
	if len(ending) > 100 || !endingRe.MatchString(ending) {
		return no("An ending has letters, digits and hyphens, with dots between its parts.")
	}
	last := ending[strings.LastIndexByte(ending, '.')+1:]
	if last == "local" {
		return no(".local belongs to mDNS: phones and PCs ask the local network for it, never a DNS server.")
	}
	if slices.Contains([]string{"localhost", "invalid", "onion"}, last) || last == "arpa" && ending != "home.arpa" && !strings.HasSuffix(ending, ".home.arpa") {
		return no("." + last + " has a meaning of its own, so names with it would not work.")
	}
	suffix, known := publicsuffix.PublicSuffix(ending)
	public := (known || strings.Contains(suffix, ".")) && last != "arpa"
	if public && suffix == ending {
		return no("." + ending + " is a public ending that many domains share. Put a name of yours before it.")
	}
	return ending, !public, nil
}

// clash is a name of ours that is also a public one. Devices of the VPN go to ours.
type clash struct {
	Name   string `json:"name"`
	Public string `json:"public"`
}

// clashes asks the public DNS for each of these names. What gives no answer in time is no clash.
func clashes(ctx context.Context, names []string, ask func(context.Context, string) ([]netip.Addr, error)) []clash {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	out, few, all := make([]clash, len(names)), make(chan struct{}, 16), sync.WaitGroup{}
	for i, name := range names {
		all.Go(func() {
			few <- struct{}{}
			defer func() { <-few }()
			if found, err := ask(ctx, name+"."); err == nil && len(found) > 0 {
				out[i] = clash{name, found[0].Unmap().String()}
			}
		})
	}
	all.Wait()
	return slices.DeleteFunc(out, func(c clash) bool { return c.Name == "" })
}

func publicDNS(ctx context.Context, name string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip4", name)
}

package core

import (
	"context"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A device finds this server by the name or address in its profile. The name is not always found: a DNS server that is down, a network
// that answers with something else. So a device with the app is also told the addresses themselves, IPv4 and IPv6, and keeps them: when
// the name gives nothing, or one address does not answer, its tunnel goes to another one. WireGuard knows the server by its key, so
// an address that is wrong costs a moment and nothing else.

const (
	waysMost  = 4
	waysFresh = 5 * time.Minute
)

// LookHost asks the DNS for a name. A test has its own.
var LookHost = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

var ways struct {
	sync.Mutex
	of   string // the endpoint that they were found for
	at   time.Time
	list []string
}

// serverWays are the addresses of this server's tunnel, with its port: those of OPSDESK_VPN_ADDRESSES, which a person wrote down, then
// the one in the profiles, or what its name gives, IPv4 before IPv6. A name that is not found now keeps the answer from before.
func (o OpContext) serverWays(ctx context.Context) []string {
	info, _ := o.helperJSON(ctx, "info")
	endpoint := str(info["full_endpoint"])
	host, port, err := net.SplitHostPort(endpoint)
	if n, bad := strconv.Atoi(port); err != nil || bad != nil || n < 1 || n > 65535 {
		return []string{}
	}
	ways.Lock()
	defer ways.Unlock()
	if ways.of == endpoint && time.Since(ways.at) < waysFresh {
		return slices.Clone(ways.list)
	}
	at := time.Now()
	var found []netip.Addr
	for _, text := range strings.Fields(os.Getenv("OPSDESK_VPN_ADDRESSES")) {
		if ip, err := netip.ParseAddr(text); err == nil {
			found = append(found, ip)
		}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		found = append(found, ip)
	} else {
		short, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second) // it is not only for who asked first
		ips, err := LookHost(short, host)
		cancel()
		if err != nil {
			if at = time.Now().Add(time.Minute - waysFresh); ways.of == endpoint { // asked again in a minute
				ways.at = at
				return slices.Clone(ways.list)
			}
		}
		slices.SortStableFunc(ips, func(a, b netip.Addr) int { return a.Unmap().BitLen() - b.Unmap().BitLen() })
		found = append(found, ips...)
	}
	list := []string{}
	for _, ip := range found {
		ip = ip.Unmap().WithZone("")
		way := net.JoinHostPort(ip.String(), port)
		if ip.IsGlobalUnicast() && !slices.Contains(list, way) && len(list) < waysMost {
			list = append(list, way)
		}
	}
	ways.of, ways.at, ways.list = endpoint, at, list
	return slices.Clone(list)
}

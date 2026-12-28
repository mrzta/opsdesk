// Package connectfrom groups WireGuard client endpoints and assigns friendly
// labels, matching opsdesk/connectfrom.py.
package connectfrom

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

var labels = []string{"Home", "Office"}

var localV4 = mustPrefixes(
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"169.254.0.0/16",
	"127.0.0.0/8",
)

func mustPrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(cidrs))
	for i, c := range cidrs {
		out[i] = netip.MustParsePrefix(c)
	}
	return out
}

// EndpointHost extracts the address part of a WireGuard endpoint ("[v6]:port",
// "v4:port", or a bare host).
func EndpointHost(endpoint string) string {
	ep := strings.TrimSpace(endpoint)
	if ep == "" {
		return ""
	}
	if strings.HasPrefix(ep, "[") {
		host, _, _ := strings.Cut(ep[1:], "]")
		return strings.ToLower(host)
	}
	if strings.Count(ep, ":") == 1 {
		idx := strings.LastIndexByte(ep, ':')
		return strings.ToLower(ep[:idx])
	}
	return strings.ToLower(strings.Trim(ep, "[]"))
}

func isLocal(host string) bool {
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.Is4() {
		return false
	}
	for _, p := range localV4 {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func isV6(host string) bool {
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Is6()
}

// LabelsForHosts returns deterministic friendly labels for distinct endpoint hosts.
func LabelsForHosts(hosts []string) map[string]string {
	counts := make(map[string]int)
	for _, h := range hosts {
		if h != "" {
			counts[h]++
		}
	}
	out := make(map[string]string, len(counts))
	var public []string
	for host := range counts {
		switch {
		case isV6(host):
			out[host] = "Mobile network"
		case isLocal(host):
			out[host] = "Local network"
		default:
			public = append(public, host)
		}
	}
	sort.Slice(public, func(i, j int) bool {
		hi, hj := public[i], public[j]
		if counts[hi] != counts[hj] {
			return counts[hi] > counts[hj]
		}
		ai, erri := netip.ParseAddr(hi)
		aj, errj := netip.ParseAddr(hj)
		if erri == nil && errj == nil {
			return ai.Compare(aj) < 0
		}
		if erri == nil {
			return true
		}
		if errj == nil {
			return false
		}
		return hi < hj
	})
	for i, host := range public {
		if i < len(labels) {
			out[host] = labels[i]
		} else {
			out[host] = fmt.Sprintf("Network %d", i+1)
		}
	}
	return out
}

// LabelForEndpoint returns the friendly label for one endpoint relative to others.
func LabelForEndpoint(endpoint string, others []string) string {
	host := EndpointHost(endpoint)
	if host == "" {
		return ""
	}
	hosts := make([]string, 0, len(others)+1)
	found := false
	for _, e := range others {
		h := EndpointHost(e)
		hosts = append(hosts, h)
		if h == host {
			found = true
		}
	}
	if !found {
		hosts = append(hosts, host)
	}
	return LabelsForHosts(hosts)[host]
}

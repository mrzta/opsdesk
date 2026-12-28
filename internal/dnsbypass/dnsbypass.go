// Package dnsbypass classifies per-client DNS status matching
// opsdesk/services/dnsbypass.py.
package dnsbypass

// Classification holds the UI/API DNS status fields for a client.
type Classification struct {
	DNSState  string   `json:"dns_state"`
	DNSLabel  string   `json:"dns_label"`
	DNSConfig []string `json:"dns_config"`
}

// ClassifyDNS determines the DNS label from a dns-bypass-status entry and client metadata.
func ClassifyDNS(entry map[string]any, meta map[string]any) Classification {
	tunnel, _ := meta["tunnel"].(string)
	fullTunnel, hasFull := entry["full_tunnel"].(bool)
	viaServer, _ := entry["via_server"].(bool)

	dnsList := extractStrings(entry["dns"])

	var state, label string
	switch {
	case tunnel == "split" || (hasFull && !fullTunnel):
		state, label = "own", "own DNS"
	case viaServer:
		state, label = "via", "this server"
	case len(dnsList) > 0:
		state, label = "other", "other DNS"
	default:
		state, label = "unknown", "—"
	}
	return Classification{
		DNSState:  state,
		DNSLabel:  label,
		DNSConfig: dnsList,
	}
}

// ByName indexes the helper's dns-bypass-status `clients` array by client name.
func ByName(bypass map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	raw, _ := bypass["clients"].([]any)
	for _, item := range raw {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if name, ok := m["name"].(string); ok && name != "" {
			out[name] = m
		}
	}
	return out
}

func extractStrings(v any) []string {
	switch s := v.(type) {
	case []string:
		out := make([]string, len(s))
		copy(out, s)
		return out
	case []any:
		out := make([]string, 0, len(s))
		for _, item := range s {
			if str, ok := item.(string); ok {
				out = append(out, str)
			}
		}
		return out
	default:
		return []string{}
	}
}

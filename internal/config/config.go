// Package config is what the environment says, read once: only what docker/env.example names can be set.
package config

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/mrzta/opsdesk/internal/domain"
	"github.com/mrzta/opsdesk/internal/proxy"
)

// Config is how this server runs.
type Config struct {
	State          string // the folder of everything that is kept
	ActionLog      string
	Auth           string // "password" or "none"
	ServerName     string
	CanonicalURL   string
	Domain         string // this server's own name, for which it gets a certificate itself (internal/domain)
	Authority      string // where it asks for that
	BindAddresses  []string
	TrustedProxies []netip.Prefix
	AppPort        int
	Version        string
}

// Path is a file in the state folder.
func (c Config) Path(name string) string { return filepath.Join(c.State, name) }

func (c Config) AdminFile() string           { return c.Path("admin.json") }
func (c Config) SessionsFile() string        { return c.Path("sessions.json") }
func (c Config) AppTokensFile() string       { return c.Path("app-tokens.json") }
func (c Config) WebInterfaceOffFile() string { return c.Path("web-interface-off") }
func (c Config) TLSCertFile() string         { return c.Path("tls/cert.pem") }
func (c Config) DomainDir() string           { return c.Path("tls/domain") }

// InsideOnlyFile is there when the owner wants the admin's pages only from inside the VPN.
func (c Config) InsideOnlyFile() string { return c.Path("inside-only") }

// InsideOnly is also true when nobody can tell.
func (c Config) InsideOnly() bool {
	_, err := os.Stat(c.InsideOnlyFile())
	return !errors.Is(err, os.ErrNotExist)
}

// WebInterfaceOn is false when the owner switched the pages off and only the apps are used.
func (c Config) WebInterfaceOn() bool {
	_, err := os.Stat(c.WebInterfaceOffFile())
	return errors.Is(err, os.ErrNotExist)
}

func bindAddresses(text string) ([]string, error) {
	var out []string
	for _, f := range strings.Fields(text) {
		addr, err := netip.ParseAddr(f)
		if err != nil {
			return nil, fmt.Errorf("invalid OPSDESK_VPN_BIND address %q: %w", f, err)
		}
		if addr.IsUnspecified() {
			return nil, fmt.Errorf("refusing to listen on all interfaces (%s): list LAN/VPN addresses", f)
		}
		out = append(out, addr.String())
	}
	return out, nil
}

// address is scheme://name[:port] as a browser writes it, or "" when that is not what was set.
func address(text string) string {
	p, err := url.Parse(strings.TrimRight(text, "/"))
	if err != nil || p.Scheme != "http" && p.Scheme != "https" || p.Hostname() == "" || *p != (url.URL{Scheme: p.Scheme, Host: p.Host}) {
		return ""
	}
	if _, err := netip.ParseAddr(p.Hostname()); err == nil {
		return ""
	}
	return p.Scheme + "://" + strings.ToLower(p.Host)
}

var nameRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])$`) // so an IP address is none

// domainName is a name like vpn.example.com, also when it was pasted as an address.
func domainName(text string) (string, error) {
	name := strings.TrimSuffix(strings.TrimRight(strings.TrimPrefix(strings.ToLower(text), "https://"), "/"), ".")
	if name != "" && (len(name) > 253 || !nameRe.MatchString(name)) {
		return "", fmt.Errorf("OPSDESK_VPN_DOMAIN is not a name like vpn.example.com: %q", text)
	}
	return name, nil
}

// FromEnv reads it with a function like os.Getenv. The version is the program's own.
func FromEnv(version string, getenv func(string) string) (Config, error) {
	get := func(name string) string { return strings.TrimSpace(getenv("OPSDESK_" + name)) }
	c := Config{
		State: "/var/lib/opsdesk-vpn", ActionLog: "/var/log/opsdesk-vpn/actions.log", Version: version,
		Auth: strings.ToLower(get("VPN_AUTH")), ServerName: get("VPN_SERVER_NAME"), AppPort: 8090,
		CanonicalURL: address(get("VPN_CANONICAL_URL")), TrustedProxies: proxy.ParseNetworks(get("TRUSTED_PROXY")),
	}
	switch c.Auth {
	case "":
		c.Auth = "password"
	case "password", "none":
	default:
		return c, errors.New("OPSDESK_VPN_AUTH must be 'password' or 'none'")
	}
	if port, err := strconv.Atoi(get("VPN_PORT")); err == nil && port >= 1 && port <= 65535 {
		c.AppPort = port
	}
	if c.ServerName == "" {
		name, _ := os.Hostname()
		c.ServerName = strings.TrimSpace(name)
	}
	c.ServerName = c.ServerName[:min(len(c.ServerName), 63)]
	var err error
	if c.BindAddresses, err = bindAddresses(get("VPN_BIND")); err != nil {
		return c, err
	}
	if c.Domain, err = domainName(get("VPN_DOMAIN")); err != nil {
		log.Printf("WARNING %v. This server goes on without a name", err) // a typing error must not end the VPN
	}
	if c.Authority = get("VPN_ACME"); !strings.HasPrefix(c.Authority, "https://") {
		c.Authority = domain.LetsEncrypt
	}
	return c, nil
}

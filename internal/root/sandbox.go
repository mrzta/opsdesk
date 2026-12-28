package root

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// Sandbox is a helper that touches nothing outside one folder, with stand-ins for the programs in its bin folder.
func Sandbox(dir string) *Helper {
	h := New()
	h.Etc, h.WG = filepath.Join(dir, "etc", "opsdesk-vpn"), filepath.Join(dir, "etc", "wireguard")
	h.State, h.Run, h.Log = filepath.Join(dir, "state"), filepath.Join(dir, "run"), filepath.Join(dir, "log")
	h.Resolv, h.Tools = filepath.Join(dir, "etc", "resolv.conf"), []string{filepath.Join(dir, "bin")}
	h.Sys, h.Verify, h.Web = filepath.Join(dir, "sys"), time.Second, testWeb(os.Getenv("SANDBOX_HTTP"))
	// Where a test answers instead of the internet and of dnsmasq.
	if url := os.Getenv("SANDBOX_HTTP"); url != "" {
		h.Cloudflare, h.CheckIP = url+"/cloudflare", url+"/ip"
	}
	if port, err := strconv.Atoi(os.Getenv("SANDBOX_DNS_PORT")); err == nil {
		h.DNSPort = port
	}
	return h
}

// testWeb lets one test server answer for the whole internet: https://host/path is its /host/path. Without a server
// nothing answers.
type testWeb string

func (w testWeb) RoundTrip(r *http.Request) (*http.Response, error) {
	to, err := url.Parse(string(w) + "/" + r.URL.Host + r.URL.RequestURI())
	if err != nil {
		return nil, err
	}
	r = r.Clone(r.Context())
	r.URL, r.Host = to, to.Host
	return http.DefaultTransport.RoundTrip(r)
}

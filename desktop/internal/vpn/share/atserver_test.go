package share

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

// TestAtAServer shares a network at a real server, until it is stopped: android/installed runs it on a PC of its own.
// OPSDESK_SHARE is the server's page inside the VPN, this PC's address there, and the network.
func TestAtAServer(t *testing.T) {
	f := strings.Fields(os.Getenv("OPSDESK_SHARE"))
	if len(f) != 3 {
		t.Skip("only with a server that is there for it")
	}
	here := netip.MustParseAddr(f[1])
	web := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: (&net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(here, 0))}).DialContext}}
	type lan struct {
		State, Key, Endpoint, Address string
		Public                        string `json:"public_key"`
	}
	ask := func(method, path, body string) (out struct {
		lan
		Me struct{ LAN lan }
	}) {
		r, _ := http.NewRequestWithContext(context.Background(), method, "https://"+f[0]+path, bytes.NewReader([]byte(body)))
		r.Header.Set("X-OpsDesk-Device", "1")
		resp, err := web.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		text, _ := io.ReadAll(resp.Body)
		var env struct{ Result json.RawMessage }
		if json.Unmarshal(text, &env) != nil || json.Unmarshal(env.Result, &out) != nil {
			t.Fatalf("%s: %.300s", resp.Status, text)
		}
		return out
	}
	private, public := newKey(t)
	key := base64.StdEncoding.EncodeToString(public)
	if got := ask(http.MethodPost, "/api/v1/device/lan", `{"net":"`+f[2]+`","public_key":"`+key+`"}`); got.State != "asked" {
		t.Fatalf("offered, and the server says %+v", got.lan)
	}
	t.Log("offered")
	var up *Share
	for {
		now := ask(http.MethodGet, "/api/v1/device", "").Me.LAN
		if on := now.State == "on" && now.Key == key; on && up == nil {
			s, err := Start(Link{Private: base64.StdEncoding.EncodeToString(private), Peer: now.Public, Here: here, Server: netip.MustParseAddrPort(now.Endpoint),
				Address: netip.MustParseAddr(now.Address), Net: netip.MustParsePrefix(f[2])}, World{Home: func() Home { return ownHome(netip.MustParsePrefix(f[2])) }, Ping: func(_, _ netip.Addr) bool { return true }, Logf: t.Logf})
			if err != nil {
				t.Fatal(err)
			}
			up = s
			t.Log("shared")
		} else if !on && up != nil {
			up.Close()
			up = nil
			t.Log("no longer shared")
		}
		time.Sleep(time.Second)
	}
}

func ownHome(network netip.Prefix) (h Home) {
	all, _ := net.InterfaceAddrs()
	for _, a := range all {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			if h.Mine = append(h.Mine, p.Addr()); network.Contains(p.Addr()) {
				h.Own = p.Addr()
			}
		}
	}
	return h
}

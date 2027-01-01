package core

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/mrzta/opsdesk/internal/config"
)

type waysHelper struct {
	namesHelper
	endpoint string
}

func (h *waysHelper) Call(ctx context.Context, argv []string, body []byte) ([]byte, error) {
	if argv[0] == "info" {
		return []byte(`{"full_endpoint":"` + h.endpoint + `"}`), nil
	}
	return h.namesHelper.Call(ctx, argv, body)
}

// A device is told the addresses of the server itself: it needs no DNS for them.
func TestTheAddressesOfTheServer(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	h := &waysHelper{namesHelper: namesHelper{own: map[string]string{}}}
	op := NewOpContext(config.Config{State: dir, ActionLog: filepath.Join(dir, "actions.log")}, h)
	var gives []netip.Addr
	var fails error
	asked := 0
	was := LookHost
	LookHost = func(context.Context, string) ([]netip.Addr, error) { asked++; return gives, fails }
	t.Cleanup(func() { LookHost = was; ways.of = "" })
	is := func(why string, want ...string) {
		t.Helper()
		if got := op.serverWays(ctx); !slices.Equal(got, want) {
			t.Errorf("%s: %v", why, got)
		}
	}
	h.endpoint = "203.0.113.5:51820"
	is("an address", "203.0.113.5:51820")
	h.endpoint = "[2001:db8::5]:51820"
	is("an address of IPv6", "[2001:db8::5]:51820")
	if asked != 0 {
		t.Error("an address was looked up")
	}
	h.endpoint = "vpn.example.com:443"
	gives = []netip.Addr{netip.MustParseAddr("2001:db8::7"), netip.MustParseAddr("::ffff:203.0.113.7"), netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("203.0.113.7")}
	is("a name: IPv4 first, each once, nothing of this machine itself", "203.0.113.7:443", "[2001:db8::7]:443")
	is("again", "203.0.113.7:443", "[2001:db8::7]:443")
	if asked != 1 {
		t.Errorf("asked %d times in five minutes", asked)
	}
	// Who hangs up does not end it for the others, and a name that is not found at first is asked for again soon.
	LookHost = func(ctx context.Context, _ string) ([]netip.Addr, error) {
		if err := errors.Join(fails, ctx.Err()); err != nil {
			return nil, err
		}
		return gives, nil
	}
	gone, hangUp := context.WithCancel(ctx)
	hangUp()
	ways.of = ""
	if got := op.serverWays(gone); len(got) != 2 {
		t.Errorf("after somebody hung up: %v", got)
	}
	ways.of, fails = "", errors.New("no such host")
	is("not found yet")
	if again := time.Until(ways.at.Add(waysFresh)); again > time.Minute {
		t.Errorf("nobody asks again for %s", again)
	}
	ways.of, fails = "", nil
	is("found", "203.0.113.7:443", "[2001:db8::7]:443")
	// The name is not found any more: the devices keep what they had.
	ways.at, fails = time.Now().Add(-time.Hour), errors.New("no such host")
	is("no answer", "203.0.113.7:443", "[2001:db8::7]:443")
	t.Setenv("OPSDESK_VPN_ADDRESSES", "2001:db8::9 nothing 203.0.113.7")
	ways.at, fails = time.Time{}, nil
	is("what a person wrote down comes first", "[2001:db8::9]:443", "203.0.113.7:443", "[2001:db8::7]:443")
	for _, bad := range []string{"", "vpn.example.com", "vpn.example.com:0", "vpn.example.com:99999"} {
		h.endpoint = bad
		is("no endpoint: " + bad)
	}
}

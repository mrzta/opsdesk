// Package wire is what the tray app and the VPN service say to each other: a few fixed, typed
// messages. There is no field for a script, a command or a web address, and there never is a
// private key in an answer. The one path is a downloaded installer's, which the service copies and
// checks by itself before anything runs.
package wire

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	MaxMessage = 64 << 10
	maxRanges  = 64
	maxDNS     = 4
	maxAddrs   = 4
)

// Place is where the server can be found.
type Place struct {
	Endpoint  string `json:"endpoint"` // name or address, with port
	PublicKey string `json:"public_key"`
}

// Settings are one tunnel, without its private key.
type Settings struct {
	Addresses    []string `json:"addresses"` // this PC's own VPN addresses
	Final        []string `json:"final,omitempty"`
	DNS          []string `json:"dns,omitempty"`
	MTU          int      `json:"mtu,omitempty"`       // 0: 1420
	Keepalive    int      `json:"keepalive,omitempty"` // seconds; 0: 25
	Allowed      []string `json:"allowed"`             // what goes through the tunnel
	Server       Place    `json:"server"`
	Next         *Place   `json:"next,omitempty"`  // where the server is moving to
	Check        string   `json:"check,omitempty"` // address and port that answers inside the VPN
	PresharedKey string   `json:"preshared_key,omitempty"`
}

// Exit is this PC's own connection to an exit node, beside the one to the server. The internet goes there
// straight, so the server never carries it.
type Exit struct {
	Name      string   `json:"name"`
	PublicKey string   `json:"public_key"`
	Endpoint  string   `json:"endpoint"`
	Address   string   `json:"address"`
	DNS       []string `json:"dns"`
	Networks  []string `json:"networks"` // what still goes to the server; the VPN itself is the first
}

// Tunnel is the exit as a tunnel. Its DNS servers have their own routes, so no home network takes them.
func (e *Exit) Tunnel() Settings {
	s := Settings{Addresses: []string{e.Address + "/32"}, DNS: e.DNS, Allowed: []string{"0.0.0.0/0"},
		Server: Place{Endpoint: e.Endpoint, PublicKey: e.PublicKey}}
	for _, d := range e.DNS {
		s.Allowed = append(s.Allowed, d+"/32")
	}
	return s
}

// Validate says what is wrong, or nil.
func (e *Exit) Validate() error {
	if e.Name == "" || len(e.Name) > 100 {
		return errors.New("the exit node's name is not valid")
	}
	if len(e.DNS) == 0 { // names would be asked outside the VPN
		return errors.New("the exit node has no DNS server")
	}
	for _, a := range append([]string{e.Address}, e.DNS...) {
		if ip, err := netip.ParseAddr(a); err != nil || !ip.Is4() {
			return errors.New("the exit node's address is not valid")
		}
	}
	if host, _, err := Endpoint(e.Endpoint); err != nil {
		return err
	} else if ip, err := netip.ParseAddr(host); err != nil || !ip.Is4() {
		return errors.New("the exit node's address is not valid")
	}
	if len(e.Networks) == 0 || len(e.Networks) > maxRanges {
		return errors.New("the number of address ranges is not valid")
	}
	for _, n := range e.Networks {
		p, err := netip.ParsePrefix(n)
		if err != nil || p != p.Masked() || !p.Addr().Is4() || !Private(n) {
			return errors.New("the server wants addresses of the internet for itself beside the exit node")
		}
	}
	s := e.Tunnel()
	return s.Validate()
}

// Peer is another device of the same VPN, as the server knows it: this PC may talk to it without the server in between.
type Peer struct {
	Address   string `json:"address"`         // in the VPN
	PublicKey string `json:"public_key"`      // of its tunnel to the server
	Endpoint  string `json:"endpoint"`        // where the server hears it from, on the internet
	Local     string `json:"local,omitempty"` // where it is on its own network, when it is behind the same router as this PC
}

// maxPeers is how many other devices a PC tries to reach by itself. The others go through the server.
const maxPeers = 64

// GoodPeers are those that can be tried: one that is not as it should be is left out, and never keeps the others from being told. An
// address on the internet only: a private one could be anybody's, so Local is used only on the network that this PC is on (machine).
func GoodPeers(peers []Peer) (good []Peer) {
	seen := map[string]bool{}
	for _, p := range peers {
		ip, err := netip.ParseAddr(p.Address)
		at, err2 := netip.ParseAddrPort(p.Endpoint)
		key, err3 := base64.StdEncoding.DecodeString(p.PublicKey)
		if err != nil || err2 != nil || err3 != nil || len(key) != 32 || !ip.Is4() || !ip.IsPrivate() || at.Port() == 0 || !at.Addr().IsGlobalUnicast() ||
			at.Addr().IsPrivate() || seen[p.Address] || seen[p.PublicKey] {
			continue
		}
		if local, err := netip.ParseAddrPort(p.Local); p.Local != "" && (err != nil || local.Port() == 0 || !local.Addr().Is4() || !local.Addr().IsPrivate()) {
			p.Local = ""
		}
		if seen[p.Address], seen[p.PublicKey] = true, true; len(good) < maxPeers {
			good = append(good, p)
		}
	}
	return good
}

// GoodWays checks the addresses that the server gave for itself. They only say where its tunnel is looked for: the key says who it is.
func GoodWays(ways []string) error {
	if len(ways) > 4 {
		return errors.New("too many addresses of the server")
	}
	for i, w := range ways {
		at, err := netip.ParseAddrPort(w)
		if err != nil || at.Port() == 0 || !at.Addr().IsGlobalUnicast() || at.Addr().Zone() != "" || at.String() != w || slices.Contains(ways[:i], w) {
			return errors.New("the server gave an address of itself that this app does not know")
		}
	}
	return nil
}

// Request is one message to the service.
type Request struct {
	Op         string            `json:"op"`
	Settings   *Settings         `json:"settings,omitempty"`
	On         bool              `json:"on,omitempty"`          // block, leaks
	Widen      bool              `json:"widen,omitempty"`       // the person agreed to more traffic or other DNS
	PrivateKey string            `json:"private_key,omitempty"` // import only: from the person's own .conf
	Replace    bool              `json:"replace,omitempty"`     // import only: the person agreed that it takes the place of the VPN that is here
	Package    *Package          `json:"package,omitempty"`     // install_update only
	Names      map[string]string `json:"names,omitempty"`       // names only: all of them in full, with their addresses
	Ways       []string          `json:"ways,omitempty"`        // names only: the server's own addresses with the port; none: keep those it has
	Ending     string            `json:"ending,omitempty"`      // names only: what they end in
	Peers      []Peer            `json:"peers,omitempty"`       // peers only
	Networks   []string          `json:"networks,omitempty"`    // networks only: what the server carries beside the exit node
	Link       *ShareLink        `json:"link,omitempty"`        // share only: the server's answer; none: the network this PC is on, from now on
	Exit       *Exit             `json:"exit,omitempty"`        // exit only; none: out through the server; only a name: hold everything until it is made
}

// Package is a downloaded installer of this app. It is the one path the service takes: it only
// reads that file, into its own folder, and runs nothing but what is signed and newer.
type Package struct {
	Path      string `json:"path"`
	Version   string `json:"version"`
	Signature string `json:"signature"`
}

// Operations.
const (
	OpStatus   = "status"
	OpNewKey   = "new_key" // make a key, answer the public half
	OpSwitch   = "switch"  // try that key with these settings
	OpConfirm  = "confirm" // the server accepted the new key
	OpRefuse   = "refuse"  // the server did not
	OpApply    = "apply"   // the server's settings changed
	OpImport   = "import"  // a .conf the person chose
	OpUp       = "up"
	OpDown     = "down"
	OpBlock    = "block"     // the kill switch
	OpLeaks    = "leaks"     // DNS leak protection
	OpExitKey  = "exit_key"  // make a key for the exit node, answer the public half
	OpExit     = "exit"      // connect straight to an exit node with that key, or no longer
	OpNetworks = "networks"  // other networks behind the server than before
	OpNames    = "names"     // the names of the person's other devices
	OpShare    = "share"     // let other devices reach the network this PC is on, or no longer
	OpExitNode = "exit_node" // let the internet of other devices leave from this PC, or no longer
	OpPeers    = "peers"     // the other devices that this PC may try to reach without the server in between. Said again every minute: the service forgets them
	OpDirect   = "direct"    // whether it may do that at all: what the person chose for this PC
	OpInstall  = "install_update"
	OpTry      = "try_leaks" // try to get past the VPN; only the service on Linux does it
	OpForget   = "forget"    // uninstall with "remove my data": the tunnel, key and settings
)

// ShareLink is the server's side of the way to a shared network. It runs inside the VPN.
type ShareLink struct {
	PublicKey string `json:"public_key"`
	Endpoint  string `json:"endpoint"`
	Address   string `json:"address"` // this PC's on it
}

// Validate says what is wrong, or nil.
func (l *ShareLink) Validate() error {
	at, err := netip.ParseAddrPort(l.Endpoint)
	own, err2 := netip.ParseAddr(l.Address)
	if err != nil || err2 != nil || !own.Is4() || !Private(at.Addr().String()+"/32") || at.Port() == 0 {
		return errors.New("the server's address for the shared network is not valid")
	}
	return Key(l.PublicKey)
}

// Shareable says why a network can not be shared, or nil. The server has the same rule.
func Shareable(network string) error {
	n, err := netip.ParsePrefix(network)
	if err != nil {
		return errors.New("This PC is not on a home or office network now.")
	}
	if n != n.Masked() || !n.Addr().Is4() || !n.Addr().IsPrivate() || n.Bits() < 16 || n.Bits() > 30 {
		return errors.New("Only an ordinary home or office network can be shared, like 192.168.1.0/24.")
	}
	return nil
}

// ShareStatus is the network that this PC shares, or offers to.
type ShareStatus struct {
	Net    string     `json:"net"`            // "": it shares none, and is an exit node only
	Exit   bool       `json:"exit,omitempty"` // it is an exit node, or offers to be
	Key    string     `json:"key"`            // this PC's public one for it
	Link   *ShareLink `json:"link,omitempty"` // nil: not allowed yet, as far as the service was told
	Active bool       `json:"active"`         // the server is there
	Away   bool       `json:"away"`           // this PC is on another network now
}

// Protection is what was chosen and what the service really has in place. They differ while
// disconnected and when Windows refused the rules.
type Protection struct {
	DNS      bool     `json:"dns"`       // DNS leak protection is switched on
	DNSHeld  bool     `json:"dns_held"`  // and only the VPN's DNS servers can be asked now
	IPv6Held bool     `json:"ipv6_held"` // no IPv6 outside the VPN now
	Kill     bool     `json:"kill"`      // the kill switch is switched on
	KillHeld bool     `json:"kill_held"` // and works now
	Blocking bool     `json:"blocking"`  // it is keeping the PC offline at this moment
	Partial  bool     `json:"partial"`   // only some networks go through the VPN
	Servers  []string `json:"servers"`   // the VPN's DNS servers
	Problem  string   `json:"problem"`   // why Windows refused the rules
}

// Status is what the tray shows.
type Status struct {
	Phase     string `json:"phase"`
	Connected bool   `json:"connected"`
	Want      bool   `json:"want"`
	Block     bool   `json:"block"`
	Imported  bool   `json:"imported"`
	GaveUp    bool   `json:"gave_up,omitempty"` // the file that came last did not work: what was here before is back
	Server    string `json:"server"`
	Silent    bool   `json:"silent,omitempty"` // it does not answer, for longer than that takes
	Handshake int64  `json:"handshake"`        // unix seconds, 0: none
	Rx        uint64 `json:"rx"`
	Tx        uint64 `json:"tx"`
	Old       string `json:"old"`      // the official app's tunnel that was replaced
	OldDone   bool   `json:"old_done"` // and it no longer starts with Windows
	Message   string `json:"message"`
	Version   string `json:"version,omitempty"` // of the service's own program
	// The last app update that did not work, and why. Empty once one did.
	UpdateVersion string `json:"update_version,omitempty"`
	UpdateError   string `json:"update_error,omitempty"`

	Exit     string `json:"exit,omitempty"`      // the exit node this PC connects to by itself
	ExitLost bool   `json:"exit_lost,omitempty"` // it does not answer or was just chosen: the server has to make the key known
	Waiting  bool   `json:"waiting,omitempty"`   // the server has not said yet where the internet goes, so nothing goes out

	Networks     []string          `json:"networks,omitempty"`      // that the server carries beside the exit node
	Names        map[string]string `json:"names,omitempty"`         // of the other devices, as the service was told
	Ways         []string          `json:"ways,omitempty"`          // the server's own addresses, as the service was told
	NamesProblem string            `json:"names_problem,omitempty"` // why Windows does not know them
	Peers        []Peer            `json:"peers,omitempty"`         // the other devices that it tries to reach by itself, as the service was told
	Direct       []string          `json:"direct,omitempty"`        // the addresses of those that it reaches so now
	Reaches      bool              `json:"reaches,omitempty"`       // whether this service can do that at all
	PeersOld     bool              `json:"peers_old,omitempty"`     // it was told a minute ago or longer: say them again
	DirectOff    bool              `json:"direct_off,omitempty"`    // the person does not want it on this PC
	Local        string            `json:"local,omitempty"`         // where another device on the same network finds this PC's tunnel, like 192.168.1.5:40000
	Here         string            `json:"here,omitempty"`          // the server's own address inside the VPN; only the service on Linux says it
	LAN          string            `json:"lan,omitempty"`           // the network this PC is on, like 192.168.1.0/24
	Share        *ShareStatus      `json:"share,omitempty"`         // nil: it shares none

	Protection *Protection `json:"protection,omitempty"` // nil: a service from before there was any
}

// There reports whether the service runs a connection of this app, on or off.
func (s *Status) There() bool { return s != nil && s.Phase != "" && s.Phase != "idle" }

// OnHold reports whether nothing goes out because the exit node is not there yet, or not even known.
func (s *Status) OnHold() bool { return s.Want && !s.Connected && (s.Waiting || s.Exit != "") }

// Response is the answer.
type Response struct {
	Error     string   `json:"error,omitempty"`
	Status    *Status  `json:"status,omitempty"`
	PublicKey string   `json:"public_key,omitempty"`
	Wider     []string `json:"wider,omitempty"` // needs the person's yes first
	Leaks     *Leaks   `json:"leaks,omitempty"` // try_leaks only
}

// Leaks is what an ordinary program can really do now.
type Leaks struct {
	DNSBlocked  bool   `json:"dns_blocked"`  // it cannot ask another DNS server
	Around      bool   `json:"around"`       // it reaches the internet past the VPN when it picks another network card
	IPv6Blocked bool   `json:"ipv6_blocked"` // it cannot use IPv6 outside the VPN
	DNS         string `json:"dns"`          // the server that is asked first
}

// Key checks a base64 key of 32 bytes.
func Key(s string) error {
	raw, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(raw) != 32 || len(s) != 44 || bytes.Equal(raw, make([]byte, 32)) {
		return errors.New("a key is not valid")
	}
	return nil
}

var hostName = regexp.MustCompile(`^(?i:[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.(?i:[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?))*$`)

// Endpoint splits host and port and checks both.
func Endpoint(s string) (host string, port uint16, err error) {
	bad := errors.New("the server's address is not valid")
	host, p, err := net.SplitHostPort(s)
	n, err2 := strconv.ParseUint(p, 10, 16)
	if err != nil || err2 != nil || n == 0 || len(host) > 253 {
		return "", 0, bad
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" || !usable(ip) {
			return "", 0, bad
		}
	} else if !hostName.MatchString(host) {
		return "", 0, bad
	}
	return host, uint16(n), nil
}

func usable(ip netip.Addr) bool {
	return ip.IsValid() && !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsMulticast() &&
		ip != netip.AddrFrom4([4]byte{255, 255, 255, 255}) && !ip.Is4In6()
}

func (p Place) check() error {
	if err := Key(p.PublicKey); err != nil {
		return err
	}
	_, _, err := Endpoint(p.Endpoint)
	return err
}

func addresses(list []string) error {
	for _, a := range list {
		p, err := netip.ParsePrefix(a)
		if err != nil || !usable(p.Addr()) || p.Bits() < 8 {
			return errors.New("a VPN address is not valid")
		}
	}
	return nil
}

// Validate says what is wrong, or nil. It never trusts who sent them.
func (s *Settings) Validate() error {
	if s == nil {
		return errors.New("there are no settings")
	}
	if len(s.Addresses) == 0 || len(s.Addresses) > maxAddrs || len(s.Final) > maxAddrs {
		return errors.New("the number of VPN addresses is not valid")
	}
	if err := errors.Join(addresses(s.Addresses), addresses(s.Final), s.Server.check()); err != nil {
		return err
	}
	if s.Next != nil {
		if err := s.Next.check(); err != nil {
			return err
		}
	}
	if s.PresharedKey != "" {
		if err := Key(s.PresharedKey); err != nil {
			return err
		}
	}
	if s.MTU != 0 && (s.MTU < 1280 || s.MTU > 1500) {
		return errors.New("the MTU must be 1280 to 1500")
	}
	if s.Keepalive < 0 || s.Keepalive > 3600 {
		return errors.New("the keepalive must be at most 3600 seconds")
	}
	if len(s.DNS) > maxDNS {
		return errors.New("there are too many DNS servers")
	}
	for _, d := range s.DNS {
		if ip, err := netip.ParseAddr(d); err != nil || ip.Zone() != "" || !usable(ip) {
			return errors.New("a DNS server is not valid")
		}
	}
	if len(s.Allowed) == 0 || len(s.Allowed) > maxRanges {
		return errors.New("the number of address ranges is not valid")
	}
	for _, r := range s.Allowed {
		p, err := netip.ParsePrefix(r)
		if err != nil || p != p.Masked() || p.Addr().Is4In6() || p.Addr().IsLoopback() || p.Addr().IsMulticast() {
			return errors.New("an address range is not valid")
		}
	}
	if s.Check != "" {
		c, err := netip.ParseAddrPort(s.Check)
		if err != nil || c.Port() == 0 || !usable(c.Addr()) || !covers(s.Allowed, netip.PrefixFrom(c.Addr(), c.Addr().BitLen())) {
			return errors.New("the address to test the VPN with is not inside it")
		}
	}
	return nil
}

// covers reports whether the ranges hold all of p, also several of them together.
func covers(ranges []string, p netip.Prefix) bool {
	for at, end := p.Addr(), last(p); ; {
		var to netip.Addr
		for _, r := range ranges {
			if have, err := netip.ParsePrefix(r); err == nil && have.Contains(at) && to.Less(last(have)) {
				to = last(have)
			}
		}
		if !to.IsValid() || !to.Less(end) {
			return to.IsValid()
		}
		at = to.Next()
	}
}

// last is the last address of a range.
func last(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// Addresses that are no part of the internet: for private use, and those for tests, examples and groups.
var (
	private = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"}
	unused  = append([]string{"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3"}, private...)
)

// Private reports whether a range is for private use. Beside an exit node nothing else goes to the server.
func Private(r string) bool {
	p, err := netip.ParsePrefix(r)
	return err == nil && covers(private, p)
}

// Less is before a range that would no longer go through the VPN.
const Less = "not "

// Wider lists what s would do that needs a yes: more traffic through the VPN or other DNS servers than was agreed,
// or less traffic than now, which then goes past it.
func (s *Settings) Wider(agreed, now *Settings) []string {
	var out []string
	var agreedAllowed, agreedDNS []string
	if agreed != nil {
		agreedAllowed, agreedDNS = agreed.Allowed, agreed.DNS
	}
	if now != nil {
		for _, r := range now.Allowed {
			if p, err := netip.ParsePrefix(r); err == nil && !covers(s.Allowed, p) {
				out = append(out, Less+r)
			}
		}
	}
	for _, r := range s.Allowed {
		if p, err := netip.ParsePrefix(r); err != nil || !covers(agreedAllowed, p) {
			out = append(out, r)
		}
	}
	for _, d := range s.DNS {
		if !slices.Contains(agreedDNS, d) {
			out = append(out, "DNS "+d)
		}
	}
	return out
}

// Full reports whether all internet traffic goes through the tunnel. A file may list it in many pieces, without the
// private addresses and without the server's own.
func (s *Settings) Full() bool {
	list := slices.Concat(s.Allowed, unused)
	if host, _, err := net.SplitHostPort(s.Server.Endpoint); err == nil {
		list = append(list, host+"/32") // a name is no range and counts for nothing
	}
	return covers(list, netip.MustParsePrefix("0.0.0.0/0"))
}

// Inside reports whether an address is reached through the tunnel.
func (s *Settings) Inside(addr string) bool {
	ip, err := netip.ParseAddr(addr)
	return err == nil && covers(s.Allowed, netip.PrefixFrom(ip, ip.BitLen()))
}

// Write sends one message: its length in 4 bytes, then JSON.
func Write(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(data) > MaxMessage {
		return errors.New("the message is too large")
	}
	_, err = w.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(data))), data...))
	return err
}

// Read reads one message. Its size is checked before anything is kept.
func Read(r io.Reader, v any) error {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(head[:])
	if n == 0 || n > MaxMessage {
		return errors.New("the message has a wrong size")
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(r, data); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	// The service takes nothing that it does not know. An answer is read by an app, which can be older or newer than the service for
	// a moment during an update: what it does not know of the status it leaves out.
	if _, answer := v.(*Response); !answer {
		d.DisallowUnknownFields()
	}
	if err := d.Decode(v); err != nil {
		return errors.New("the message is not valid")
	}
	if d.More() {
		return errors.New("the message is not valid")
	}
	return nil
}

// Serve answers one request on c and closes it.
func Serve(c net.Conn, handle func(Request) Response) {
	defer c.Close()
	// Without a time limit one caller that never writes would hold a slot for ever.
	if c.SetDeadline(time.Now().Add(10*time.Second)) != nil {
		return
	}
	var req Request
	var resp Response
	if err := Read(c, &req); err != nil {
		resp.Error = err.Error()
	} else {
		resp = handle(req)
	}
	if c.SetDeadline(time.Now().Add(10*time.Second)) != nil {
		return
	}
	_ = Write(c, resp) // the caller has gone; it sees "did not answer" itself
}

var userSID = regexp.MustCompile(`^S-1-(5-21|12-1)-\d{1,10}-\d{1,10}-\d{1,10}-\d{1,10}$`)

// PipeSecurity is the pipe's access list: Windows, administrators and the one user who
// installed the app; nobody over the network. Only a real person's account is accepted, never
// a group such as Everyone. That user may read and write, not open a pipe of the same name.
func PipeSecurity(sid string) (string, error) {
	if !userSID.MatchString(sid) {
		return "", fmt.Errorf("not a user account")
	}
	return "O:SYG:SYD:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;" + sid + ")", nil
}

// ParseConf reads the person's own WireGuard .conf. Lines that would run something are refused,
// not skipped silently: the person should know that they do not work here.
func ParseConf(text string) (*Settings, string, error) {
	if len(text) > MaxMessage/2 {
		return nil, "", errors.New("the file is too large")
	}
	s, private, section, peers := &Settings{}, "", "", 0
	list := func(v string) (out []string) {
		for _, x := range strings.Split(v, ",") {
			if x = strings.TrimSpace(x); x != "" {
				out = append(out, x)
			}
		}
		return out
	}
	prefix := func(x string) string {
		if ip, err := netip.ParseAddr(x); err == nil {
			return netip.PrefixFrom(ip, ip.BitLen()).String()
		}
		return x
	}
	for _, line := range strings.Split(strings.TrimPrefix(text, "\ufeff"), "\n") {
		line, _, _ = strings.Cut(line, "#")
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			if section = strings.ToLower(line); section == "[peer]" {
				peers++
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		if !ok {
			return nil, "", errors.New("this is not a WireGuard file")
		}
		var err error
		switch section + k {
		case "[interface]privatekey":
			private = v
		case "[interface]address":
			for _, a := range list(v) {
				s.Addresses = append(s.Addresses, prefix(a))
			}
		case "[interface]dns":
			for _, d := range list(v) {
				if _, e := netip.ParseAddr(d); e == nil { // search names are left out
					s.DNS = append(s.DNS, d)
				}
			}
		case "[interface]mtu":
			s.MTU, err = strconv.Atoi(v)
		case "[interface]listenport", "[interface]fwmark", "[interface]saveconfig":
		case "[interface]preup", "[interface]postup", "[interface]predown", "[interface]postdown", "[interface]table":
			return nil, "", errors.New("the file runs commands or changes routing by itself (" + k + "), which this app never does. Remove that line first")
		case "[peer]publickey":
			s.Server.PublicKey = v
		case "[peer]presharedkey":
			s.PresharedKey = v
		case "[peer]endpoint":
			s.Server.Endpoint = v
		case "[peer]persistentkeepalive":
			s.Keepalive, err = strconv.Atoi(v)
		case "[peer]allowedips":
			for _, a := range list(v) {
				p, e := netip.ParsePrefix(prefix(a))
				if e != nil {
					return nil, "", errors.New("an address range is not valid")
				}
				s.Allowed = append(s.Allowed, p.Masked().String())
			}
		default:
			err = errors.New(k)
		}
		if err != nil {
			return nil, "", fmt.Errorf("the line with %q is not understood", k)
		}
	}
	if peers != 1 {
		return nil, "", errors.New("the file must have exactly one [Peer]")
	}
	if err := errors.Join(Key(private), s.Validate()); err != nil {
		return nil, "", err
	}
	return s, private, nil
}

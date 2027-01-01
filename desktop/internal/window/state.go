package window

import (
	"cmp"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"

	"wintray/brand"
	"wintray/internal/core"
	"wintray/internal/vpn/wire"
)

// Limits keep one view small and keep hostile server text from crowding the page.
const (
	maxText  = 300
	maxTitle = 160
)

// LeakInfo is the last "Check for leaks" answer, already worked out by the app.
type LeakInfo struct {
	Checked     bool
	At          int64
	Line        string
	DNS         string
	IPv6Blocked bool
	IPv6Unknown bool
	DNSBlocked  bool
	NameRules   bool
}

// AppUpdate says what the app's own updater is doing, if anything.
type AppUpdate struct {
	NewerVersion string
	Waits        bool // it installs by itself, but only when it was known for a day
	Downloading  bool
	Downloaded   bool
	Installing   bool
	Checking     bool
	Said         string // what the last check by hand found
}

// Input is everything the window is allowed to know. There is no token, key or VPN configuration.
type Input struct {
	Settings       core.Settings
	PCName         string // os.Hostname; never the server or VPN device name
	Update         core.Update
	Status         *core.Status
	VPN            *wire.Status
	VPNInstalled   bool
	WireGuard      bool // the WireGuard program is still on this PC
	Payload        bool // this build carries the VPN parts
	HasToken       bool
	ConnectedSince int64             // unix seconds the VPN has been connected, 0 when not known
	ExitSaid       string            // why the exit node is not there yet, "" when nothing went wrong
	ShareSaid      string            // why the network could not be shared
	Addresses      map[string]string // of exit nodes, as far as the server told them
	Leaks          LeakInfo
	CheckingLeaks  bool
	AppUpdate      AppUpdate
	StartupEnabled bool
	Now            int64
	ExitWhy        string // core.ExitWhy, the same words as the menu's
	UpdaterOff     string // why the app does not update itself, "" when it does
	Device         bool   // no token: the server knows this PC by its VPN address
	Seen           bool   // the service was asked, so VPN is what is there
	Login          Login
	Ask            *AskView
	Box            *BoxView
}

// Login is the page that connects this PC: first the server, then who.
type Login struct {
	Open    bool   // somebody asked for it, also when this PC has a VPN
	Who     bool   // the server is there: now the name and the password
	Server  string // as it was typed
	Name    string
	Busy    bool
	Problem string
	Note    string // where the server and the name come from, when nobody typed them
}

// product is the brand's name; no other place spells it.
var product = brand.This.Name

type View struct {
	Name    string       `json:"name"`
	Version string       `json:"version"`
	PC      string       `json:"pc"`
	State   string       `json:"state"`
	Server  ServerView   `json:"server"`
	VPN     VPNView      `json:"vpn"`
	Prot    ProtView     `json:"protection"`
	LAN     LANView      `json:"lan"`
	Names   NamesView    `json:"names"`
	Leaks   LeaksView    `json:"leaks"`
	Exits   ExitListView `json:"exits"`
	App     AppView      `json:"app"`
	Setting SettingsView `json:"settings"`
	Notices []NoticeView `json:"notices"`
	Once    *OnceView    `json:"once"`
	Login   *LoginView   `json:"login"` // this page and no other
	Ask     *AskView     `json:"ask"`   // and this one before all
	Box     *BoxView     `json:"box"`   // over whatever page there is
}

// BoxView is a short message, or with Yes a question.
type BoxView struct {
	ID      string `json:"id"` // the answer names it
	Title   string `json:"title"`
	Text    string `json:"text"`
	Yes     string `json:"yes"`
	No      string `json:"no"`
	Careful bool   `json:"careful"` // Enter means no
}

// AskView is a set-up or a question (internal/ui/setupflow.go). An answer names the button and the heading it was given to.
type AskView struct {
	Heading   string      `json:"heading"`
	Text      string      `json:"text"`
	Problem   string      `json:"problem"`
	Steps     []AskStep   `json:"steps"`
	Route     string      `json:"route"`
	Networks  string      `json:"networks"`
	Details   string      `json:"details"`
	Fields    bool        `json:"fields"`
	Address   string      `json:"address"`
	Switches  []AskSwitch `json:"switches"`
	Main      string      `json:"main"`
	Second    string      `json:"second"`
	Extra     string      `json:"extra"`
	MainOff   bool        `json:"main_off"`
	SecondOff bool        `json:"second_off"`
	Careful   bool        `json:"careful"` // the second button is the safe one
}

type AskStep struct {
	Text  string `json:"text"`
	State string `json:"state"`
	Mark  string `json:"mark"`
}

type AskSwitch struct {
	Button string `json:"button"`
	Text   string `json:"text"`
	Note   string `json:"note"`
	On     bool   `json:"on"`
}

type LoginView struct {
	Who     bool   `json:"who"`
	Server  string `json:"server"`
	Name    string `json:"name"`
	Busy    bool   `json:"busy"`
	Problem string `json:"problem"`
	Back    bool   `json:"back"`
	Note    string `json:"note"`
}

type ServerView struct {
	Name      string `json:"name"`
	Address   string `json:"address"`
	Version   string `json:"version"`
	Reachable bool   `json:"reachable"`
	Tone      string `json:"tone"`
	Label     string `json:"label"`
}

type VPNView struct {
	State           string `json:"state"`
	Tone            string `json:"tone"`
	Title           string `json:"title"`
	Line            string `json:"line"`
	Primary         string `json:"primary"`
	PrimaryAction   string `json:"primary_action"`
	Secondary       string `json:"secondary"`
	SecondaryAction string `json:"secondary_action"`
	Seen            string `json:"seen"` // the address websites see
	Data            string `json:"data"`
}

type ProtView struct {
	HasService bool   `json:"has_service"`
	DNSOn      bool   `json:"dns_on"`
	DNSNote    string `json:"dns_note"`
	KillOn     bool   `json:"kill_on"`
	KillName   string `json:"kill_name"`
	KillNote   string `json:"kill_note"`
	Always     string `json:"always"` // what holds without any switch
	Short      string `json:"short"`
	CanChange  bool   `json:"can_change"`
}

// NamesView are the other devices, with what they can be called instead of their address.
type NamesView struct {
	Short string     `json:"short"` // "": the server is from before there were any
	Note  string     `json:"note"`
	List  []NameView `json:"list"`
}

type NameView struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	Device  string `json:"device"`
}

// LANView is the network this PC is on, and whether other devices reach it through the VPN.
type LANView struct {
	Short     string `json:"short"` // the network and its state in a few words
	Note      string `json:"note"`
	On        bool   `json:"on"`
	CanChange bool   `json:"can_change"`
	Ask       bool   `json:"ask"` // somebody has to allow it on the web page
}

type LeaksView struct {
	Checking    bool   `json:"checking"`
	Checked     bool   `json:"checked"`
	At          int64  `json:"at"`
	Line        string `json:"line"`
	Tone        string `json:"tone"`
	Title       string `json:"title"`
	DNS         string `json:"dns"`
	IPv6        string `json:"ipv6"`
	IPv6Sub     string `json:"ipv6_sub"`
	DNSBlocked  bool   `json:"dns_blocked"`
	IPv6Blocked bool   `json:"ipv6_blocked"`
	NameRules   bool   `json:"name_rules"`
}

type ExitListView struct {
	Options []ExitView `json:"options"`
	Why     string     `json:"why"`
	CanSet  bool       `json:"can_set"`
	Current string     `json:"current"`
}

type ExitView struct {
	Name    string `json:"name"`
	Label   string `json:"label"`
	Meta    string `json:"meta"`
	Current bool   `json:"current"`
}

// AppView is this app's own version.
type AppView struct {
	Version  string `json:"version"`
	Newer    string `json:"newer"` // the version that can be installed
	Text     string `json:"text"`
	News     bool   `json:"news"` // the text says more than that it looks by itself
	Off      string `json:"off"`  // why it does not update itself
	Checking bool   `json:"checking"`
	Busy     bool   `json:"busy"` // the new version is on its way
}

type SettingsView struct {
	Startup       bool   `json:"startup"`
	Address       string `json:"address"`
	ServerName    string `json:"server_name"`
	ServerVersion string `json:"server_version"`
	AutoUpdate    bool   `json:"auto_update"`
	AppVersion    string `json:"app_version"`
	CanNewToken   bool   `json:"can_new_token"`
	CanCheckCert  bool   `json:"can_check_cert"`
	UpdaterOff    string `json:"updater_off"`
	CanDirect     bool   `json:"can_direct"` // this PC can reach other devices without the server in between
	Direct        bool   `json:"direct"`     // and does where that works
	DirectNote    string `json:"direct_note"`
	Payload       bool   `json:"payload"`
}

type NoticeView struct {
	Kind   string `json:"kind"` // info, warn, bad, ok
	Title  string `json:"title"`
	Text   string `json:"text"`
	Action string `json:"action"`
	Button string `json:"button"`
}

type OnceView struct {
	Text   string `json:"text"`
	Action string `json:"action"`
	Button string `json:"button"`
}

// Clean removes control characters, trims and cuts text to max runes.
func Clean(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteRune(' ')
			continue
		}
		if r == 0 || r == 0x7f || unicode.IsControl(r) || r == 0x2028 || r == 0x2029 {
			continue
		}
		b.WriteRune(r)
	}
	out := []rune(strings.TrimSpace(b.String()))
	if max > 0 && len(out) > max {
		out = append(out[:max-1], '…')
	}
	return string(out)
}

func durationShort(sec int64) string {
	if sec < 0 {
		sec = 0
	}
	d := sec / 86400
	h := sec % 86400 / 3600
	m := sec % 3600 / 60
	switch {
	case d > 0 && h > 0:
		return fmt.Sprintf("%d d %d h", d, h)
	case d > 0:
		return fmt.Sprintf("%d d", d)
	case h > 0 && m > 0:
		return fmt.Sprintf("%d h %d min", h, m)
	case h > 0:
		return fmt.Sprintf("%d h", h)
	case m > 0:
		return fmt.Sprintf("%d min", m)
	}
	return "just now"
}

func bytesText(n uint64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%d kB", n>>10)
	}
	return fmt.Sprintf("%d B", n)
}

func buildNotices(in Input, now int64) []NoticeView {
	var out []NoticeView
	add := func(kind, title, text, action, button string) {
		out = append(out, NoticeView{Kind: kind, Title: Clean(title, maxTitle), Text: Clean(text, maxText),
			Action: action, Button: button})
	}
	if !(in.HasToken || in.Device) || strings.TrimSpace(in.Settings.Address) == "" {
		if in.VPN != nil && in.VPN.Phase == "active" {
			add("info", "Not connected to "+product, "The VPN of this PC keeps working with its last settings.", "setup", "Connect to "+product)
		}
		return out
	}
	switch in.Update.Link {
	case core.Offline:
		if in.VPN != nil && in.VPN.Phase == "active" && !in.VPN.Connected {
			break // it is only reached through the VPN
		}
		text := "The VPN works, but the exit node can't be changed now. The app tries again by itself."
		if in.Update.Why != "" && in.Device {
			text = in.Update.Why
		}
		add("warn", "Exit nodes not available", text, "", "")
	case core.Refused:
		add("bad", signInAgain, signInEnded, "sign_in", "Sign in")
	case core.BadCert:
		add("bad", signInAgain, certChanged, "sign_in", "Sign in")
	}
	if in.VPN != nil && in.VPN.Phase == "active" && in.VPN.Protection != nil && in.VPN.Protection.Problem != "" {
		add("bad", "Windows refused the rules", "The app tries again every second. The reason: "+in.VPN.Protection.Problem, "", "")
	}
	if in.VPN != nil && in.VPN.Phase == "active" && in.VPN.Want && in.VPN.Protection != nil && in.VPN.Protection.Kill && in.VPN.Protection.Blocking {
		add("bad", "Internet blocked", "The VPN is down. Nothing goes out until it is back, or until you disconnect.", "", "")
	}
	if in.AppUpdate.Installing {
		add("info", "Installing the "+product+" app", "The new version starts by itself. The VPN is away for some seconds, and nothing goes past it.", "", "")
	} else if in.AppUpdate.Downloading {
		add("info", "Downloading the "+product+" app", "The new version is downloaded now and installs when this PC is idle.", "", "")
	} else if in.AppUpdate.Downloaded {
		add("info", product+" update ready", "The new version installs when this PC is idle.", "", "")
	}
	return out
}

// Signing in proves that it is the right server (core.SignIn), so nobody has to compare a certificate.
const (
	signInAgain = "Sign in again"
	signInEnded = "Your server does not accept this PC's old sign-in any more."
	certChanged = "Your server was set up again, or something else answers at its address. Signing in only works with your own server."
)

func vpnState(in Input, now int64) VPNView {
	st := in.VPN
	v := VPNView{Data: bytesText(0) + " / " + bytesText(0), Seen: seen(in)}
	is := func(state, tone, title, line string) {
		v.State, v.Tone, v.Title, v.Line = state, tone, title, line
		switch tunnel := st.There(); {
		case state == "setting_up":
		case tunnel && st.Want:
			v.Primary, v.PrimaryAction = "Disconnect", "disconnect"
		case tunnel:
			v.Primary, v.PrimaryAction = "Connect", "connect"
		}
	}
	if !st.There() {
		switch {
		case !in.HasToken || strings.TrimSpace(in.Settings.Address) == "":
			is("noserver", "idle", "Not set up", "Connect this PC to "+product+" to use the VPN.")
			v.Primary, v.PrimaryAction = "Connect to "+product, "setup"
		case in.Update.Link == core.Refused:
			is("refused", "bad", signInAgain, signInEnded)
			v.Primary, v.PrimaryAction = "Sign in", "sign_in"
		case in.Update.Link == core.BadCert:
			is("cert_changed", "bad", signInAgain, certChanged)
			v.Primary, v.PrimaryAction = "Sign in", "sign_in"
		case in.Payload:
			is("not_setup", "idle", "Not set up", "Use this app for the VPN to protect this PC, or import a WireGuard file.")
			v.Primary, v.PrimaryAction = "Use this app for the VPN", "use_vpn"
			v.Secondary, v.SecondaryAction = "Import a WireGuard file", "import_conf"
		default:
			is("not_setup", "idle", "Not set up", "This build does not include the VPN part.")
		}
		return v
	}
	v.Data = bytesText(st.Rx) + " / " + bytesText(st.Tx)
	p := st.Protection
	if p == nil {
		p = &wire.Protection{}
	}
	said := Clean(st.Message, maxText)
	if strings.HasPrefix(said, "Connected with") { // of the set-up, long ago
		said = ""
	}
	// Disconnected while the key question is open: it is off, and Connect goes on with it.
	// Server is only known once this PC has a connection of its own.
	off := st.Phase == "undecided" && !st.Want && st.Server != ""
	switch {
	case p.Problem != "":
		is("rules_refused", "bad", "Windows refused the rules", "The firewall rules could not be put in place. The app tries again every second.")
	case st.Phase != "active" && !off && st.Want:
		is("reconnecting", "warn", "Reconnecting...", cmp.Or(said, "The VPN connection dropped. Trying to bring it back."))
	case st.Phase != "active" && !off: // nobody is disconnecting: Want stays false until a first setup is through
		is("setting_up", "idle", "Setting up the VPN...", cmp.Or(said, "This can take a minute."))
	case !st.Want:
		is("off", "idle", "Not protected", "Your internet traffic goes directly, not through the VPN.")
	case st.Silent:
		is("silent", "bad", "No answer from your server", said)
		v.Secondary, v.SecondaryAction = "Disconnect and use another server", "other_server"
	case st.OnHold():
		title, line := "Connecting...", "Asking your server where your internet goes out. Nothing goes out until then."
		if st.Exit != "" {
			title, line = "Connecting to "+Clean(st.Exit, 40)+"...", "Nothing goes out until it is there."
		} else if st.Handshake == 0 {
			line = "Contacting your server. This can take a few seconds."
		}
		wrong := Clean(in.ExitSaid, maxText)
		is("connecting", "warn", title, cmp.Or(wrong, said, line))
		if wrong != "" || said != "" && st.Exit != "" {
			v.Secondary, v.SecondaryAction = "Go out through your server", "use_server"
		}
	case !st.Connected && p.Kill && p.Blocking:
		is("blocked", "bad", "Internet blocked until the VPN is back", cmp.Or(said, "The VPN dropped. Nothing goes out until it is back."))
		v.Primary, v.PrimaryAction = "Try again", "connect"
		v.Secondary, v.SecondaryAction = "Disconnect", "disconnect"
	case !st.Connected && p.DNSHeld && len(p.Servers) == 0:
		is("dns_lost", "warn", "Connecting...", "Names cannot be looked up: your server gives no DNS server.")
	case !st.Connected:
		is("connecting", "warn", "Connecting...", cmp.Or(said, "Contacting your server. This can take a few seconds."))
	default:
		tone, title, how := "ok", "Protected", "Connected"
		if since := durationShort(now - in.ConnectedSince); since == "just now" {
			how = "Connected just now"
		} else if in.ConnectedSince > 0 {
			how = "Connected for " + since
		}
		switch {
		case p.Partial:
			title, how = "Connected", how+". Only your own network uses the VPN; websites see your normal address."
		case !p.DNS:
			tone, title = "warn", "Connected, but names are not protected"
			how += ". Others can see which sites you look up. Turn on DNS leak protection, under Protection."
		}
		switch {
		case in.CheckingLeaks:
			is("checking_leaks", tone, title, "Connected. Checking for leaks...")
		case p.DNS && len(p.Servers) == 0:
			is("dns_lost", "warn", "DNS server missing", "Your server gives no DNS server, so names cannot be looked up while the VPN is on.")
		case in.AppUpdate.Installing:
			is("app_update_installing", tone, title, "Connected. Installing an update of "+product+"; the VPN is away for some seconds, and nothing goes past it.")
		default:
			is("connected", tone, title, how)
		}
	}
	return v
}

// seen is the address that websites see, as far as this PC knows it. Nobody is asked.
func seen(in Input) string {
	st := in.VPN
	switch {
	case !st.There() || !st.Want || st.Protection != nil && st.Protection.Partial:
		return "Your normal address"
	case !st.Connected || in.Status == nil && st.Exit == "":
		return "Not known yet"
	}
	exit := st.Exit
	if exit == "" {
		exit = in.Status.Me.Exit
	}
	if exit != "" {
		return cmp.Or(in.Addresses[exit], "The address of "+Clean(exit, 80))
	}
	host, _, _ := net.SplitHostPort(st.Server)
	if ip, err := netip.ParseAddr(host); err == nil && ip.IsGlobalUnicast() && !ip.IsPrivate() {
		return ip.String()
	}
	return "Your server's address"
}

// KillWords name the kill switch by what it does here. When all traffic goes through the VPN nothing goes past it
// anyway, so what is left to close is the network at home.
func KillWords(p *wire.Protection) (name, note string) {
	if p != nil && p.Partial {
		return "Block the internet when the VPN drops", "Only some networks go through your VPN. When it drops, everything is blocked until it is back."
	}
	return "Close the home network too", "While the VPN is on, printers and other devices at home are out of reach. " +
		"Turn this on when you are not at home: a strange Wi-Fi can offer programs a way around the VPN."
}

func buildProtection(in Input) ProtView {
	st := in.VPN
	pr, closed := &wire.Protection{}, true // closed: nothing goes past the VPN, also when it drops
	if st.There() && st.Protection != nil {
		pr, closed = st.Protection, !st.Protection.Partial
	} else {
		st = &wire.Status{}
	}
	p := ProtView{HasService: st.Protection != nil, DNSOn: pr.DNS, KillOn: pr.Kill, CanChange: st.Phase == "active",
		DNSNote: "This PC looks up names only at your server. While the VPN is down no name can be looked up; Disconnect gives the normal DNS back.",
		Always:  "The internet is always closed when the VPN drops, until it is back or you disconnect.",
		Short:   "Nothing goes past the VPN"}
	p.KillName, p.KillNote = KillWords(pr)
	if st.Exit != "" {
		p.DNSNote = "This PC looks up names only through the exit node, never at your server. While the exit node is down no name can be looked up; Disconnect gives the normal DNS back."
	}
	if !closed {
		p.Always, p.Short = "", "Only your own network"
	}
	switch {
	case !p.HasService:
		p.Short = "Off"
	case !pr.DNS:
		p.Short = "DNS leak protection is off"
	}
	return p
}

func buildNames(in Input) (v NamesView) {
	st := in.VPN
	if !st.There() || in.Update.Link != core.Live || in.Status == nil || in.Status.Me.Names == nil {
		return v
	}
	for _, n := range in.Status.Me.Names {
		if n.Name == "" && wire.GoodNames(map[string]string{"x.internal": n.Address}, "internal") == nil || // only an address yet
			wire.GoodNames(map[string]string{n.Name: n.Address}, cmp.Or(in.Status.Me.Ending, "internal")) == nil {
			v.List = append(v.List, NameView{Name: n.Name, Address: n.Address, Device: Clean(n.Device, 60)})
		}
	}
	switch n := len(v.List); {
	case n == 0:
		v.Short = "None yet"
		v.Note = "Sign in with your name on another PC or phone, and it is here."
	case v.List[0].Name == "":
		v.Short = fmt.Sprintf("%d, by address", n)
	case n == 1:
		v.Short = v.List[0].Name
	default:
		v.Short = fmt.Sprintf("%d, by name", n)
	}
	switch {
	case len(v.List) == 0:
	case v.List[0].Name == "":
		v.Note = "They have no names yet. The server's owner chooses what names end in on its web page, under Settings."
	default:
		v.Note = "Use the name wherever an address is asked for, like in Remote Desktop. A device answers while it is on and connected, and only what it allows itself."
	}
	if st.NamesProblem != "" {
		v.Note = Clean("The names do not work on this PC now, use the address: "+st.NamesProblem+". Another program may keep others from changing Windows' list.", maxText)
	}
	return v
}

// buildLAN never says shared unless the way there is open now.
func buildLAN(in Input) (v LANView) {
	st := in.VPN
	if !st.There() {
		return v
	}
	var said *core.LAN
	if in.Update.Link == core.Live && in.Status != nil {
		said = in.Status.Me.LAN
	}
	is := func(network, state, note string) LANView {
		v.Short = Clean(cmp.Or(network, "None found"), 40)
		if network != "" || state != "not shared" {
			v.Short += ", " + state
		}
		v.Note = Clean(cmp.Or(in.ShareSaid, note), maxText)
		return v
	}
	s := st.Share
	if v.On = s != nil; !v.On {
		if no := wire.Shareable(st.LAN); no != nil {
			return is(st.LAN, "not shared", no.Error())
		} else if !st.Connected || in.Update.Link != core.Live {
			return is(st.LAN, "not shared", "This PC has to be connected to your server before it can share.")
		} else if said == nil {
			return is(st.LAN, "not shared", "Your server is older than this. Update it first, on its web page.")
		}
		v.CanChange = st.Phase == "active"
		return is(st.LAN, "not shared", "Nobody reaches "+st.LAN+" through this PC.")
	}
	v.CanChange = true
	switch {
	case s.Away:
		return is(st.LAN, "not shared here", "You share "+s.Net+". This PC is not on that network now, so nobody reaches it. Sharing goes on by itself when you are back.")
	case !st.Want:
		return is(s.Net, "paused", "Sharing goes on when the VPN is connected.")
	case said != nil && said.Net == s.Net && said.State == "asked":
		v.Ask = true
		return is(s.Net, "waiting for the admin", "Whoever runs the server has to allow it on its web page. Until then nobody gets in.")
	case said != nil && said.Net == s.Net && said.State == "refused":
		v.Ask = true
		return is(s.Net, "not allowed", "Whoever runs the server did not allow it. They can change that on its web page, under Devices.")
	case s.Active:
		return is(s.Net, "shared", "Your other devices reach what is on "+s.Net+" now. This PC has to stay on.")
	}
	return is(s.Net, "connecting", "The way from your server to this network is not open yet. The app tries again by itself.")
}

func buildLeaks(in Input, now int64) LeaksView {
	v := LeaksView{Checking: in.CheckingLeaks, Checked: in.Leaks.Checked, At: in.Leaks.At}
	if !in.Leaks.Checked {
		v.Title = "Not checked yet"
		v.Line = "Check for leaks tries to get past the VPN: over another network card, with other DNS servers and with IPv6."
		v.Tone = "idle"
		return v
	}
	v.Line = Clean(in.Leaks.Line, maxText)
	v.DNS = Clean(in.Leaks.DNS, 100)
	v.IPv6Blocked = in.Leaks.IPv6Blocked
	v.DNSBlocked = in.Leaks.DNSBlocked
	v.NameRules = in.Leaks.NameRules
	if v.DNS == "" {
		v.DNS = "No DNS server known"
	}
	switch {
	case in.Leaks.IPv6Blocked:
		v.IPv6 = "Blocked"
		v.IPv6Sub = "Around the VPN"
	case in.Leaks.IPv6Unknown:
		v.IPv6 = "Could not check"
		v.IPv6Sub = "IPv6 outside the VPN"
	default:
		v.IPv6 = "Not blocked"
		v.IPv6Sub = "May go around the VPN"
	}
	low := strings.ToLower(v.Line)
	switch {
	case strings.Contains(low, "leak:"), strings.Contains(low, "leaks are possible"):
		v.Title, v.Tone = "Leak found", "bad"
	case strings.Contains(low, "no leak found"), strings.HasPrefix(low, "no leak"):
		v.Title, v.Tone = "No leak found", "ok"
	case strings.HasPrefix(low, "only your own network"):
		v.Title, v.Tone = "Checked", "ok"
	default:
		v.Title, v.Tone = "Check result", "warn"
	}
	return v
}

const serverSees = " and the company you rent it from can see which sites you visit"

func buildExits(in Input) ExitListView {
	out := ExitListView{Current: "Not known yet"}
	if in.Status == nil {
		out.Why = "The list comes from your server. Connect first."
		return out
	}
	s := in.Status
	partial := in.VPN != nil && in.VPN.Protection != nil && in.VPN.Protection.Partial
	for _, name := range append([]string{""}, s.Me.Choices[:min(len(s.Me.Choices), 50)]...) {
		o := ExitView{Name: Clean(name, 80), Label: Clean(name, 80), Current: name == s.Me.Exit}
		switch {
		case name == "" && partial:
			o.Label, o.Meta = "No exit node", "Only your own network uses the VPN"
		case name == "":
			o.Label, o.Meta = "Your server", "It"+serverSees
		case slices.Contains(s.Me.Direct, name):
			o.Meta = "Straight from this PC, not through your server. The provider sees your home address and the sites you visit"
		default:
			o.Meta = "Through your server. It" + serverSees
		}
		if o.Current {
			out.Current = o.Label
		}
		out.Options = append(out.Options, o)
	}
	if s.Me.Exit != "" {
		out.Current = Clean(s.Me.Exit, 80)
	}
	if out.Why = Clean(in.ExitWhy, maxText); in.Update.Link != core.Live {
		out.Why = "Connect to choose another exit node."
		if in.VPN != nil && in.VPN.Want {
			out.Why = "Your server does not answer now, so this can't be changed."
		}
	}
	out.CanSet = out.Why == ""
	return out
}

func buildApp(in Input) AppView {
	a := in.AppUpdate
	v := AppView{Version: core.Version, Newer: Clean(a.NewerVersion, 40), Off: Clean(in.UpdaterOff, maxText),
		Checking: a.Checking, Busy: a.Downloading || a.Downloaded || a.Installing}
	switch {
	case v.Off != "":
		v.Text = "No self-update: " + v.Off
	case a.Checking:
		v.Text = "Checking for a new version..."
	case a.Installing:
		v.Text = "Installing the new version. The app starts again by itself."
	case a.Downloading:
		v.Text = "Downloading version " + v.Newer + "..."
	case a.Said != "":
		v.Text = Clean(a.Said, maxText)
	case a.Downloaded:
		v.Text = "The new version installs when this PC is idle."
	case v.Newer != "" && a.Waits:
		v.Text = "Version " + v.Newer + " is available. It installs by itself within a day, or now if you press Install."
	case v.Newer != "":
		v.Text = "Version " + v.Newer + " is available."
	default:
		v.Text = "New versions are looked for every hour."
		return v
	}
	v.News = v.Off == ""
	return v
}

func buildSettings(in Input) SettingsView {
	v := SettingsView{
		Startup:    in.StartupEnabled,
		Address:    Clean(in.Settings.Address, 200),
		AutoUpdate: !in.Settings.NoAutoUpdate,
		AppVersion: core.Version,
		Payload:    in.Payload,
	}
	if in.Status != nil {
		v.ServerName = Clean(in.Status.ServerName, maxTitle)
		v.ServerVersion = Clean(in.Status.Version, 60)
	}
	if in.Update.Link == core.Refused {
		v.CanNewToken = true
	}
	if in.Update.Link == core.BadCert {
		v.CanCheckCert = true
	}
	v.UpdaterOff = Clean(in.UpdaterOff, maxText)
	if st := in.VPN; st.There() && st.Reaches {
		said := in.Status != nil && in.Status.Me.PeerToPeerSaid != nil && *in.Status.Me.PeerToPeerSaid
		v.CanDirect, v.Direct = true, !st.DirectOff && (!said || in.Status.Me.PeerToPeer)
		v.DirectNote = "That is faster. Where it does not work, and when this is off, your server passes it on. It is encrypted both ways."
	}
	return v
}

// BuildView turns all app state into the one JSON view the page draws. It never takes a token,
// key or VPN configuration and cleans every server string.
func BuildView(in Input) View {
	now := in.Now
	if now == 0 {
		now = time.Now().Unix()
	}
	v := View{
		Version: core.Version,
		Name:    product,
		PC:      Clean(in.PCName, maxTitle),
		Ask:     in.Ask,
		Box:     in.Box,
		State:   "off",
	}
	if v.PC == "" {
		v.PC = "This PC"
	}
	if in.Status != nil {
		if n := Clean(in.Status.ServerName, maxTitle); n != "" {
			v.Server.Name = n
		}
		v.Server.Version = Clean(in.Status.Version, 60)
	}
	v.Server.Address = Clean(in.Settings.Address, 200)
	v.Server.Reachable = in.Update.Link == core.Live
	v.Server.Tone = "idle"
	v.Server.Label = "Not connected"
	if in.Update.Link == core.Live {
		v.Server.Tone = "ok"
		v.Server.Label = "Connected"
		if in.Status != nil && strings.EqualFold(in.Status.Health.State, "down") {
			v.Server.Tone = "bad"
			v.Server.Label = "Server health is down"
		} else if in.Status != nil && len(in.Status.Missing) > 0 {
			v.Server.Tone = "warn"
			v.Server.Label = "Some parts could not be read"
		}
	}
	v.VPN = vpnState(in, now)
	v.State = v.VPN.State
	v.Prot = buildProtection(in)
	v.LAN = buildLAN(in)
	v.Names = buildNames(in)
	v.Leaks = buildLeaks(in, now)
	v.Exits = buildExits(in)
	v.App = buildApp(in)
	v.Setting = buildSettings(in)
	v.Notices = buildNotices(in, now)
	v.Once = onceAction(in)
	// A PC with nothing set up yet has only the page that connects it.
	if there := in.VPN.There(); in.Login.Open || in.Seen && !there && (!in.HasToken || in.Settings.Address == "") {
		l := in.Login
		v.Login = &LoginView{Who: l.Who, Server: Clean(l.Server, 200), Name: Clean(l.Name, 100), Busy: l.Busy, Problem: Clean(l.Problem, 500), Note: Clean(l.Note, maxText), Back: l.Who || l.Open && there}
	}
	return v
}

func onceAction(in Input) *OnceView {
	// Not set up yet is the status card's own button.
	if !in.Payload || in.VPN == nil || in.VPN.Phase == "" || in.VPN.Phase == "idle" {
		return nil
	}
	if in.VPN.Phase == "active" && in.VPN.Old != "" && in.WireGuard {
		return &OnceView{Text: "The app replaced the old WireGuard tunnel on this PC.",
			Action: "remove_wireguard", Button: "Remove WireGuard"}
	}
	return nil
}

package window

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"wintray/brand"
	"wintray/internal/core"
	"wintray/internal/vpn/wire"
	"wintray/internal/winupd"
)

// Limits keep one view small and keep hostile server text from crowding the page.
const (
	maxText   = 300
	maxTitle  = 160
	maxList   = 100
	maxRecent = 10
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
	Downloading  bool
	Downloaded   bool
	Installing   bool
	Checking     bool
	Said         string // what the last check by hand found
}

// RecentInput is one saved recent alert row.
type RecentInput struct {
	Title string
	Path  string
	At    int64
}

// Input is everything the window is allowed to know. There is no token, key or VPN configuration.
type Input struct {
	Settings        core.Settings
	PCName          string // os.Hostname; never the server or VPN device name
	Update          core.Update
	Status          *core.Status
	VPN             *wire.Status
	VPNInstalled    bool
	WireGuard       bool // the WireGuard program is still on this PC
	Payload         bool // this build carries the VPN parts
	HasToken        bool
	ConnectedSince  int64 // unix seconds the VPN has been connected, 0 when not known
	Leaks           LeakInfo
	CheckingLeaks   bool
	CheckingUpdates bool // "Check now" for Windows updates is running
	Updates         winupd.Record
	HaveUpdates     bool
	Progress        *winupd.Progress
	AppUpdate       AppUpdate
	StartupEnabled  bool
	Recent          []RecentInput
	Now             int64
	ExitWhy         string // core.ExitWhy, the same words as the menu's
	UpdaterOff      string // why the app does not update itself, "" when it does
	PowerAt         int64  // a restart or shutdown the server asked for, still to come
	ServerLine      string // plain line when OpsDesk itself cannot be used
	ServerButton    string // the line's button: "Try again" or "Sign in"
	Embedded        bool   // shown beside the full app's own menu
	Section         string // "vpn" or "pc" when embedded
}

// product is the brand's name; no other place spells it.
var product = brand.This.Name

type View struct {
	Name         string       `json:"name"`
	Version      string       `json:"version"`
	PC           string       `json:"pc"`
	Section      string       `json:"section,omitempty"`
	State        string       `json:"state"`
	Server       ServerView   `json:"server"`
	VPN          VPNView      `json:"vpn"`
	Prot         ProtView     `json:"protection"`
	Leaks        LeaksView    `json:"leaks"`
	Exits        ExitListView `json:"exits"`
	Devices      []DeviceView `json:"devices"`
	Alerts       []AlertView  `json:"alerts"`
	Recent       []RecentRow  `json:"recent"`
	Updates      UpdatesView  `json:"updates"`
	Setting      SettingsView `json:"settings"`
	Notices      []NoticeView `json:"notices"`
	Once         *OnceView    `json:"once"`
	ServerLine   string       `json:"server_line,omitempty"`
	ServerButton string       `json:"server_button,omitempty"`
	Embedded     bool         `json:"embedded,omitempty"`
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
	Dot             string `json:"dot"`
	Title           string `json:"title"`
	Line            string `json:"line"`
	LongTitle       bool   `json:"long_title"`
	Primary         string `json:"primary"`
	PrimaryAction   string `json:"primary_action"`
	Secondary       string `json:"secondary"`
	SecondaryAction string `json:"secondary_action"`
	Internet        string `json:"internet"`
	InternetSub     string `json:"internet_sub"`
	Exit            string `json:"exit"`
	ExitSub         string `json:"exit_sub"`
	Data            string `json:"data"`
	DataSub         string `json:"data_sub"`
	ConnectedAt     int64  `json:"connected_at"`
	CanConnect      bool   `json:"can_connect"`
	CanDisconnect   bool   `json:"can_disconnect"`
	Changing        bool   `json:"changing"`
}

type ProtView struct {
	HasService bool   `json:"has_service"`
	DNSOn      bool   `json:"dns_on"`
	DNSHeld    bool   `json:"dns_held"`
	DNSLabel   string `json:"dns_label"`
	DNSNote    string `json:"dns_note"`
	KillOn     bool   `json:"kill_on"`
	KillHeld   bool   `json:"kill_held"`
	KillLabel  string `json:"kill_label"`
	KillNote   string `json:"kill_note"`
	Problem    string `json:"problem"`
	Blocking   bool   `json:"blocking"`
	NamesDown  bool   `json:"names_down"`
	NamesNote  string `json:"names_note"`
	Summary    string `json:"summary"`
	CanChange  bool   `json:"can_change"`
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

type DeviceView struct {
	Name      string `json:"name"`
	Path      string `json:"path"`
	Online    bool   `json:"online"`
	State     string `json:"state"`
	Tone      string `json:"tone"`
	ThisPC    bool   `json:"this_pc"`
	Alert     string `json:"alert"`
	AlertTone string `json:"alert_tone"`
}

type AlertView struct {
	Title     string `json:"title"`
	Subject   string `json:"subject"`
	Sev       string `json:"severity"`
	Path      string `json:"path"`
	Since     int64  `json:"since"`
	SinceText string `json:"since_text"`
}

type RecentRow struct {
	Title string `json:"title"`
	Path  string `json:"path"`
	At    int64  `json:"at"`
	Time  string `json:"time"`
	Count int    `json:"count"` // how often it came; At is the latest
}

type UpdatesView struct {
	Available   bool          `json:"available"`
	Checked     int64         `json:"checked"`
	CheckedText string        `json:"checked_text"`
	OK          bool          `json:"ok"`
	Error       string        `json:"error"`
	System      string        `json:"system"`
	Restart     bool          `json:"restart"`
	ActiveHours string        `json:"active_hours"`
	Waiting     []UpdateView  `json:"waiting"`
	CanInstall  bool          `json:"can_install"`
	Progress    *ProgressView `json:"progress"`
	App         AppView       `json:"app"`
}

// AppView is this app's own version on the Updates page.
type AppView struct {
	Version  string `json:"version"`
	Newer    string `json:"newer"` // the version that can be installed
	Text     string `json:"text"`
	Off      string `json:"off"` // why it does not update itself
	Checking bool   `json:"checking"`
	Busy     bool   `json:"busy"` // the new version is on its way
}

type UpdateView struct {
	ID         string `json:"id"`
	Title      string `json:"title"`
	KB         string `json:"kb"`
	Kind       string `json:"kind"`
	KindWord   string `json:"kind_word"`
	Size       int64  `json:"size"`
	SizeText   string `json:"size_text"`
	Restart    bool   `json:"restart"`
	Downloaded bool   `json:"downloaded"`
	Since      int64  `json:"since"`
	SinceText  string `json:"since_text"`
	DefaultOn  bool   `json:"default_on"`
}

type ProgressView struct {
	State string `json:"state"`
	Text  string `json:"text"`
	Done  int    `json:"done"`
	Total int    `json:"total"`
	Error string `json:"error"`
}

type SettingsView struct {
	Startup       bool   `json:"startup"`
	Muted         bool   `json:"muted"`
	MutedText     string `json:"muted_text"`
	MutedUntil    int64  `json:"muted_until"`
	Address       string `json:"address"`
	ServerName    string `json:"server_name"`
	ServerVersion string `json:"server_version"`
	Manage        bool   `json:"manage"`
	ManageAllowed bool   `json:"manage_allowed"`
	ManageLabel   string `json:"manage_label"`
	ManageWhy     string `json:"manage_why"`
	AutoUpdate    bool   `json:"auto_update"`
	AppVersion    string `json:"app_version"`
	ThisPCPath    string `json:"this_pc_path"`
	CanNewToken   bool   `json:"can_new_token"`
	CanCheckCert  bool   `json:"can_check_cert"`
	UpdaterOff    string `json:"updater_off"`
	Payload       bool   `json:"payload"`
	Scheme        string `json:"scheme"`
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

func cleanPath(p string) string {
	p = Clean(p, 300)
	if p == "" || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "\\\r\n") {
		return "/app"
	}
	if u, err := url.Parse(p); err != nil || u.Scheme != "" || u.Host != "" {
		return "/app"
	}
	return p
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

func sinceText(ts, now int64) string {
	if ts <= 0 {
		return "unknown"
	}
	d := now - ts
	if d < 0 {
		d = 0
	}
	return durationShort(d) + " ago"
}

func clockText(ts int64) string {
	if ts <= 0 {
		return ""
	}
	return time.Unix(ts, 0).Format("15:04")
}

func kindWord(kind string) string {
	switch kind {
	case "security":
		return "Security update"
	case "quality":
		return "Quality update"
	case "feature":
		return "Feature update"
	case "driver":
		return "Driver update"
	case "defender":
		return "Defender update"
	}
	return "Update"
}

func statusDevices(s *core.Status) []DeviceView {
	if s == nil {
		return nil
	}
	me := s.Me.Device
	out := make([]DeviceView, 0, min(len(s.Devices), maxList))
	for _, d := range s.Devices[:min(len(s.Devices), maxList)] {
		id := d.ID
		if id == "" {
			id = d.Name
		}
		path := "/app/devices"
		if id != "" {
			path = "/app/devices/" + url.PathEscape(id)
		}
		name := Clean(d.Name, maxTitle)
		if name == "" {
			name = "unknown"
		}
		state := "Offline"
		tone := "idle"
		if d.Online {
			state = "Online"
			tone = "ok"
		}
		if d.Tone == "warn" || d.Tone == "warning" {
			if d.Online {
				tone = "warn"
			}
			if d.Label != "" {
				state += " · " + Clean(d.Label, 60)
			}
		} else if d.Tone == "bad" || d.Tone == "critical" {
			tone = "bad"
			if d.Label != "" {
				state += " · " + Clean(d.Label, 60)
			}
		} else if d.Label != "" {
			state += " · " + Clean(d.Label, 60)
		}
		if strings.EqualFold(d.Label, "online") || strings.EqualFold(d.Label, "offline") {
			state, _, _ = strings.Cut(state, " · ") // the label only says it again
		}
		dv := DeviceView{Name: name, Path: cleanPath(path), Online: d.Online, State: state, Tone: tone,
			ThisPC: me != "" && (d.Name == me || (d.ID != "" && d.ID == me))}
		// An alert belongs to this row only when its page path names this device.
		for _, a := range s.Alerts {
			ap := cleanPath(a.URL)
			if strings.Contains(ap, "/devices/") && (id != "" && (strings.HasSuffix(ap, "/"+url.PathEscape(id)) ||
				strings.HasSuffix(ap, "/"+url.PathEscape(d.Name)))) {
				title := a.Title
				if title == "" {
					title = a.Subject
				}
				if title == "" {
					title = "Alert"
				}
				dv.Alert = Clean(title, maxTitle)
				dv.AlertTone = "warn"
				if strings.EqualFold(a.Severity, "critical") {
					dv.AlertTone = "bad"
				}
				break
			}
		}
		out = append(out, dv)
	}
	return out
}

func buildNotices(in Input, now int64) []NoticeView {
	var out []NoticeView
	add := func(kind, title, text, action, button string) {
		out = append(out, NoticeView{Kind: kind, Title: Clean(title, maxTitle), Text: Clean(text, maxText),
			Action: action, Button: button})
	}
	if in.CheckingUpdates {
		add("info", "Windows updates", "Searching Windows Update. This can take a few minutes.", "", "")
	}
	if !in.HasToken || strings.TrimSpace(in.Settings.Address) == "" {
		if in.VPN != nil && in.VPN.Phase == "active" {
			add("info", "Not connected to "+product, "The VPN of this PC keeps working with its last settings.", "setup", "Connect to "+product)
		}
		return out
	}
	switch in.Update.Link {
	case core.Offline:
		if in.ServerLine != "" {
			break // the line above the page says it already
		}
		add("warn", product+" server not reachable", "The VPN keeps its last settings. Check the internet connection or the server address.", "", "")
	case core.Refused:
		add("bad", "Token refused", "The saved token ended or was revoked. Enter a new token to reconnect to "+product+".", "new_token", "Enter a new token")
	case core.BadCert:
		add("bad", "Certificate changed", "The server's certificate is not trusted. Compare it with your server before you accept it.", "check_cert", "Check the certificate")
	}
	if in.Settings.MutedUntil > now && in.Settings.MutedUntil-now <= 48*3600 {
		add("info", "Notifications muted", "Alert notifications stay quiet until "+time.Unix(in.Settings.MutedUntil, 0).Format("15:04")+".", "unmute", "Unmute")
	}
	if in.VPN != nil && in.VPN.Phase == "active" && in.VPN.Protection != nil && in.VPN.Protection.Problem != "" {
		add("bad", "Windows refused the rules", "The app tries again every second. The reason: "+in.VPN.Protection.Problem, "", "")
	}
	if in.VPN != nil && in.VPN.Phase == "active" && in.VPN.Want && in.VPN.Protection != nil && in.VPN.Protection.Kill && in.VPN.Protection.Blocking {
		add("bad", "Internet blocked", "The VPN is down and the kill switch is blocking this PC until it is back.", "", "")
	}
	if in.PowerAt > now {
		add("warn", "Restart planned", product+" asked this PC to restart or shut down at "+time.Unix(in.PowerAt, 0).Format("15:04")+".", "cancel_power", "Cancel it")
	}
	if !in.Embedded && in.AppUpdate.Installing {
		add("info", "Installing the "+product+" app", "The new version starts by itself. The VPN pauses for a few seconds.", "", "")
	} else if !in.Embedded && in.AppUpdate.Downloading {
		add("info", "Downloading the "+product+" app", "The new version is downloaded now and installs when this PC is idle.", "", "")
	} else if !in.Embedded && in.AppUpdate.Downloaded {
		add("info", product+" update ready", "The new version installs when this PC is idle.", "", "")
	}
	return out
}

func vpnState(in Input, now int64) (VPNView, string) {
	v := VPNView{
		Internet: "Unknown", InternetSub: "No server status",
		Exit: "Unknown", ExitSub: "No server status",
		Data: "0 MB / 0 MB", DataSub: "Not connected",
	}
	hasStatus := in.Status != nil && in.Update.Link == core.Live
	if hasStatus {
		v.Exit = Clean(in.Status.Me.Exit, 80)
		if v.Exit == "" {
			v.Exit = "Your server"
			v.ExitSub = "Through your server"
		} else {
			v.ExitSub = "Leaves from the exit node"
		}
	}
	// No server at all. A VPN that is still there is shown as it is, so that it can be switched off.
	if (!in.HasToken || strings.TrimSpace(in.Settings.Address) == "") && (in.VPN == nil || in.VPN.Phase != "active") {
		v.State, v.Tone, v.Dot = "noserver", "idle", ""
		v.Title = "Not set up"
		v.Line = "Connect this PC to " + product + " to use the VPN."
		v.Primary, v.PrimaryAction = "Connect to "+product, "setup"
		v.Internet, v.InternetSub = "Not set up", "No "+product+" server"
		return v, "noserver"
	}
	// A token is refused or the certificate changed: show that before a tunnel state.
	if in.Update.Link == core.Refused {
		v.State, v.Tone, v.Dot = "refused", "bad", "bad"
		v.Title = "Token refused"
		v.Line = "The saved token ended or was revoked. The VPN cannot reach " + product + " until you enter a new token."
		v.Primary, v.PrimaryAction = "Enter a new token", "new_token"
		v.Internet, v.InternetSub = product+" unreachable", "Token refused"
		if in.VPN != nil && in.VPN.Phase == "active" && in.VPN.Want && in.VPN.Connected {
			v.Line = "The VPN is still connected, but " + product + " refused the token. Enter a new token."
			v.Primary, v.PrimaryAction = "Disconnect", "disconnect"
		}
		return v, "refused"
	}
	if in.Update.Link == core.BadCert {
		v.State, v.Tone, v.Dot = "cert_changed", "bad", "bad"
		v.Title = "Certificate changed"
		v.Line = "The server's certificate is not trusted. Compare it with your server before accepting it."
		v.Primary, v.PrimaryAction = "Check the certificate", "check_cert"
		v.Internet, v.InternetSub = product+" unreachable", "Certificate not trusted"
		return v, "cert_changed"
	}
	// Service absent: the app is not the VPN yet.
	if in.VPN == nil || in.VPN.Phase == "" || in.VPN.Phase == "idle" {
		v.State, v.Tone, v.Dot = "not_setup", "idle", ""
		v.Title = "Not set up"
		if in.Payload {
			v.Line = "Use this app for the VPN to protect this PC, or import a WireGuard file."
			v.Primary, v.PrimaryAction = "Use this app for the VPN", "use_vpn"
			v.Secondary, v.SecondaryAction = "Import a WireGuard file", "import_conf"
		} else {
			v.Line = "This build does not include the VPN part."
		}
		v.Internet, v.InternetSub = "Not through the VPN", "Not set up"
		return v, "not_setup"
	}
	st := in.VPN
	p := st.Protection
	if p != nil {
		v.InternetSub = "Through your server"
		if hasStatus && in.Status.Me.Exit != "" {
			v.Internet = "Through " + Clean(in.Status.Me.Exit, 80)
			v.InternetSub = "Leaves from the exit node"
		} else {
			v.Internet = "Through the VPN"
		}
	}
	v.ConnectedAt = in.ConnectedSince
	active := st.Phase == "active"
	if p != nil && p.Problem != "" {
		v.State, v.Tone, v.Dot = "rules_refused", "bad", "bad"
		v.Title = "Windows refused the rules"
		v.Line = "The firewall rules could not be put in place. The app tries again every second."
		if st.Want {
			v.Primary, v.PrimaryAction = "Disconnect", "disconnect"
		} else {
			v.Primary, v.PrimaryAction = "Connect", "connect"
		}
		v.Internet, v.InternetSub = "Not protected", "The protection rules are not in place"
		return v, "rules_refused"
	}
	// Disconnected while the key question is open: it is off, and Connect goes on with it.
	// Server is only known once this PC has a connection of its own.
	off := st.Phase == "undecided" && !st.Want && st.Server != ""
	if st.Phase != "idle" && !active && !off {
		if st.Want {
			v.State, v.Tone, v.Dot = "reconnecting", "warn", "warn"
			v.Title = "Reconnecting..."
			v.Line = "The VPN connection dropped. Trying to bring it back."
			if Clean(st.Message, maxText) != "" {
				v.Line = Clean(st.Message, maxText)
			}
			v.Primary, v.PrimaryAction = "Disconnect", "disconnect"
			v.Internet, v.InternetSub = "Reconnecting", "The VPN is being brought back"
		} else {
			// Want stays false until a first setup is through: nobody is disconnecting.
			v.State, v.Tone, v.Dot = "setting_up", "idle", ""
			v.Title = "Setting up the VPN..."
			v.Line = Clean(st.Message, maxText)
			if v.Line == "" {
				v.Line = "This can take a minute."
			}
			v.Internet, v.InternetSub = "Not protected yet", "Setting up"
		}
		v.Data = bytesText(st.Rx) + " / " + bytesText(st.Tx)
		return v, v.State
	}
	if !st.Want {
		v.State, v.Tone, v.Dot = "off", "idle", ""
		v.Title = "Not protected"
		v.Line = "Your internet traffic goes directly, not through the VPN."
		v.Primary, v.PrimaryAction = "Connect", "connect"
		v.Internet, v.InternetSub = "Not through the VPN", "Direct connection"
		if hasStatus && in.Status.Me.Exit != "" {
			v.InternetSub = "Direct connection"
		}
		v.Data = bytesText(st.Rx) + " / " + bytesText(st.Tx)
		v.DataSub = "Last VPN session"
		return v, "off"
	}
	if !st.Connected {
		if p != nil && p.Kill && p.Blocking && st.Phase == "active" && st.Want {
			v.State, v.Tone, v.Dot = "blocked", "bad", "bad"
			v.Title = "Internet blocked until the VPN is back"
			v.LongTitle = true
			v.Line = "The VPN dropped and the kill switch is blocking this PC."
			v.Primary, v.PrimaryAction = "Try again", "connect"
			v.Secondary, v.SecondaryAction = "Disconnect", "disconnect"
			v.Internet, v.InternetSub = "Blocked", "By the kill switch"
			v.Data = bytesText(st.Rx) + " / " + bytesText(st.Tx)
			return v, "blocked"
		}
		if p != nil && p.DNSHeld && len(p.Servers) == 0 {
			v.State, v.Tone, v.Dot = "dns_lost", "warn", "warn"
			v.Title = "Connecting..."
			v.Line = "Names cannot be looked up: your server gives no DNS server."
			v.Primary, v.PrimaryAction = "Disconnect", "disconnect"
			v.Internet, v.InternetSub = "Connecting", "No DNS server from your server"
			return v, "dns_lost"
		}
		v.State, v.Tone, v.Dot = "connecting", "warn", "warn"
		v.Title = "Connecting..."
		v.Line = "Contacting your server. This can take a few seconds."
		if Clean(st.Message, maxText) != "" {
			v.Line = Clean(st.Message, maxText)
		}
		v.Primary, v.PrimaryAction = "Disconnect", "disconnect"
		v.Internet, v.InternetSub = "Connecting", "Not protected yet"
		v.Data = bytesText(st.Rx) + " / " + bytesText(st.Tx)
		return v, "connecting"
	}
	// Connected.
	if in.CheckingLeaks {
		v.State, v.Tone, v.Dot = "checking_leaks", "ok", "ok"
		v.Title = "Protected"
		v.Line = "Connected. Checking for leaks..."
		v.Primary, v.PrimaryAction = "Disconnect", "disconnect"
		v.Internet, v.InternetSub = "Through the VPN", "Checking for leaks"
		v.Data = bytesText(st.Rx) + " / " + bytesText(st.Tx)
		return v, "checking_leaks"
	}
	if p != nil && p.DNS && len(p.Servers) == 0 {
		v.State, v.Tone, v.Dot = "dns_lost", "warn", "warn"
		v.Title = "DNS server missing"
		v.Line = "Your server gives no DNS server, so names cannot be looked up while the VPN is on."
		v.Primary, v.PrimaryAction = "Disconnect", "disconnect"
		v.Internet, v.InternetSub = "Through the VPN", "Names cannot be looked up"
		v.Data = bytesText(st.Rx) + " / " + bytesText(st.Tx)
		return v, "dns_lost"
	}
	if !in.Embedded && in.AppUpdate.Installing {
		v.State, v.Tone, v.Dot = "app_update_installing", "ok", "ok"
		v.Title = "Protected"
		v.Line = "Connected. Installing an update of " + product + "; the VPN pauses for a few seconds."
		v.Primary, v.PrimaryAction = "Disconnect", "disconnect"
		v.Internet, v.InternetSub = "Through the VPN", "Connected"
		v.Data = bytesText(st.Rx) + " / " + bytesText(st.Tx)
		v.DataSub = "Since connected"
		return v, "app_update_installing"
	}
	v.State, v.Tone, v.Dot = "connected", "ok", "ok"
	v.Title = "Protected"
	if in.ConnectedSince > 0 {
		v.Line = "Connected for " + durationShort(now-in.ConnectedSince)
	} else {
		v.Line = "Connected"
	}
	v.Primary, v.PrimaryAction = "Disconnect", "disconnect"
	v.Internet, v.InternetSub = "Through the VPN", "Through your server"
	if hasStatus && in.Status.Me.Exit != "" {
		v.Internet = "Through " + Clean(in.Status.Me.Exit, 80)
		v.InternetSub = "Leaves from the exit node"
	}
	v.Data = bytesText(st.Rx) + " / " + bytesText(st.Tx)
	v.DataSub = "Since connected"
	v.ConnectedAt = in.ConnectedSince
	v.CanDisconnect = true
	return v, "connected"
}

func buildProtection(in Input) ProtView {
	p := ProtView{}
	if in.VPN == nil || in.VPN.Phase == "" || in.VPN.Phase == "idle" || in.VPN.Protection == nil {
		p.DNSNote = Clean("This PC looks up names only at your server.", maxText)
		p.KillNote = Clean("Block the internet when the VPN drops. Printers and other devices at home may then be out of reach.", maxText)
		p.DNSLabel = "Off"
		p.KillLabel = "Off"
		p.Summary = "DNS leak protection off · Kill switch off"
		return p
	}
	st := in.VPN
	pr := st.Protection
	p.HasService = true
	p.DNSOn, p.DNSHeld = pr.DNS, pr.DNSHeld
	p.KillOn, p.KillHeld = pr.Kill, pr.KillHeld
	p.Problem = Clean(pr.Problem, maxText)
	p.Blocking = pr.Blocking
	p.NamesDown = st.Want && !st.Connected && pr.DNSHeld
	p.DNSNote = Clean("This PC looks up names only at your server. While the VPN is down no name can be looked up; Disconnect gives the normal DNS back.", maxText)
	p.KillNote = Clean("Block the internet when the VPN drops. Printers and other devices at home may then be out of reach.", maxText)
	p.NamesNote = Clean("The VPN is down, so names cannot be looked up. Disconnect to use the normal DNS.", maxText)
	word := func(on, held bool) string {
		if on && held {
			return "On"
		}
		if !on {
			return "Off"
		}
		if pr.Problem != "" {
			return "Not in place"
		}
		if !st.Want || st.Phase == "idle" {
			return "Starts on connect"
		}
		return "Not in place yet"
	}
	p.DNSLabel = word(pr.DNS, pr.DNSHeld)
	p.KillLabel = word(pr.Kill, pr.KillHeld)
	leakWord := "off"
	if pr.DNS {
		leakWord = "on"
	}
	killWord := "off"
	if pr.Kill {
		killWord = "on"
	}
	p.Summary = "DNS leak protection " + leakWord + " · Kill switch " + killWord
	p.CanChange = st.Phase == "active"
	return p
}

func buildLeaks(in Input, now int64) LeaksView {
	v := LeaksView{Checking: in.CheckingLeaks, Checked: in.Leaks.Checked, At: in.Leaks.At}
	if !in.Leaks.Checked {
		v.Title = "Not checked yet"
		v.Line = "Check for leaks tries whether other DNS servers and IPv6 are blocked."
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
	case strings.Contains(low, "no leak found"), strings.Contains(low, "no leak,"):
		v.Title, v.Tone = "No leak found", "ok"
	default:
		v.Title, v.Tone = "Check result", "warn"
	}
	return v
}

func buildExits(in Input) ExitListView {
	out := ExitListView{CanSet: false}
	if in.Status == nil || in.Update.Link != core.Live {
		out.Why = "Not connected"
		return out
	}
	s := in.Status
	choices := append([]string{""}, s.Me.Choices[:min(len(s.Me.Choices), 50)]...)
	for _, name := range choices {
		label := Clean(name, 80)
		if label == "" {
			label = "None"
		}
		meta := "Through your server"
		if name != "" {
			meta = ""
		}
		out.Options = append(out.Options, ExitView{Name: Clean(name, 80), Label: label, Meta: meta,
			Current: name == s.Me.Exit})
	}
	out.Current = Clean(s.Me.Exit, 80)
	out.Why = Clean(in.ExitWhy, maxText)
	out.CanSet = out.Why == ""
	return out
}

func buildAlerts(in Input, now int64) ([]AlertView, []RecentRow) {
	var alerts []AlertView
	if in.Status != nil {
		for _, a := range in.Status.Alerts[:min(len(in.Status.Alerts), maxList)] {
			title := Clean(a.Title, maxTitle)
			if title == "" {
				title = Clean(a.Subject, maxTitle)
			}
			if title == "" {
				title = "Alert"
			}
			sub := Clean(a.Subject, maxText)
			if sub == title {
				sub = ""
			}
			path := cleanPath(a.URL)
			alerts = append(alerts, AlertView{Title: title, Subject: sub, Sev: Clean(a.Severity, 20),
				Path: path, Since: a.Since, SinceText: sinceText(a.Since, now)})
		}
	}
	rows := make([]RecentRow, 0, min(len(in.Recent), maxRecent))
	for _, r := range in.Recent[:min(len(in.Recent), maxRecent)] {
		title := Clean(r.Title, maxTitle)
		if title == "" {
			title = "Alert"
		}
		path := cleanPath(r.Path)
		if i := slices.IndexFunc(rows, func(o RecentRow) bool { return o.Title == title && o.Path == path }); i >= 0 {
			rows[i].Count++
			continue
		}
		rows = append(rows, RecentRow{Title: title, Path: path, At: r.At, Time: clockText(r.At), Count: 1})
	}
	return alerts, rows
}

func buildUpdates(in Input, now int64) UpdatesView {
	v := UpdatesView{Available: in.HaveUpdates, Checked: in.Updates.Checked, OK: in.Updates.OK,
		Error: Clean(in.Updates.Error, maxText), Restart: in.Updates.Restart,
		CanInstall: in.VPNInstalled}
	a := in.AppUpdate
	v.App = AppView{Version: core.Version, Newer: Clean(a.NewerVersion, 40), Off: Clean(in.UpdaterOff, maxText),
		Checking: a.Checking, Busy: a.Downloading || a.Downloaded || a.Installing}
	switch {
	case v.App.Off != "":
		v.App.Text = "No self-update: " + v.App.Off
	case a.Checking:
		v.App.Text = "Checking for a new version..."
	case a.Installing:
		v.App.Text = "Installing the new version. The app starts again by itself."
	case a.Downloading:
		v.App.Text = "Downloading version " + v.App.Newer + "..."
	case a.Said != "":
		v.App.Text = Clean(a.Said, maxText)
	case a.Downloaded:
		v.App.Text = "The new version installs when this PC is idle."
	case v.App.Newer != "":
		v.App.Text = "Version " + v.App.Newer + " is available."
	default:
		v.App.Text = "New versions are looked for once a day."
	}
	v.CheckedText = sinceText(in.Updates.Checked, now)
	if v.Checked == 0 {
		v.CheckedText = "Not checked yet"
	}
	if in.HaveUpdates {
		ed := Clean(in.Updates.Edition, 100)
		build := Clean(in.Updates.Build, 60)
		switch {
		case ed != "" && build != "":
			v.System = ed + " (build " + build + ")"
		case ed != "":
			v.System = ed
		case build != "":
			v.System = "Windows build " + build
		default:
			v.System = "Windows version unknown"
		}
		if h := in.Updates.ActiveHours; len(h) == 2 {
			v.ActiveHours = fmt.Sprintf("%d:00 to %d:00", h[0], h[1])
		}
		for _, w := range in.Updates.Waiting[:min(len(in.Updates.Waiting), maxList)] {
			title := Clean(w.Title, maxTitle)
			kb := Clean(w.KB, 40)
			if title == "" {
				title = kb
			}
			if title == "" {
				title = "Windows update"
			}
			kind := Clean(w.Kind, 20)
			if kind == "" {
				kind = "other"
			}
			sizeText := "unknown size"
			if w.Size > 0 {
				sizeText = bytesText(uint64(w.Size))
			}
			uw := UpdateView{ID: Clean(w.ID, winupd.TextMax), Title: title, KB: kb, Kind: kind,
				KindWord: kindWord(kind), Size: max(0, w.Size), SizeText: sizeText, Restart: w.Restart,
				Downloaded: w.Downloaded, Since: w.Since, SinceText: sinceText(w.Since, now),
				DefaultOn: kind != "driver" && kind != "feature"}
			if uw.ID == "" {
				uw.ID = "kb:" + kb + ":" + title
			}
			v.Waiting = append(v.Waiting, uw)
		}
	}
	if pr := in.Progress; pr != nil {
		pv := ProgressView{State: Clean(pr.State, 20), Done: pr.Done, Total: pr.Total, Error: Clean(pr.Error, maxText)}
		warn := Clean(pr.Warning, maxText)
		switch pr.State {
		case "searching":
			pv.Text = "Searching Windows Update..."
		case "downloading":
			pv.Text = fmt.Sprintf("Downloading %d of %d Windows updates...", max(1, pr.Done), max(1, pr.Total))
		case "installing":
			pv.Text = fmt.Sprintf("Installing %d of %d Windows updates...", max(1, pr.Done), max(1, pr.Total))
		case "done":
			n := pr.Total
			if n == 0 {
				n = pr.Done
			}
			pv.Text = fmt.Sprintf("Installed %d Windows update%s", n, pluralS(n))
			if pr.Reboot {
				pv.Text += ". Restart to finish"
			}
			pv.Text += "."
			if warn != "" {
				pv.Text += " " + warn
			}
		case "failed":
			if pv.Error != "" {
				pv.Text = pv.Error
			} else {
				pv.Text = "The Windows update failed."
			}
		}
		if pv.State != "" && pv.State != "idle" {
			v.Progress = &pv
		}
	}
	return v
}

func pluralS(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func buildSettings(in Input, now int64) SettingsView {
	v := SettingsView{
		Startup:    in.StartupEnabled,
		Muted:      in.Settings.MutedUntil > now && in.Settings.MutedUntil-now <= 48*3600,
		MutedUntil: in.Settings.MutedUntil,
		Address:    Clean(in.Settings.Address, 200),
		Manage:     in.Settings.Manage,
		AutoUpdate: !in.Settings.NoAutoUpdate,
		AppVersion: core.Version,
		Payload:    in.Payload,
		Scheme:     NormalizeScheme(in.Settings.Scheme),
	}
	if v.Muted {
		v.MutedText = "Muted until " + time.Unix(in.Settings.MutedUntil, 0).Format("15:04")
	}
	if in.Status != nil {
		v.ServerName = Clean(in.Status.ServerName, maxTitle)
		v.ServerVersion = Clean(in.Status.Version, 60)
		v.ThisPCPath = "/app"
		if in.Status.Me.Device != "" {
			if p := devicePathFor(in.Status, in.Status.Me.Device); p != "" {
				v.ThisPCPath = cleanPath(p)
			}
		}
	}
	if in.Update.Link == core.Refused {
		v.CanNewToken = true
	}
	if in.Update.Link == core.BadCert {
		v.CanCheckCert = true
	}
	v.ManageAllowed = true
	switch {
	case in.Status == nil || in.Update.Link != core.Live:
		v.ManageAllowed = false
		v.ManageWhy = "not connected"
	case in.Status.Me.Scope != "manage":
		v.ManageAllowed = false
		v.ManageWhy = `needs a "manage" token`
	}
	if !v.ManageAllowed && v.ThisPCPath == "" {
		v.ThisPCPath = "/app"
	}
	v.UpdaterOff = Clean(in.UpdaterOff, maxText)
	return v
}

func devicePathFor(s *core.Status, name string) string {
	for _, d := range s.Devices {
		if d.Name == name {
			id := d.ID
			if id == "" {
				id = d.Name
			}
			return "/app/devices/" + url.PathEscape(id)
		}
	}
	if name == "" {
		return ""
	}
	return "/app/devices/" + url.PathEscape(name)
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
		} else if in.Status != nil && (len(in.Status.Alerts) > 0 || len(in.Status.Missing) > 0) {
			v.Server.Tone = "warn"
			if len(in.Status.Alerts) > 0 {
				v.Server.Label = fmt.Sprintf("%d open alert%s", len(in.Status.Alerts), pluralS(len(in.Status.Alerts)))
			} else {
				v.Server.Label = "Some parts could not be read"
			}
		}
	}
	v.VPN, v.State = vpnState(in, now)
	v.Prot = buildProtection(in)
	v.Leaks = buildLeaks(in, now)
	v.Exits = buildExits(in)
	v.Devices = statusDevices(in.Status)
	v.Alerts, v.Recent = buildAlerts(in, now)
	v.Updates = buildUpdates(in, now)
	v.Setting = buildSettings(in, now)
	v.Notices = buildNotices(in, now)
	v.Once = onceAction(in)
	v.ServerLine = Clean(in.ServerLine, maxText)
	v.ServerButton = Clean(in.ServerButton, 20)
	v.Embedded = in.Embedded
	v.Section = Clean(in.Section, 10)
	if v.Section != "vpn" && v.Section != "pc" {
		v.Section = ""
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

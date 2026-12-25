package ui

import (
	"encoding/binary"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"

	"wintray/brand"
	"wintray/internal/core"
	"wintray/internal/desk/bridge"
)

const maxMenuRunes = 80

// paneInsets is what the full app's page keeps free around the VPN page, in CSS px, for a page of
// this width: frontend/desktop shell.css, depth.css (the side menu's margin) and phone-frame.css.
func paneInsets(width float64) (side, top, foot float64) {
	switch {
	case width <= 600: // the phone frame: a tools row above, the bar below
		return 0, 52, 64
	case width <= 900: // icons only
		return 12 + 58, 50, 24
	}
	return 12 + 204, 50, 24
}

// stripControl removes NUL and every other control character.
func stripControl(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == 0 || unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// MenuText makes text safe for a Win32 menu item: no control characters or NUL,
// cut at about 80 characters, and "&" doubled so it is shown literally.
func MenuText(s string) string {
	clean := []rune(stripControl(s))
	if len(clean) > maxMenuRunes {
		clean = append(clean[:maxMenuRunes-1], '…')
	}
	return strings.ReplaceAll(string(clean), "&", "&&")
}

// CopyUTF16 copies text into a fixed UTF-16 array: always NUL-terminated, the
// rest cleared, and a surrogate pair never cut in half.
func CopyUTF16(dst []uint16, text string) {
	clear(dst)
	if len(dst) == 0 {
		return
	}
	runes := make([]rune, 0, len(text))
	for _, r := range text {
		if r == 0 {
			continue
		}
		runes = append(runes, r)
	}
	units := utf16.Encode(runes)
	max := len(dst) - 1
	if len(units) > max {
		units = units[:max]
		if n := len(units); n > 0 && units[n-1] >= 0xD800 && units[n-1] <= 0xDBFF {
			units = units[:n-1]
		}
	}
	copy(dst, units)
	dst[len(units)] = 0
}

func UTF16Text(p []uint16) string {
	for i, v := range p {
		if v == 0 {
			p = p[:i]
			break
		}
	}
	return string(utf16.Decode(p))
}

// TrayState is the icon key and tooltip for the current update.
type TrayState struct {
	Icon string
	Tip  string
}

// TrayStateFor turns an update into the tray icon and tooltip.
func TrayStateFor(u core.Update, last *core.Status) TrayState {
	st := TrayState{Icon: "unknown", Tip: brand.This.Name + ": Not connected"}
	s := u.Status
	if s == nil {
		s = last
	}
	switch u.Link {
	case core.Live:
		switch core.LevelOf(u) {
		case core.Healthy:
			st.Icon = "healthy"
		case core.Warning:
			st.Icon = "warning"
		case core.Critical:
			st.Icon = "critical"
		}
		if s != nil {
			server := s.ServerName
			if server == "" {
				server = "unknown"
			}
			label := s.Health.Label
			if label == "" {
				label = "Status unknown"
			}
			st.Tip = brand.This.Name + " - " + server + ": " + label
		}
	case core.Offline:
		st.Tip = brand.This.Name + ": Offline"
	case core.Refused:
		st.Tip = brand.This.Name + ": Token refused"
	case core.BadCert:
		st.Tip = brand.This.Name + ": Certificate not trusted"
	case core.Connecting:
		st.Tip = brand.This.Name + ": Connecting"
	}
	st.Tip = stripControl(st.Tip)
	return st
}

// Notification is one tray balloon and the page a click on it opens.
type Notification struct {
	Title string
	Body  string
	Path  string
}

// NotificationFor groups all fresh alerts of one update into one notification.
func NotificationFor(alerts []core.Alert) (Notification, bool) {
	if len(alerts) == 0 {
		return Notification{}, false
	}
	if len(alerts) == 1 {
		a := alerts[0]
		title := a.Title
		if title == "" {
			title = a.Subject
		}
		if title == "" {
			title = brand.This.Name + " alert"
		}
		body := a.Subject
		if body == "" {
			body = "A new alert is available"
		}
		path := a.URL
		if path == "" {
			path = "/app"
		}
		return Notification{Title: stripControl(title), Body: stripControl(body), Path: path}, true
	}
	return Notification{
		Title: fmt.Sprintf("%d things need you", len(alerts)),
		Body:  strings.Join(alertTitles(alerts), "\n"),
		Path:  "/app",
	}, true
}

// alertTitles is one line for each problem, as many as a notification shows.
func alertTitles(alerts []core.Alert) []string {
	var lines []string
	for i, alert := range alerts {
		if i == 3 {
			return append(lines, fmt.Sprintf("and %d more", len(alerts)-i))
		}
		title := stripControl(alert.Title)
		if title == "" {
			title = stripControl(alert.Subject)
		}
		if title == "" {
			title = "Alert"
		}
		if r := []rune(title); len(r) > 80 {
			title = string(r[:79]) + "…"
		}
		lines = append(lines, title)
	}
	return lines
}

// OutageNote is what a notification says about this PC's own VPN.
func OutageNote(news outageNews) Notification {
	switch news {
	case outageBlocked:
		return Notification{Title: "VPN dropped: internet blocked", Body: "The kill switch keeps this PC offline until the VPN is back. It keeps trying.", Path: "#/pc"}
	case outageBack:
		return Notification{Title: "VPN is back", Body: "This PC is connected again.", Path: "#/pc"}
	}
	return Notification{Title: "VPN dropped", Body: "The VPN server does not answer this PC. It keeps trying.", Path: "#/pc"}
}

// FinishedNote is about work that ended while nobody was looking.
func FinishedNote(name string, failed bool) (title, body string) {
	title = "Finished"
	if failed {
		title = "Did not work"
	}
	return title, stripControl(name)
}

// PlaceFor is the place in the full app for a server page, as a notification click can carry
// it: a machine's page, else Home.
func PlaceFor(path string) string {
	if path == "#/pc" {
		return "#/pc"
	}
	u, err := url.Parse(path)
	if err != nil {
		return "#/"
	}
	id, ok := strings.CutPrefix(u.Path, "/app/devices/")
	if !ok && u.Path == "/app/updates" {
		id = u.Query().Get("server")
	}
	id, _, _ = strings.Cut(id, "/")
	place := "#/m/" + id
	if _, ok := bridge.HandoverData(place, "check"); !ok {
		return "#/"
	}
	return place
}

// PathFor is the server page of a place, for when only the browser can show it.
func PathFor(place string) string {
	if place == "#/pc" {
		return "/app"
	}
	if id, ok := strings.CutPrefix(place, "#/m/"); ok {
		return DevicePath(core.Device{ID: id})
	}
	return "/app"
}

// InstallWait says what a downloaded update is waiting for, or "" when nothing is in its way.
func InstallWait(question, exitNode, vpnChange, deskBusy, windowsUpdates bool) string {
	switch {
	case question:
		return "the question this app is asking is answered"
	case exitNode:
		return "the exit node change has finished"
	case vpnChange:
		return "the VPN change has finished"
	case deskBusy:
		return "the open terminal or file transfer has finished"
	case windowsUpdates:
		return "the Windows updates have finished"
	}
	return ""
}

// QuietFor is how long nobody may have touched the PC before an update installs by itself.
const QuietFor = 3 * time.Minute

// InUse says whether an update nobody asked for has to wait: it closes the window and pauses the VPN.
func InUse(asked, windowOpen bool, untouched time.Duration) bool {
	return !asked && (windowOpen || untouched < QuietFor)
}

// VersionRow is what the full app's version row is told about the updater. Next is the newer
// version there is, Staged the one already downloaded.
type VersionRow struct {
	Off, Said, Waiting         string
	Checking, Installing, Busy bool
	Staged, Next               string
}

// State is the row's state word, the version its button offers and the line it shows. The row
// shows a line in the "waiting" and "error" states.
func (r VersionRow) State() (state, next, text string) {
	switch {
	case r.Off != "":
		return "off", r.Next, ""
	case r.Checking:
		return "checking", r.Next, ""
	case r.Installing:
		return "installing", r.Next, ""
	case r.Busy:
		return "getting", r.Next, ""
	case r.Staged != "" && r.Waiting != "":
		return "waiting", r.Staged, r.Waiting
	case r.Staged != "":
		return "ready", r.Staged, ""
	case strings.Contains(r.Said, "Up to date"):
		return "latest", r.Next, ""
	case r.Said != "" && r.Said != "Version "+r.Next+" is available.":
		return "error", r.Next, r.Said
	case r.Next != "":
		return "ready", r.Next, "Version " + r.Next + " is available."
	}
	return "idle", "", ""
}

func statusWithLastKnown(status *core.Status, at time.Time, state string) string {
	server := "unknown"
	if status != nil && status.ServerName != "" {
		server = status.ServerName
	}
	if status == nil {
		return server + " — " + state
	}
	if at.IsZero() {
		at = time.Now()
	}
	return fmt.Sprintf("%s — %s — Last known at %s", server, state, at.Format("15:04"))
}

// StatusLine is the first, disabled menu line describing the connection.
func StatusLine(u core.Update, last *core.Status) string {
	s := u.Status
	if s == nil {
		s = last
	}
	server := "unknown"
	label := "Status unknown"
	if s != nil {
		if s.ServerName != "" {
			server = s.ServerName
		}
		if s.Health.Label != "" {
			label = s.Health.Label
		}
	}
	var text string
	switch u.Link {
	case core.Live:
		if s == nil {
			text = "unknown"
		} else if what := Problem(s); what != "" {
			text = server + " — " + what
		} else {
			text = server + " — " + label
		}
	case core.Offline:
		text = statusWithLastKnown(s, u.At, "Offline")
	case core.Refused:
		text = statusWithLastKnown(s, u.At, "Token refused")
	case core.BadCert:
		text = statusWithLastKnown(s, u.At, "Certificate not trusted")
	case core.Connecting:
		if s == nil {
			text = "unknown — Connecting"
		} else {
			text = server + " — " + label
		}
	default:
		text = server + " — " + label
	}
	return MenuText(text)
}

func containsMissing(missing []string, part string) bool {
	for _, v := range missing {
		if v == part {
			return true
		}
	}
	return false
}

// AlertMenu returns the alert menu lines, the alerts they point at (a snapshot
// for later clicks), how many alerts did not fit, and whether the list is unknown.
func AlertMenu(alerts []core.Alert, missingAlerts bool, limit int) (lines []string, shown []core.Alert, more int, unknown bool) {
	if len(alerts) == 0 && missingAlerts {
		return []string{"Open alerts: unknown"}, nil, 0, true
	}
	if len(alerts) == 0 {
		return nil, nil, 0, false
	}
	if limit < 1 {
		limit = 1
	}
	shown = append([]core.Alert(nil), alerts...)
	if len(shown) > limit {
		more = len(shown) - limit
		shown = shown[:limit]
	}
	lines = make([]string, 0, len(shown))
	for _, a := range shown {
		text := a.Title
		if text == "" {
			text = a.Subject
		}
		if text == "" {
			text = "Alert"
		}
		lines = append(lines, MenuText(text))
	}
	return lines, shown, more, false
}

// DeviceMenu returns the submenu summary and its sorted device lines.
func DeviceMenu(status *core.Status) (summary string, lines []string) {
	if status == nil {
		return "Devices: unknown", nil
	}
	if containsMissing(status.Missing, "devices") {
		return "Devices: unknown", []string{"unknown"}
	}
	online := 0
	for _, d := range status.Devices {
		if d.Online {
			online++
		}
	}
	summary = fmt.Sprintf("Devices: %d of %d online", online, len(status.Devices))
	if len(status.Devices) == 0 {
		return summary, []string{"unknown"}
	}
	type devLine struct {
		name   string
		online bool
	}
	items := make([]devLine, 0, len(status.Devices))
	for _, d := range status.Devices {
		name := d.Name
		if name == "" {
			name = "unknown"
		}
		items = append(items, devLine{name: name, online: d.Online})
	}
	sort.SliceStable(items, func(i, j int) bool {
		a, b := strings.ToLower(items[i].name), strings.ToLower(items[j].name)
		if a != b {
			return a < b
		}
		return items[i].name < items[j].name
	})
	lines = make([]string, 0, len(items))
	for _, it := range items {
		state := "offline"
		if it.online {
			state = "online"
		}
		lines = append(lines, MenuText(it.name+" — "+state))
	}
	return summary, lines
}

// ExitMenu returns the sorted exit-node lines. Exits.Devices is keyed by
// device name, not by device ID.
func ExitMenu(status *core.Status) []string {
	if status == nil {
		return nil
	}
	if containsMissing(status.Missing, "exits") {
		return []string{"Exit node: unknown"}
	}
	if len(status.Exits.Devices) == 0 {
		return nil
	}
	names := make([]string, 0, len(status.Exits.Devices))
	for name := range status.Exits.Devices {
		if name != status.Me.Device || name == "" { // this PC has a line of its own
			names = append(names, name)
		}
	}
	sort.Slice(names, func(i, j int) bool {
		a, b := strings.ToLower(names[i]), strings.ToLower(names[j])
		if a != b {
			return a < b
		}
		return names[i] < names[j]
	})
	lines := make([]string, 0, len(names))
	for _, name := range names {
		device := name
		if device == "" {
			device = "unknown"
		}
		node := status.Exits.Devices[name]
		if node == "" {
			node = "unknown"
		}
		lines = append(lines, MenuText(fmt.Sprintf("Exit node: %s through %s", device, node)))
	}
	return lines
}

func StartupLabel(enabled bool) string {
	if enabled {
		return "✓ Start with Windows"
	}
	return "Start with Windows"
}

// CertPrompt is the certificate pinning question. No is the default button at
// the call site. The server never shows a fingerprint, so point at the browser.
func CertPrompt(address, sha string) string {
	address = stripControl(strings.TrimSpace(address))
	if address == "" {
		address = "the server address"
	}
	sha = stripControl(strings.TrimSpace(sha))
	return "The server's certificate is not trusted.\n\n" +
		"Address: " + address + "\n" +
		"SHA-256:\n" + sha + "\n\n" +
		"Only say yes if you know this is your server. Open the same address in your browser " +
		"and compare the certificate details it shows for that address.\n\n" +
		"Pin this certificate?"
}

func sameAddress(a, b string) bool {
	norm := func(s string) string {
		s = strings.TrimSpace(s)
		s = strings.TrimRight(s, "/")
		return strings.ToLower(s)
	}
	return norm(a) == norm(b)
}

// SelectIconImage picks the image for size from an .ico file and returns its
// bytes and dimensions. It prefers an exact match, then the nearest larger
// image, then the largest one available.
func SelectIconImage(ico []byte, size int) (data []byte, w, h int, ok bool) {
	if len(ico) < 6 || binary.LittleEndian.Uint16(ico[0:2]) != 0 || binary.LittleEndian.Uint16(ico[2:4]) != 1 {
		return nil, 0, 0, false
	}
	count := int(binary.LittleEndian.Uint16(ico[4:6]))
	if count < 1 || len(ico) < 6+16*count {
		return nil, 0, 0, false
	}
	type entry struct {
		w, h, bytes, off int
	}
	best := -1
	bestScore := int(1 << 30)
	for i := 0; i < count; i++ {
		base := 6 + 16*i
		ew := int(ico[base])
		eh := int(ico[base+1])
		if ew == 0 {
			ew = 256
		}
		if eh == 0 {
			eh = 256
		}
		nbytes := int(binary.LittleEndian.Uint32(ico[base+8 : base+12]))
		off := int(binary.LittleEndian.Uint32(ico[base+12 : base+16]))
		if off < 0 || nbytes < 0 || off+nbytes > len(ico) || nbytes == 0 {
			continue
		}
		d := ew - size
		if d < 0 {
			d = -d
		}
		score := d*1000 + ew
		if ew < size {
			score += 500000
		}
		if score < bestScore {
			bestScore = score
			best = i
		}
	}
	if best < 0 {
		return nil, 0, 0, false
	}
	base := 6 + 16*best
	ew := int(ico[base])
	eh := int(ico[base+1])
	if ew == 0 {
		ew = 256
	}
	if eh == 0 {
		eh = 256
	}
	nbytes := int(binary.LittleEndian.Uint32(ico[base+8 : base+12]))
	off := int(binary.LittleEndian.Uint32(ico[base+12 : base+16]))
	return ico[off : off+nbytes], ew, eh, true
}

// UpdateAnswer says in one line what a check for a new version of this app found.
func UpdateAnswer(st *core.Status, err error, current string, newer func(string) bool) string {
	switch {
	case err != nil:
		return "Could not check: " + sentence(err.Error())
	case st == nil:
		return "Could not check."
	case st.TrayError != "":
		return st.TrayError
	case st.Tray == nil || st.Tray.Version == "":
		return brand.This.Name + " does not know the newest version yet."
	case newer(st.Tray.Version):
		return "Version " + st.Tray.Version + " is available."
	}
	return "Up to date. " + current + " is the newest version."
}

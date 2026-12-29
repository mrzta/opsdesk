package ui

import (
	"net/netip"
	"strconv"
	"strings"
	"time"

	"wintray/brand"
	"wintray/internal/core"
	"wintray/internal/vpn/wire"
	"wintray/internal/window"
)

// This file is the setup window without the drawing: its pages, words, steps and what each
// button does. setupwindow_windows.go only draws a setupView.

type setupKind int

const (
	moveVPN  setupKind = iota // a connected PC: the VPN moves into this app
	newPC                     // an address with a one-time code or a token
	fromFile                  // the person's own WireGuard file
)

type setupPage int

const (
	pageInput   setupPage = iota // address and code
	pageLooking                  // asking the server
	pageOffline                  // waiting for the connection
	pageReady                    // everything is known: the one yes
	pageWorking
	pageAsk // one more question that cannot be skipped
	pageFailed
	pageDone
)

type askKind int

const (
	askRoute   askKind = iota // what goes through the VPN, known only now
	askWider                  // more than was agreed, or less than now
	askCert                   // a certificate Windows does not know
	askReplace                // this PC already has a VPN here
)

type stepID int

const (
	stepConnected stepID = iota
	stepInstalled
	stepFile
	stepKey
	stepTested
	stepOld
)

var stepTexts = map[stepID]string{
	stepConnected: "Connected to " + brand.This.Name,
	stepInstalled: "VPN part installed",
	stepFile:      "Connected with your file",
	stepKey:       "New key made on this PC",
	stepTested:    "New connection tested",
	stepOld:       "Old connection switched off",
}

type stepState int

const (
	stepWaiting stepState = iota
	stepWorking
	stepDone
	stepFailed
)

// Word and Mark say the state in text, so nothing depends on a colour.
func (s stepState) Word() string { return [...]string{"waiting", "working...", "done", "failed"}[s] }
func (s stepState) Mark() string { return [...]string{"○", "●", "✓", "✕"}[s] }

type setupStep struct {
	Text  string
	State stepState
}

// The window's buttons. The first two have Windows' numbers for Enter and Esc.
const (
	btnMain    = 1
	btnSecond  = 2
	btnExtra   = 3
	btnDetails = 4
	btnLeaks   = 5 // the two switches
	btnKill    = 6
)

// setupAction is what the window has to do after a button.
type setupAction int

const (
	actNone setupAction = iota
	actClose
	actNotNow // close, and do not open by itself again
	actSubmit // use the typed address and code
	actFile   // choose a WireGuard file
	actLook   // ask the server
	actWork
	actCancel // stop the work and go back to the old connection
	actYes
	actNo
	actApps  // Windows' list of installed apps
	actLeaks // switch DNS leak protection
	actKill  // switch the kill switch
)

// setupSwitch is one of the two switches: what it is, whether it is on, and one line about it.
type setupSwitch struct {
	ID         int
	Text, Note string
	On         bool
}

type setupView struct {
	Heading, Text string
	Problem       string // shown in the warning colour
	Steps         []setupStep
	Route         string // what goes through the VPN
	Networks      string // the details below it
	Details       string // the word on that button, "" for no button
	Fields        bool
	Switches      []setupSwitch
	Extra         string
	Second, Main  string // "" hides the button
	SecondOff     bool
	MainOff       bool
	Default       int // the button Enter presses
}

type setupModel struct {
	Kind    setupKind
	Page    setupPage
	Auto    bool // it opened by itself, so there is a "Not now"
	At      stepID
	Problem string
	Outside bool           // offline: the server answers, but not through the VPN
	Route   *wire.Settings // what the server wants through the VPN
	Agreed  *wire.Settings // what the person said yes to
	Details bool
	Back    bool // Cancel on the file's page goes back to the first page
	Admin   bool // Windows is asking for permission
	Final   bool // it cannot be cancelled any more
	Stopped bool // the person cancelled
	Undo    bool // the old connection is coming back
	Ask     askKind
	Wider   []string
	Cert    string
	Address string
	Failed  oldState
	Late    bool         // the old connection may still start with Windows
	SawOld  bool         // there is a WireGuard connection that was replaced
	FileKey bool         // finished, but still with the key from the file
	Alone   bool         // the file is all there is: this app is not signed in to a server
	Code    bool         // the settings came as the code of a new server, not as a file
	Account bool         // and the app is signed in to that server already
	Service *wire.Status // what the service said last
	tries   int
}

func (m *setupModel) steps() []setupStep {
	ids := []stepID{stepConnected, stepInstalled, stepKey, stepTested, stepOld}
	switch m.Kind {
	case newPC:
		if ids = ids[:4]; m.SawOld {
			ids = ids[:5]
		}
	case fromFile:
		ids = []stepID{stepInstalled, stepFile, stepConnected, stepKey, stepTested}
		if m.Code || m.Alone && m.Page != pageInput {
			ids = ids[:2]
		}
	}
	now := stepWaiting
	switch m.Page {
	case pageLooking, pageWorking:
		now = stepWorking
	case pageFailed:
		now = stepFailed
	}
	out, state := make([]setupStep, len(ids)), stepDone
	for i, id := range ids {
		out[i] = setupStep{Text: stepTexts[id], State: state}
		if id == stepFile && m.Code {
			out[i].Text = "Connected to your server"
		}
		switch {
		case m.Page == pageDone:
			if m.FileKey && (id == stepKey || id == stepTested) {
				out[i].State = stepWaiting
			}
			if id == stepOld && !m.SawOld {
				out[i].Text = "No old connection to switch off"
			}
		case id == m.At:
			out[i].State, state = now, stepWaiting
		}
	}
	return out
}

func (m *setupModel) View() setupView {
	v := setupView{Heading: "Set up the VPN in this app", Steps: m.steps(), Problem: m.Problem, Second: "Cancel", Default: btnMain}
	if m.Auto {
		v.Second = "Not now"
	}
	if m.Kind != moveVPN {
		v.Heading = "Connect this PC to " + brand.This.Name
	}
	server := brand.This.Name
	switch m.Page {
	case pageInput:
		v.Fields, v.Main = true, "Connect"
		v.Text = "On your server's page, press the name of this PC and then \"Connect with the Windows app\". Type the address and the one-time code you see there."
		if m.Kind == newPC {
			v.Text += "\n\nNew server? Paste the long link from its black window, in either box."
		}
		if m.Kind == fromFile {
			v.Text = "The VPN works already, so this is only if you want it. With the server's address inside the VPN and an app token, this PC makes its own key and you can delete the file."
		} else {
			v.Extra = "Use a WireGuard file..."
			v.Steps = nil // they depend on what is typed
		}
	case pageLooking:
		v.Text, v.Main, v.MainOff, v.Default = "Asking "+server+" for the settings of this PC.", "Set up the VPN", true, btnSecond
		if m.Kind != moveVPN {
			v.Main = "Connect"
		}
	case pageOffline:
		v.Main, v.MainOff, v.Default = "Set up the VPN", true, btnSecond
		v.Text = "This PC is not connected to " + server + " right now."
		if m.Outside {
			v.Text = "This PC can reach " + server + ", but not through its VPN."
		}
		if m.Kind == fromFile {
			v.Text += " Check your internet connection."
		} else {
			v.Text += " Switch your VPN on in the WireGuard app."
		}
		v.Text += " This window goes on by itself as soon as the connection is there."
	case pageReady:
		v.Text = "This app can make the VPN connection itself. You then no longer need the WireGuard app.\n\n" +
			"The connection drops for a few seconds. If the new one does not work, the old one comes back by itself. Windows asks once for permission."
		v.Main = "Set up the VPN"
		if m.Kind == fromFile {
			v.Text, v.Main = "The app connects with your file. Windows asks once for permission.", "Connect"
			if m.Code {
				v.Heading, v.Main, v.Text = "Turn on the VPN on this PC?", "Turn it on", "Your server made a VPN connection for this PC."
				if !m.Back {
					v.Second = "Later"
				}
			}
		}
	case pageWorking:
		v.Default = btnSecond
		v.Second, v.SecondOff = "Cancel", m.Final || m.Stopped || m.Undo
		switch {
		case m.Undo:
			v.Text = "Making sure that the old connection is back."
			if m.Kind == newPC && !m.SawOld {
				v.Text = "Putting everything back."
			}
		case m.Stopped && m.Admin:
			v.Text = "Cancelling. Please answer the question from Windows first."
		case m.Stopped:
			v.Text = "Cancelling."
		case m.Admin:
			v.Text = "Windows now asks for permission. If you do not see the question, look for a flashing icon in the taskbar."
		case m.Final && m.At == stepTested:
			v.Text = "The new connection works. The server is switching to the new key, so this cannot be cancelled any more."
		case m.At == stepTested:
			v.Text = "The connection drops for a few seconds. This takes up to a minute."
		case m.At == stepFile:
			v.Text = "Waiting for the server to answer. This takes up to half a minute."
		default:
			v.Text = "This takes a moment."
		}
	case pageAsk:
		m.question(&v)
	case pageFailed:
		v.Heading, v.Main, v.Second = "The VPN was not set up", "Try again", "Close"
		v.Text = m.oldText()
	case pageDone:
		v.Heading, v.Main, v.Second = "The VPN now runs in this app", "Done", ""
		switch {
		case m.SawOld:
			v.Text = "Restart this PC once and see that the VPN comes back. After that you can remove WireGuard, unless you use it for other connections."
			v.Extra = "Remove WireGuard"
			if m.Late {
				v.Text += "\n\nThe old connection may still start with Windows. The app keeps trying to switch that off."
			}
		case m.Code:
			v.Heading, v.Main = "Connected to your server", "Create your account"
			v.Text = "The last step is your account, in the app's own window."
			if m.Account {
				v.Heading, v.Main, v.Text = "The VPN is on", "Done", "It connects by itself when Windows starts. Exit nodes and the other choices are in the app, under VPN."
			}
		case m.Alone:
			v.Heading, v.Text = "The VPN is on", "It connects by itself when Windows starts. It uses the key from your file, so keep that file private."
			v.Extra = "Connect to " + server + "..."
		case m.FileKey:
			v.Text = "It uses the key from your file, so keep that file private. With a token that may manage this PC, it gets a key of its own."
		default:
			v.Text = "It uses a key that never leaves this PC, and it connects by itself when Windows starts."
		}
	}
	if namesDown(m.Service) && (m.Page == pageOffline || m.Page == pageFailed || m.Page == pageDone) && v.Problem == "" {
		v.Problem = noNames
	}
	if m.Page == pageDone && m.Service != nil && m.Service.Protection != nil {
		v.Switches = switches(m.Service)
	}
	if m.Page == pageDone && m.Service != nil && m.Service.OnHold() && v.Problem == "" {
		line, detail := VPNLine(m.Service, time.Time{})
		v.Problem = strings.TrimPrefix(line, "VPN: ") + " " + detail + "."
	}
	if m.Route != nil && (m.Page == pageReady || m.Page == pageWorking || m.Page == pageAsk && (m.Ask == askRoute || m.Ask == askReplace)) {
		v.Route = "Goes through the VPN: " + routeLine(m.Route)
		v.Details = "Details"
		if m.Details {
			v.Details, v.Networks = "Hide details", networkText(m.Route)
		}
	}
	return v
}

// switches shows what the service really has in place, and why when that is not what was chosen.
func switches(s *wire.Status) []setupSwitch {
	p := s.Protection
	name, note := window.KillWords(p)
	leaks, kill := setupSwitch{btnLeaks, leaksLabel, leaksNote, p.DNSHeld}, setupSwitch{btnKill, name, note, p.KillHeld}
	if len(p.Servers) == 0 && !s.OnHold() {
		leaks.Note = "Your server gives no DNS server, so there is nothing to protect."
	}
	if p.Problem != "" {
		if p.DNS {
			leaks.Note = "Not in place: Windows refused the rules. Trying again."
		}
		if p.Kill {
			kill.Note = "Not in place: Windows refused the rules. Trying again."
		}
	}
	return []setupSwitch{leaks, kill}
}

func (m *setupModel) question(v *setupView) {
	switch m.Ask {
	case askRoute:
		v.Heading, v.Main = "Is this what you want?", "Connect"
		v.Text = "The server accepted this PC. This is what will go through the VPN."
	case askWider:
		v.Heading, v.Main, v.Second, v.Default = "The server wants to change what the VPN carries", "Allow", "Do not allow", btnSecond
		v.Text = widerText(m.Wider) + "\n\nIf you did not expect this, do not allow it. Then nothing changes."
	case askReplace:
		v.Heading, v.Main, v.Second, v.Default = "Replace the VPN on this PC?", "Replace", "Keep the old one", btnSecond
		what := "file"
		if m.Code {
			what = "code"
		}
		v.Text = "This PC already has a VPN in this app. The " + what + " is for a new connection, and the app connects to one server at a time.\n\n" +
			"Once the new server answers, this PC's key and sign-in for the old server are deleted. To go back you need a new " + what +
			" from that server. If the new one does not answer, you keep the old one."
	case askCert:
		v.Heading, v.Main, v.Second, v.Default = "Is this your server?", "Yes, use it", "Cancel", btnSecond
		v.Text = "The black window of your server showed a check code when " + brand.This.Name + " was installed. Is it exactly this one?\n\n" +
			twoLines(m.Cert) + "\n\nIf not, press Cancel: someone may be in between."
	}
}

// twoLines breaks a long fingerprint, which has no spaces, so that all of it can be read.
func twoLines(s string) string {
	if s = stripControl(s); len(s) > 48 {
		return s[:48] + "\n" + s[48:]
	}
	return s
}

// port is the VPN's port on the server.
func (m *setupModel) port() string {
	if m.Route != nil {
		if _, port, err := wire.Endpoint(m.Route.Server.Endpoint); err == nil {
			return strconv.Itoa(int(port))
		}
	}
	return "51820"
}

func (m *setupModel) firewall() string {
	return " Usually the server's firewall is still closed: let UDP port " + m.port() + " in, on your hosting company's website, under Firewall."
}

func (m *setupModel) oldText() string {
	switch m.Failed {
	case oldNone:
		text := "This PC is not connected yet, and its internet works as before."
		if m.At == stepTested {
			text += m.firewall()
		}
		return text
	case oldBack:
		return "The old connection is back. It was checked."
	case oldStarted:
		return "The old connection was started again. Please check it in the WireGuard app."
	case oldSilent:
		return "The old connection was started again, but " + brand.This.Name + " has not answered through it yet. If it stays away, switch it on in the WireGuard app."
	case oldOff:
		text := "The VPN is off again, and the internet of this PC works as before."
		if m.Code {
			return text + m.firewall() + " Then press Try again."
		}
		return text + " Check that the file is right." + m.firewall() + " Then press Try again."
	case oldKept:
		return "Your VPN from before is still here, as it was." + m.firewall() + " Then press Try again."
	case oldOpen:
		return "The app tries the new and the old connection in turn until one works. This can take some minutes."
	}
	return "Nothing was changed."
}

// Press says what a button does on this page.
func (m *setupModel) Press(button int) setupAction {
	v := m.View()
	switch button {
	case btnDetails:
		m.Details = !m.Details && v.Details != ""
	case btnExtra:
		switch {
		case v.Extra == "":
		case m.Page == pageInput:
			return actFile
		case m.Alone:
			m.Page, m.At, m.Problem = pageInput, stepConnected, ""
		default:
			return actApps
		}
	case btnLeaks, btnKill:
		if len(v.Switches) == 0 {
			break
		}
		if button == btnLeaks {
			return actLeaks
		}
		return actKill
	case btnMain:
		if v.Main == "" || v.MainOff {
			break
		}
		switch m.Page {
		case pageInput:
			return actSubmit
		case pageReady:
			m.Agreed, m.tries = m.Route, 0
			return actWork
		case pageAsk:
			return actYes
		case pageDone:
			return actClose
		case pageFailed:
			return m.retry()
		}
	case btnSecond:
		switch m.Page {
		case pageWorking:
			if !v.SecondOff {
				m.Stopped = true
				return actCancel
			}
		case pageAsk:
			return actNo
		case pageReady:
			if m.Kind == fromFile && m.Back {
				m.Kind, m.Page, m.Back, m.Code = newPC, pageInput, false, false
				return actNone
			}
			if m.Auto {
				return actNotNow
			}
			return actClose
		case pageFailed, pageDone:
			return actClose
		case pageInput:
			if m.Alone { // back to the page that says the VPN is on
				m.Page, m.Problem = pageDone, ""
				return actNone
			}
			if m.Auto {
				return actNotNow
			}
			return actClose
		default:
			if m.Auto {
				return actNotNow
			}
			return actClose
		}
	}
	return actNone
}

func (m *setupModel) retry() setupAction {
	m.Problem, m.tries = "", 0
	switch {
	case m.Kind == newPC:
		m.Page = pageInput
		m.Problem = "A one-time code works once. Make a new one before you try again."
		return actNone
	case m.Kind == fromFile && m.At <= stepFile && m.At != stepConnected:
		return actWork
	}
	return m.Look()
}

// Look starts asking the server.
func (m *setupModel) Look() setupAction {
	m.Page, m.At, m.Problem = pageLooking, stepConnected, ""
	return actLook
}

// Looked takes the server's answer. While there is no connection the window asks again every
// few seconds. A yes that was already given is not asked for again.
func (m *setupModel) Looked(l look) setupAction {
	m.At, m.Problem, m.Outside = stepConnected, "", l.kind == lookOutside
	switch l.kind {
	case lookOffline, lookOutside:
		if m.Page = pageOffline; m.Kind == fromFile { // its VPN works: signing in to a server can wait
			m.Page, m.FileKey, m.Alone = pageDone, true, true
		}
	case lookRefused:
		m.Page, m.Kind = pageInput, m.typed()
		m.Problem = brand.This.Name + " no longer accepts this app's token. Make a new one-time code."
	case lookScope:
		if m.Kind == fromFile {
			m.Page, m.FileKey = pageDone, true
			break
		}
		m.Page, m.Kind = pageInput, newPC
		m.Problem = "This app's token may not manage this PC, and that is needed to set up the VPN. Make a one-time code."
	case lookCert:
		m.Page, m.Ask, m.Cert = pageAsk, askCert, l.cert
		if strings.TrimSpace(l.cert) == "" {
			m.Page, m.Failed, m.Problem = pageFailed, oldUntouched, "The server's certificate could not be read."
		}
	case lookNo:
		m.Page, m.Failed, m.Problem = pageFailed, oldUntouched, sentence(l.why)
	case lookFine:
		m.Route, m.At = l.settings, stepInstalled
		if m.Agreed != nil {
			return actWork
		}
		m.Page = pageReady
	}
	return actNone
}

func (m *setupModel) typed() setupKind {
	if m.Kind == fromFile {
		return fromFile
	}
	return newPC
}

// Work starts a run.
func (m *setupModel) Work() {
	m.Page, m.At, m.Problem = pageWorking, stepInstalled, ""
	m.Final, m.Stopped, m.Undo, m.Admin, m.SawOld, m.Late = false, false, false, false, false, false
	m.tries++
}

// Asked shows a question of a run.
func (m *setupModel) Asked(kind askKind, s *wire.Settings, wider []string) {
	m.Page, m.Ask, m.Route, m.Wider = pageAsk, kind, s, wider
}

// Ended takes the result of a run. note is for a cancel that went well: the window then closes.
func (m *setupModel) Ended(r vpnResult) (act setupAction, note string) {
	m.Final, m.Undo, m.Admin = false, false, false
	if r.err == nil {
		m.Page, m.Problem = pageDone, ""
		m.SawOld = r.status != nil && r.status.Old != ""
		m.Late = m.SawOld && !r.status.OldDone
		if r.status != nil {
			m.Service = r.status
		}
		return actNone, ""
	}
	m.Failed = r.old
	switch {
	case m.Stopped && r.old != oldSilent && r.old != oldOpen:
		return actClose, "Cancelled. " + m.oldText()
	case r.offline && m.Kind != newPC && m.tries < 3:
		m.Page, m.At, m.Outside = pageOffline, stepConnected, false
		return actNone, ""
	}
	m.Page, m.Problem = pageFailed, sentence(r.err.Error())
	return actNone, ""
}

// Seen looks at the service after a run that ended with an open question: it may have found
// out by itself that the new key works.
func (m *setupModel) Seen(st *wire.Status) bool {
	if m.Page != pageFailed || m.Failed != oldOpen || st == nil || st.Phase != "active" || !own(st) {
		return false
	}
	m.Ended(vpnResult{status: st})
	return true
}

// sentence makes other people's text safe to show: one line, not too long, with a full stop.
func sentence(s string) string {
	s = cut(strings.TrimSpace(strings.NewReplacer("\r", "", "\n", " ").Replace(s)), 300)
	if s != "" && !strings.ContainsAny(s[len(s)-1:], ".!?") {
		s += "."
	}
	return s
}

var homeRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"),
}

// routeLine is the one plain line about what goes through the VPN. It never says less than
// what is true: an address on the internet is not called home.
func routeLine(s *wire.Settings) string {
	if s.Full() {
		return "All internet traffic."
	}
	line := "Only your home network and servers."
	for _, r := range s.Allowed {
		p, err := netip.ParsePrefix(r)
		if err == nil && p.Bits() == 0 {
			return "All internet traffic."
		}
		inside := false
		for _, h := range homeRanges {
			inside = inside || err == nil && h.Bits() <= p.Bits() && h.Contains(p.Addr())
		}
		if !inside {
			line = "Your home network and servers, and some addresses on the internet."
		}
	}
	return line
}

func networkText(s *wire.Settings) string {
	text := "Networks: " + strings.Join(shorten(s.Allowed), ", ")
	if len(s.DNS) > 0 {
		text += "\nNames are looked up at: " + strings.Join(shorten(s.DNS), ", ")
	}
	return text + "\nServer: " + stripControl(s.Server.Endpoint)
}

func shorten(list []string) []string {
	const most = 12
	out := make([]string, 0, most+1)
	for _, x := range list[:min(len(list), most)] {
		out = append(out, stripControl(x))
	}
	if len(list) > most {
		out = append(out, "and "+strconv.Itoa(len(list)-most)+" more")
	}
	return out
}

// opensItself says whether the window opens after an install or update: the PC has a token with
// "manage" rights, and the VPN does not run in this app yet.
func opensItself(s core.Settings, st *core.Status, live, complete, installed bool, vpn *wire.Status) bool {
	may := live && st != nil && st.Me.Scope == "manage"
	there := installed && (vpn == nil || vpn.Phase != "idle")
	return may && complete && !there && !s.NoVPNSetup && s.Address != ""
}

// exampleSetup is made-up data for pictures of the window (--show-setup).
func exampleSetup(state string) (setupModel, bool) {
	home := &wire.Settings{Allowed: []string{"10.8.0.0/24", "192.168.1.0/24"}, DNS: []string{"10.8.0.1"}, Server: wire.Place{Endpoint: "vpn.example.com:51820"}}
	m := setupModel{Route: home, Agreed: home, Address: "https://10.8.0.1:8090"}
	switch state {
	case "ready":
		m.Page, m.Auto, m.At = pageReady, true, stepInstalled
	case "offline":
		m.Page, m.Route, m.Agreed = pageOffline, nil, nil
	case "working":
		m.Page, m.At = pageWorking, stepTested
	case "wider":
		m.Page, m.Ask, m.At, m.Wider = pageAsk, askWider, stepKey, []string{"0.0.0.0/0"}
	case "failed":
		m.Page, m.At, m.Failed, m.Problem = pageFailed, stepTested, oldBack, "The server did not answer through the new connection."
	case "done":
		m.Page, m.SawOld = pageDone, true
		m.Service = &wire.Status{Phase: "active", Want: true, Connected: true,
			Protection: &wire.Protection{DNS: true, DNSHeld: true, Partial: true, Servers: home.DNS}}
	case "replace": // a new server's code on a PC with a VPN
		m.Page, m.Ask, m.Kind, m.Code, m.At = pageAsk, askReplace, fromFile, true, stepInstalled
	case "newserver": // the VPN of a server that was just set up
		m.Page, m.Kind, m.Code, m.Account, m.At = pageReady, fromFile, true, true, stepInstalled
	case "newdone":
		m.Page, m.Kind, m.Code, m.Account = pageDone, fromFile, true, true
	case "file": // only the person's own file
		m.Page, m.Kind, m.FileKey, m.Alone = pageDone, fromFile, true, true
	case "connect": // a new PC
		m.Page, m.Kind, m.Route, m.Agreed = pageInput, newPC, nil, nil
	default:
		return m, false
	}
	return m, true
}

// Package machine decides what the VPN service does next. It holds no Windows calls: the tunnel,
// the official app's tunnels, the disk and the clock are interfaces, so every step, failure and
// restart can be tested. The state is saved before each step (see README.md for the table).
package machine

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	"wintray/internal/vpn/wire"
)

// Phases.
const (
	Idle       = "idle"
	Prepared   = "prepared"
	Testing    = "testing"
	Confirming = "confirming"
	Undecided  = "undecided"
	Active     = "active"
	Restoring  = "restoring"
)

// Waiting times.
const (
	TestTime    = 30 * time.Second
	ConfirmTime = 60 * time.Second
	TurnTime    = 45 * time.Second // each side's turn while undecided
	StaleAfter  = 180 * time.Second
	AnswerTime  = 15 * time.Second // a server that is there has answered by then
	LookupEvery = 30 * time.Second
	triesAPlace = 4 // lookups before the next place is tried
)

// Profile is one tunnel with its key.
type Profile struct {
	Private  string        `json:"private"`
	Settings wire.Settings `json:"settings"`
}

// OldTunnel is a tunnel of the official app, with what is needed to make its service again.
type OldTunnel struct {
	Service string `json:"service"`
	Command string `json:"command"`
}

// State is what survives a restart.
type State struct {
	Phase string `json:"phase"`
	Want  bool   `json:"want"`
	Block bool   `json:"block"` // the kill switch
	// The person switched DNS leak protection off. It is on for everybody else, also after an update.
	LeaksAllowed bool `json:"leaks_allowed,omitempty"`
	DirectOff    bool `json:"direct_off,omitempty"` // and does not want other devices reached without the server in between

	Imported bool              `json:"imported,omitempty"`
	Current  *Profile          `json:"current,omitempty"`
	Backup   *wire.Settings    `json:"backup,omitempty"` // settings before a change that is on trial
	Refused  *wire.Settings    `json:"refused,omitempty"`
	Agreed   *wire.Settings    `json:"agreed,omitempty"` // what the person said yes to
	Back     *wire.Place       `json:"back,omitempty"`   // the place before the last move
	Key      string            `json:"key,omitempty"`    // made, not used yet
	New      *Profile          `json:"new,omitempty"`
	Old      *OldTunnel        `json:"old,omitempty"`
	OldDone  bool              `json:"old_done,omitempty"`
	Exit     *ExitProfile      `json:"exit,omitempty"`   // nil: the internet leaves through the server, because that was chosen
	Names    map[string]string `json:"names,omitempty"`  // of the person's other devices, and their addresses
	Ways     []string          `json:"ways,omitempty"`   // the server's own addresses, for when its name is not found or one does not answer
	Share    *ShareProfile     `json:"share,omitempty"`  // nil: this PC shares no network
	First    bool              `json:"first,omitempty"`  // the person's file has not worked yet
	Before   *State            `json:"before,omitempty"` // so what it replaced is kept until it does
}

// Engine is the tunnel itself.
type Engine interface {
	Up(Profile) error // replaces what runs
	Down() error
	Stats() (handshake time.Time, rx, tx uint64)
	Lookup() error // looks the endpoint's name up again and uses the answer
	Answers(from string, to string) bool
	// The second tunnel, to an exit node.
	ExitUp(ExitProfile) error
	ExitDown()
	ExitStats() (handshake time.Time, rx, tx uint64)
	// Protect replaces the rules in place by these ones, without a moment in between. After an
	// error the ones before still hold.
	Protect(Rules) error
	NewKey() (private, public string, err error)
	// Home is the network this PC is on, like 192.168.1.0/24, and what tells it from others; "": none, or not known now.
	Home() (network, router string)
	ShareUp(s ShareProfile, here string) error // here: this PC's address in the VPN
	ShareDown()
	ShareStats() (handshake time.Time, running bool)
	Names(map[string]string) error // in Windows' own list, instead of those before
}

// Official is the official app's tunnels.
type Official interface {
	Find(serverKey string) (*OldTunnel, error) // running, for the same server; nil: none
	Stop(OldTunnel) error
	Start(OldTunnel) error
	Manual(OldTunnel) error // no longer starts with Windows
}

// Store keeps the state where only Windows and administrators can read it.
type Store interface {
	Load() (State, error)
	Save(State) error
}

// Machine is the service's brain. All methods may be called at any time.
type Machine struct {
	Engine   Engine
	Official Official
	Store    Store
	Now      func() time.Time
	Log      func(string, ...any)

	mu       sync.Mutex
	s        State
	message  string
	running  bool // the engine is up, as far as we know
	since    time.Time
	deadline time.Time
	trying   bool // undecided: true while the new side has its turn
	turns    int
	lookup   time.Time
	lookups  int
	place    int
	target   *wire.Settings // of the tunnel that was started last, as the server gave them
	rules    Rules          // in place
	problem  string         // why Windows did not take the latest ones
	partly   string         // what is missing although it did take them
	gaveUp   bool           // the file that came last did not work
	flow     flow
	dead     bool // the server took what was sent, and nothing came back
	exit     exitState
	share    shareState
	peers    peersState
	names    namesState
}

func (m *Machine) save() error {
	err := m.Store.Save(m.s)
	if err != nil {
		m.Log("the state could not be saved: %v", err)
	}
	return err
}

func (m *Machine) base() string {
	if m.s.Current != nil {
		return Active
	}
	return Idle
}

func (m *Machine) say(format string, a ...any) {
	m.message = fmt.Sprintf(format, a...)
	m.Log("%s", m.message)
}

// Start loads the state after a restart and decides how to go on.
func (m *Machine) Start() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.Store.Load()
	if err != nil {
		return err
	}
	if m.s = s; s.Phase == "" {
		m.s.Phase = Idle
	}
	if m.s.Current != nil && m.s.Agreed == nil {
		agreed := m.s.Current.Settings
		m.s.Agreed = &agreed
	}
	m.s.Key = ""
	switch m.s.Phase {
	case Prepared: // the old tunnel was never stopped
		m.s.New, m.s.Phase = nil, m.base()
	case Testing:
		m.say("The PC restarted during the test, so the old connection comes back.")
		m.s.Phase = Restoring
	case Confirming: // the server may or may not have confirmed
		m.s.Phase = Undecided
	}
	if m.s.First {
		m.deadline = m.Now().Add(TestTime)
	}
	// A change on trial was never proven. That is no refusal, so the next sync may try it again.
	// While disconnected it was not tried at all: it keeps its trial for the next Connect.
	if m.s.Backup != nil && m.s.Want {
		m.revert()
		m.s.Refused = nil
	}
	m.protect(true) // before the server is even looked for; also when nothing is wanted: what a service before this one kept has to go
	return m.save()
}

// up starts a tunnel and notes when. The rules are there before the running one stops.
func (m *Machine) up(p Profile) error {
	m.since, m.lookup, m.lookups = m.Now(), m.Now(), 0
	m.flow, m.dead = flow{}, false
	m.target = &p.Settings
	if m.s.Current != nil && p.Settings.Server == m.s.Current.Settings.Server {
		m.place = 0 // the saved address is the one being tried
	}
	m.protect(false)
	err := m.Engine.Up(m.beside(p))
	m.running = err == nil
	m.protect(true)
	if err != nil {
		m.Log("the tunnel did not start: %v", err)
	}
	return err
}

// start is up for something the person asked for: a failure is said, not only logged. Each tick
// tries again, and takes the sentence away once it works.
func (m *Machine) start(p Profile) {
	if m.up(p) != nil {
		m.say(notStarted)
	}
}

const notStarted = "The VPN could not be started. It tries again by itself."

// These are said while the server stays silent. A device that was turned off on the server looks just
// like a server that is down, so both are named, and so is the way to get the normal internet back.
const (
	NoAnswer = "Your server does not answer, so the internet is on hold. This PC may be turned off there, or restart the server on your hosting " +
		"company's website. Disconnect gives this PC its normal internet back, without the VPN."
	NoNetworks = "Your server does not answer, so your own networks are out of reach. This PC may be turned off there, or restart the server on your " +
		"hosting company's website."
)

// giveUp forgets a file that never worked: a VPN that is not there must not take the internet away. What it replaced is
// back as it was, on or off.
func (m *Machine) giveUp() {
	next, text := State{Phase: Idle}, "The server did not answer, so the VPN is off again. The internet works as before."
	if m.s.Before != nil {
		next, text = *m.s.Before, "The new server did not answer, so the VPN from before is back."
	}
	next.Block, next.LeaksAllowed = m.s.Block, m.s.LeaksAllowed
	m.s, m.place, m.gaveUp = next, 0, true
	m.exit.next, m.exit.lost = time.Time{}, false
	m.say("%s", text)
	_ = m.save() // if not, the next start does this again
	if m.s.Want {
		m.start(*m.s.Current)
	} else {
		m.down()
	}
}

func (m *Machine) down() {
	m.running, m.target = false, nil
	if err := m.Engine.Down(); err != nil {
		m.Log("the tunnel did not stop cleanly: %v", err)
	}
	m.protect(true)
}

func (m *Machine) answers(s wire.Settings) bool {
	if s.Check == "" {
		at, _, _ := m.Engine.Stats()
		return !at.IsZero() && !at.Before(m.since)
	}
	a, err := netip.ParsePrefix(s.Addresses[0])
	return err == nil && m.Engine.Answers(a.Addr().String(), s.Check)
}

func final(p Profile) Profile {
	if len(p.Settings.Final) > 0 {
		p.Settings.Addresses, p.Settings.Final = p.Settings.Final, nil
	}
	return p
}

// Tick does the next step. The service calls it every second.
func (m *Machine) Tick() {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch m.s.Phase {
	case Idle:
	case Prepared:
		m.s.Phase = Testing
		if m.save() != nil { // without a note on disk nothing is stopped
			m.s.Phase, m.s.New = m.base(), nil
			m.say("The VPN settings could not be saved, so nothing was changed.")
			return
		}
		m.deadline = m.Now().Add(TestTime)
		if m.s.Old != nil && !m.s.OldDone {
			if err := m.Official.Stop(*m.s.Old); err != nil {
				m.restore("The old WireGuard tunnel could not be stopped.")
				return
			}
		}
		if err := m.up(*m.s.New); err != nil {
			m.restore("The new VPN connection could not be started.")
		}
	case Testing:
		if m.answers(m.s.New.Settings) {
			m.s.Phase, m.deadline = Confirming, m.Now().Add(ConfirmTime)
			if m.save() != nil {
				m.restore("The VPN settings could not be saved.")
				return
			}
			m.say("The new connection works. Asking the server to confirm.")
		} else if m.Now().After(m.deadline) {
			m.restore("The server did not answer through the new connection.")
		}
	case Confirming:
		if m.Now().After(m.deadline) {
			m.s.Phase, m.deadline, m.trying = Undecided, time.Time{}, false
			m.say("The server's answer was lost. Finding out which key it uses.")
			_ = m.save()
		}
	case Undecided:
		m.undecided()
	case Restoring:
		m.restoring()
	case Active:
		m.active()
	}
	m.tendExit()
	m.tendShare()
	m.tendNames()
	m.tendPeers()
	m.protect(false)
}

// restore leaves the new tunnel and goes back to what worked.
func (m *Machine) restore(why string) {
	m.say("%s The old connection comes back.", why)
	m.s.Phase = Restoring
	_ = m.save()
	m.restoring()
}

func (m *Machine) startOld() error {
	if m.s.Current != nil {
		if !m.s.Want {
			m.down()
			return nil
		}
		return m.up(*m.s.Current)
	}
	m.down()
	if m.s.Old != nil {
		return m.Official.Start(*m.s.Old)
	}
	return nil
}

func (m *Machine) restoring() {
	if m.Now().Before(m.lookup) {
		return
	}
	if err := m.startOld(); err != nil {
		m.lookup = m.Now().Add(5 * time.Second)
		m.Log("[warn] the old connection did not start, trying again: %v", err)
		return
	}
	m.lookup = time.Time{}
	m.s.New = nil
	m.s.Phase = m.base()
	if m.s.Current == nil {
		m.s.Old = nil
	}
	_ = m.save()
}

func (m *Machine) undecided() {
	// Disconnected: neither key is tried, and the question stays open until Connect.
	if m.s.Current != nil && !m.s.Want {
		if m.running {
			m.down()
		}
		m.deadline, m.trying = time.Time{}, false
		return
	}
	alone := m.s.Current == nil && m.s.Old == nil // a new PC: there is no old side to go back to
	if m.deadline.IsZero() || m.Now().After(m.deadline) {
		m.turns++
		m.trying, m.deadline = !m.trying || alone && m.turns < 20, m.Now().Add(TurnTime)
		if m.trying {
			if m.s.Old != nil && !m.s.OldDone {
				if err := m.Official.Stop(*m.s.Old); err != nil {
					m.Log("the old tunnel did not stop: %v", err)
				}
			}
			_ = m.up(final(*m.s.New))
		} else if err := m.startOld(); err != nil {
			m.Log("the old connection did not start: %v", err)
		}
		return
	}
	if m.trying {
		if m.running && m.answers(final(*m.s.New).Settings) {
			m.accept()
		}
		return
	}
	// The old key works only when the server did not confirm the new one.
	if alone || m.answersOld() {
		m.say("The server did not take the new key.")
		m.s.New, m.s.Phase = nil, m.base()
		if m.s.Current == nil {
			m.s.Old = nil
		}
		_ = m.save()
	}
}

func (m *Machine) answersOld() bool {
	s := final(*m.s.New).Settings
	if m.s.Current != nil {
		s = m.s.Current.Settings
	}
	return m.answers(s)
}

// accept makes the new tunnel the one in use.
func (m *Machine) accept() {
	p := final(*m.s.New)
	agreed := p.Settings
	if !m.knows(agreed.Server) {
		m.s.Exit, m.s.Share, m.s.Names = &ExitProfile{}, nil, nil // that was agreed with the server before
	}
	m.s.Current, m.s.Agreed, m.s.New, m.s.Phase = &p, &agreed, nil, Active
	m.s.Backup = nil // these settings were just tested
	m.s.Want, m.s.Imported, m.s.First, m.s.Before, m.s.Back, m.s.Refused = true, false, false, nil, nil, nil
	m.say("Connected with this PC's own key.")
	_ = m.save()
}

func (m *Machine) revert() {
	m.s.Refused = &m.s.Current.Settings
	p := Profile{Private: m.s.Current.Private, Settings: *m.s.Backup}
	m.s.Current, m.s.Backup = &p, nil
	m.running = false
}

func (m *Machine) places() []wire.Place {
	s := m.s.Current.Settings
	list := []wire.Place{s.Server}
	if s.Next != nil && *s.Next != s.Server {
		list = append(list, *s.Next)
	}
	if m.s.Back != nil && !slices.Contains(list, *m.s.Back) {
		list = append(list, *m.s.Back)
	}
	for _, way := range m.s.Ways { // the same server, found without its name or at its other address
		if !slices.ContainsFunc(list, func(p wire.Place) bool { return p.Endpoint == way }) {
			list = append(list, wire.Place{Endpoint: way, PublicKey: s.Server.PublicKey})
		}
	}
	return list
}

func (m *Machine) active() {
	if m.s.Old != nil && !m.s.OldDone {
		if err := m.Official.Manual(*m.s.Old); err != nil {
			m.Log("the old tunnel still starts with Windows, trying again: %v", err)
		} else {
			m.s.OldDone = true
			_ = m.save()
		}
	}
	if !m.s.Want {
		if m.running {
			m.down()
		}
		return
	}
	now := m.Now()
	if !m.running {
		if m.s.First && now.After(m.deadline) {
			m.giveUp()
			return
		}
		if !m.since.IsZero() && now.Sub(m.since) < 5*time.Second {
			return
		}
		// The address being tried stays the one in use; one that does not even start makes way for the next.
		p, places := *m.s.Current, m.places()
		m.place %= len(places)
		p.Settings.Server = places[m.place]
		if m.up(p) != nil {
			m.place = (m.place + 1) % len(places)
		} else if m.message == notStarted {
			m.message = ""
		}
		return
	}
	at, rx, tx := m.Engine.Stats()
	m.dead = m.flow.dead(now, rx, tx)
	if !at.IsZero() && now.Sub(at) < StaleAfter && !at.Before(m.since) && !m.dead {
		m.lookups = 0
		if m.message == NoAnswer || m.message == NoNetworks {
			m.message = ""
		}
		if m.s.First {
			m.s.First, m.s.Before = false, nil
			_ = m.save()
		}
		if places := m.places(); m.place < len(places) && m.place > 0 {
			back := m.s.Current.Settings.Server
			m.s.Current.Settings.Server = places[m.place]
			m.s.Back, m.place = &back, 0
			m.Log("the server answers at its other address, which is used from now on")
			_ = m.save()
		}
		if m.s.Backup == nil {
			return
		}
		proven := m.s.Current.Settings.Check == "" || m.answers(m.s.Current.Settings)
		late := now.Sub(m.since) > ConfirmTime
		// A new server address that shakes hands stays: going back to the old one could cut the VPN.
		if proven || late && m.s.Current.Settings.Server != m.s.Backup.Server {
			m.s.Backup = nil
			_ = m.save()
			return
		}
		if !late {
			return
		}
	}
	if m.s.First && now.After(m.deadline) {
		m.giveUp()
		return
	}
	if m.s.Backup != nil && now.Sub(m.since) > ConfirmTime {
		m.say("The server's new settings did not work, so the ones before are used again.")
		m.revert()
		_ = m.save()
		_ = m.up(*m.s.Current)
		return
	}
	quiet := m.dead || at.IsZero() && now.Sub(m.since) >= AnswerTime || m.lookups >= 1 && now.Sub(m.lookup) >= AnswerTime
	if e := m.goes(); quiet && !m.s.First && (e == nil || e.Private == "") { // else the internet works without it
		if text := map[bool]string{true: NoAnswer, false: NoNetworks}[m.s.Current.Settings.Full()]; m.message != text {
			m.say("%s", text)
		}
	}
	// A new tunnel gets a moment for its first handshake. Shorter when the server has other addresses to go on with.
	wait, tries := LookupEvery, triesAPlace
	if len(m.s.Ways) > 0 {
		wait, tries = AnswerTime, 1
	}
	if now.Sub(m.lookup) < wait || (at.IsZero() && now.Sub(m.since) < wait) {
		return
	}
	m.lookup = now
	if m.lookups++; m.lookups <= tries {
		err := m.Engine.Lookup()
		if err != nil {
			m.Log("[warn] the server's name was not found: %v", err)
		}
		if err == nil || len(m.s.Ways) == 0 {
			return
		}
	}
	places := m.places()
	if len(places) < 2 {
		m.lookups = 0
		return
	}
	m.place = (m.place + 1) % len(places)
	p := *m.s.Current
	p.Settings.Server = places[m.place]
	m.Log("no answer: trying another address of the server")
	if err := m.up(p); err != nil {
		m.Log("the VPN could not be brought up at the other address: %v", err)
	}
}

// connected is whether the internet, or what else belongs in the VPN, goes out now.
func (m *Machine) connected() bool {
	if m.goes() != nil {
		return m.exitAnswers()
	}
	if !m.running {
		return false
	}
	at, _, _ := m.Engine.Stats()
	return !at.IsZero() && m.Now().Sub(at) < StaleAfter && !at.Before(m.since) && !m.dead
}

var errBusy = errors.New("The VPN is being changed. Try again in a minute.")

// Handle answers one message from the tray.
func (m *Machine) Handle(r wire.Request) wire.Response {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out wire.Response
	fail := func(err error) wire.Response {
		m.Log("%s refused: %v", r.Op, err)
		return wire.Response{Error: err.Error(), Status: m.status()}
	}
	calm := m.s.Phase == Idle || m.s.Phase == Active
	switch r.Op {
	case wire.OpStatus:
	case wire.OpNewKey:
		if !calm {
			return fail(errBusy)
		}
		private, public, err := m.Engine.NewKey()
		if err != nil {
			return fail(err)
		}
		m.s.Key, out.PublicKey, m.message = private, public, ""
	case wire.OpSwitch:
		if !calm {
			return fail(errBusy)
		}
		if m.s.Key == "" {
			return fail(errors.New("There is no new key yet."))
		}
		if err := r.Settings.Validate(); err != nil {
			return fail(err)
		}
		if r.Settings.Check == "" {
			return fail(errors.New("The server did not say how to test the connection."))
		}
		if m.s.Current == nil {
			old, err := m.Official.Find(r.Settings.Server.PublicKey)
			if err != nil {
				return fail(err)
			}
			m.s.Old, m.s.OldDone = old, false
		} else if wider := r.Settings.Wider(m.s.Agreed, &m.s.Current.Settings); len(wider) > 0 && !r.Widen {
			return wire.Response{Wider: wider, Status: m.status()}
		}
		m.s.New = &Profile{Private: m.s.Key, Settings: *r.Settings}
		m.s.Key, m.s.Phase = "", Prepared
		if err := m.save(); err != nil {
			m.s.New, m.s.Phase = nil, m.base()
			return fail(errors.New("The VPN settings could not be saved."))
		}
	case wire.OpConfirm:
		if m.s.Phase != Confirming {
			return fail(errBusy)
		}
		p := final(*m.s.New)
		m.accept()
		if err := m.up(p); err != nil {
			m.say("The VPN is confirmed and starts again in a moment.")
		}
	case wire.OpRefuse:
		if m.s.Phase != Testing && m.s.Phase != Confirming {
			return fail(errBusy)
		}
		m.restore("The server refused the new key.")
	case wire.OpApply:
		// While disconnected nothing is on trial yet, so a newer change may take its place.
		if m.s.Phase != Active || m.s.Backup != nil && m.s.Want {
			return fail(errBusy)
		}
		if err := r.Settings.Validate(); err != nil {
			return fail(err)
		}
		n, cur := *r.Settings, m.s.Current.Settings
		n.Final, n.PresharedKey = nil, cur.PresharedKey
		if n.Server.PublicKey != cur.Server.PublicKey {
			return fail(errors.New("The server has another key now. It has to announce that first."))
		}
		if same(n, cur) || m.s.Refused != nil && same(n, *m.s.Refused) {
			break
		}
		next := m.s
		if wider := n.Wider(m.s.Agreed, &cur); len(wider) > 0 {
			if !r.Widen {
				return wire.Response{Wider: wider, Status: m.status()}
			}
			agreed := *m.s.Agreed
			agreed.Allowed = append(slices.Clone(agreed.Allowed), n.Allowed...)
			agreed.DNS = append(slices.Clone(agreed.DNS), n.DNS...)
			next.Agreed = &agreed
		}
		onlyNext := cur
		onlyNext.Next = n.Next
		quiet := same(n, onlyNext) // only the announcement changed: nothing to restart
		if n.Server != cur.Server {
			next.Back = &cur.Server
		}
		if n.Full() && !cur.Full() && next.Exit == nil { // the server gets the internet only when that is asked and answered
			next.Exit = &ExitProfile{}
		}
		if !quiet && next.Backup == nil { // the last proven settings stay the way back
			next.Backup = &cur
		}
		next.Current = &Profile{Private: m.s.Current.Private, Settings: n}
		next.Refused = nil
		if err := m.Store.Save(next); err != nil {
			m.Log("the state could not be saved: %v", err)
			return fail(errors.New("The VPN settings could not be saved."))
		}
		m.s = next
		m.message = ""
		if !quiet && m.s.Want {
			m.start(*m.s.Current)
		}
	case wire.OpImport:
		// While a key is being changed nothing may take its place; an open question may never end by
		// itself when that server is gone, so there it may.
		replace := r.Replace && (m.s.Phase == Active || m.s.Phase == Undecided)
		switch {
		case m.s.Phase == Idle || replace:
		case r.Replace:
			return fail(errBusy)
		default:
			return fail(errors.New("This PC already has a VPN connection here."))
		}
		if err := errors.Join(wire.Key(r.PrivateKey), r.Settings.Validate()); err != nil {
			return fail(err)
		}
		if old, err := m.Official.Find(r.Settings.Server.PublicKey); err != nil || old != nil {
			return fail(errors.New("The WireGuard app is connected to this server. Disconnect it there first, so the key is not used twice."))
		}
		if replace && m.s.Old != nil && !m.s.OldDone { // it may have its turn right now
			if err := m.Official.Stop(*m.s.Old); err != nil {
				m.Log("the old tunnel did not stop: %v", err)
				return fail(errors.New("The old WireGuard tunnel could not be stopped."))
			}
		}
		// Only the choices of the person and the official app's tunnel stay from before.
		before, agreed := m.s, *r.Settings
		kept := before.Before // a file that never worked is not worth keeping, what it replaced is
		if replace && before.Phase == Active && !before.First {
			was := before
			kept = &was
		}
		m.s = State{Phase: Active, Want: true, Imported: true, First: true, Exit: &ExitProfile{}, Block: before.Block, LeaksAllowed: before.LeaksAllowed, DirectOff: before.DirectOff,
			Current: &Profile{Private: r.PrivateKey, Settings: *r.Settings}, Agreed: &agreed, Old: before.Old, OldDone: before.OldDone, Before: kept}
		if err := m.save(); err != nil {
			m.s = before
			return fail(errors.New("The VPN settings could not be saved."))
		}
		m.message, m.place, m.turns, m.trying, m.gaveUp = "", 0, 0, false, false
		m.peers.want = nil // those are of the VPN before
		m.Log("connecting with a new file or link, replacing: %v", replace)
		m.start(*m.s.Current)
		m.tendExit() // the one of the VPN before
		m.deadline = m.Now().Add(TestTime)
	case wire.OpUp, wire.OpDown:
		// An open key question must not keep a PC with its own connection from disconnecting.
		open := m.s.Phase == Undecided && m.s.Current != nil
		if m.s.Phase != Active && !open {
			return fail(errBusy)
		}
		m.s.Want, m.message = r.Op == wire.OpUp, ""
		if err := m.save(); err != nil {
			m.message = "The choice could not be saved, so a restart forgets it."
		}
		if m.s.Want {
			m.Log("connecting: the person asked for it")
		} else {
			m.Log("disconnected: the person asked for it")
		}
		m.exit.next, m.exit.lost = time.Time{}, false
		switch {
		case !m.s.Want:
			m.tendExit()
			m.down()
		case open:
			m.deadline, m.trying = time.Time{}, false // the next tick tries the new key
		default:
			m.start(*m.s.Current)
			m.deadline = m.Now().Add(TestTime) // only a file that has not worked yet looks at it
		}
	case wire.OpExitKey:
		private, public, err := m.Engine.NewKey()
		if err != nil {
			return fail(err)
		}
		m.exit.key, out.PublicKey = private, public
	case wire.OpExit:
		if m.s.Phase != Active {
			return fail(errBusy)
		}
		if err := m.setExit(r.Exit); err != nil {
			return fail(err)
		}
	case wire.OpShare:
		if err := m.setShare(r.On, r.Link); err != nil {
			return fail(err)
		}
	case wire.OpExitNode:
		if err := m.setExitNode(r.On); err != nil {
			return fail(err)
		}
	case wire.OpPeers:
		m.setPeers(r.Peers)
	case wire.OpDirect:
		m.s.DirectOff = !r.On
		if !r.On {
			m.setPeers(nil) // at once. When it is on again, whoever follows the server names them
		}
		if m.save() != nil {
			return fail(errors.New("The choice could not be saved, so a restart forgets it."))
		}
	case wire.OpNames:
		if err := wire.GoodNames(r.Names, r.Ending); err != nil {
			return fail(err)
		}
		if err := wire.GoodWays(r.Ways); err != nil {
			return fail(err)
		}
		if err := m.setNames(r.Names, r.Ways); err != nil {
			return fail(err)
		}
	case wire.OpNetworks:
		if err := m.setNetworks(r.Networks); err != nil {
			return fail(err)
		}
	case wire.OpBlock:
		m.s.Block = r.On
		if err := m.choice(r.On); err != nil {
			return fail(err)
		}
	case wire.OpLeaks:
		m.s.LeaksAllowed = !r.On
		if err := m.choice(r.On); err != nil {
			return fail(err)
		}
	case wire.OpForget:
		// Never restart the old tunnel once the server may have confirmed the new key
		// (including PCs that switched over earlier and still hold Old in state.json).
		var old *OldTunnel
		if m.s.Current == nil && !m.s.OldDone && m.s.Phase != Active && m.s.Phase != Confirming && m.s.Phase != Undecided {
			old = m.s.Old
		}
		empty := State{Phase: Idle}
		if err := m.Store.Save(empty); err != nil {
			m.Log("the state could not be saved: %v", err)
			return fail(errors.New("The saved VPN settings could not be removed."))
		}
		m.s, m.message, m.peers.want = empty, "", nil
		m.down()
		if old != nil {
			if err := m.Official.Start(*old); err != nil {
				m.Log("the old WireGuard connection did not start: %v", err)
			}
		}
	default:
		return fail(errors.New("unknown request"))
	}
	m.tendShare()
	m.tendNames()
	out.Status = m.status()
	return out
}

// choice saves one of the two switches and does it at once.
func (m *Machine) choice(on bool) error {
	saved := m.save()
	m.protect(false)
	switch {
	case on && m.problem != "":
		return errors.New("Windows did not take the protection rules, so they are not in place. The app keeps trying. " + m.problem)
	case saved != nil:
		return errors.New("The choice could not be saved, so a restart forgets it.")
	}
	return nil
}

func same(a, b wire.Settings) bool {
	place := func(p *wire.Place) wire.Place {
		if p == nil {
			return wire.Place{}
		}
		return *p
	}
	return slices.Equal(a.Addresses, b.Addresses) && slices.Equal(a.DNS, b.DNS) && slices.Equal(a.Allowed, b.Allowed) &&
		a.MTU == b.MTU && a.Keepalive == b.Keepalive && a.Server == b.Server && a.Check == b.Check && place(a.Next) == place(b.Next)
}

func (m *Machine) status() *wire.Status {
	st := &wire.Status{Phase: m.s.Phase, Connected: m.connected(), Want: m.s.Want, Block: m.s.Block,
		Imported: m.s.Imported, GaveUp: m.gaveUp, Silent: m.message == NoAnswer || m.message == NoNetworks, Message: m.message, OldDone: m.s.OldDone, Protection: m.protection()}
	if m.s.Current != nil {
		st.Server = m.s.Current.Settings.Server.Endpoint
	}
	if m.s.Old != nil {
		st.Old = m.s.Old.Service
	}
	stats, on := m.Engine.Stats, m.running
	st.LAN, _ = m.Engine.Home()
	st.Share = m.shareStatus()
	st.Names, st.NamesProblem = m.s.Names, m.names.problem
	st.Peers, st.Direct, st.Ways = m.peers.want, m.peers.direct, m.s.Ways
	_, st.Reaches = m.Engine.(Direct)
	st.DirectOff, st.PeersOld = m.s.DirectOff, len(m.peers.want) > 0 && m.Now().Sub(m.peers.told) >= time.Minute
	st.Local = m.peers.here
	if e := m.goes(); e != nil {
		st.Networks = e.Exit.Networks
		st.Exit, st.Waiting, st.ExitLost = e.Exit.Name, e.Exit.Name == "", m.exit.lost || e.Exit.Name != "" && e.Private == ""
		if e.Private != "" {
			stats, on = m.Engine.ExitStats, m.exit.on
		}
	}
	if on {
		at, rx, tx := stats()
		if st.Rx, st.Tx = rx, tx; !at.IsZero() {
			st.Handshake = at.Unix()
		}
	}
	return st
}

// Stop ends the tunnel, for an update, an uninstall or a service that is stopped by hand. The state on disk stays as it is,
// and so do the rules of a person who wants to be connected: without a tunnel they let nothing through. Only Disconnect opens.
func (m *Machine) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.endShare()
	if err := m.Engine.Names(nil); err != nil {
		m.Log("the names of the other devices could not be taken away: %v", err)
	}
	m.names = namesState{}
	if m.exit.on {
		m.Engine.ExitDown()
		m.exit.on = false
	}
	m.down() // sets the rules once more, for no tunnel
}

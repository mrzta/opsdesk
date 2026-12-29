package ui

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"wintray/brand"
	"wintray/internal/core"
	"wintray/internal/desk/link"
	"wintray/internal/safe"
	"wintray/internal/toast"
	"wintray/internal/vpn/win"
	"wintray/internal/vpn/wire"
)

// setupRun joins the setup window's model to the server and the service. Everything in it
// belongs to the UI thread; the work itself runs beside it and comes back through post.
type setupRun struct {
	m      setupModel
	win    *setupWindow // nil: a key is replaced quietly, and there was no question yet
	cancel context.CancelFunc
	answer chan bool
	turn   int  // answers for an earlier turn are too late
	asking bool // the server is being asked

	typed    core.Settings // the address and certificate that were typed or accepted
	secret   string        // the typed code or token
	conf     *wire.Settings
	private  string
	imported bool // the service has the file
	replace  bool // the person agreed that it takes the place of the VPN that is here
	replaced bool // so the sign-in for the server before goes too
	wanted   bool // the person opened it to move the VPN
	join     bool // the page of the server in typed gives the settings: somebody typed its name and signed in
}

// openSetup opens the one setup window, or brings the open one to the front.
func openSetup(state *appState, kind setupKind, auto bool) {
	if r := state.setup; r != nil {
		if r.win == nil {
			r.show(state)
		} else {
			r.win.toFront()
		}
		return
	}
	r := &setupRun{m: setupModel{Kind: kind, Auto: auto}, typed: state.settings, wanted: kind == moveVPN && !auto}
	r.m.Address = state.settings.Address
	state.setup = r
	switch kind {
	case newPC:
		r.show(state)
	case fromFile:
		r.m.Page = pageInput
		r.file(state)
	default:
		r.do(state, r.m.Look())
	}
}

// connectPC starts connecting this PC. With nothing set up yet that is the app window's own first page,
// which takes a new server's link or an address; otherwise it is the setup window.
func connectPC(state *appState) {
	if state.setup == nil && state.later != "" && !state.vpn.status.There() {
		openLater(state)
		return
	}
	if state.setup == nil && state.winFail == "" && !hasToken(state) && state.vpn.seen && !state.vpn.status.There() {
		showWindow(state)
		if h := state.win; h != nil && h.desk != nil && h.desk.Settings().Address == "" {
			return
		}
	}
	openSetup(state, newPC, false)
}

// show draws the model, and makes the window the first time.
func (r *setupRun) show(state *appState) {
	if state.setup != r {
		return
	}
	if r.win == nil {
		if r.win = newSetupWindow(func(button int) {
			if state.setup == r {
				r.do(state, r.m.Press(button))
			}
		}); r.win == nil {
			r.close(state)
			return
		}
		modal.Add(1) // an update waits until the window is closed
		r.win.set(idAddress, r.typed.Address)
	}
	r.win.show(r.m.View())
}

// close ends the setup window. The app stays for its own window; only a PC that cannot show one
// has nothing to do next to the clock without a token.
func (r *setupRun) close(state *appState) {
	if state.setup != r {
		return
	}
	state.setup = nil
	r.turn++
	if r.cancel != nil {
		r.cancel()
	}
	if r.win != nil {
		r.win.close()
		modal.Add(-1)
	}
	if !hasToken(state) && state.winFail != "" {
		postQuit.Call(0)
	}
}

// toStart shows the first page again, for a PC that was just disconnected.
func (r *setupRun) toStart(state *appState) {
	if r.cancel != nil {
		return // the work goes on and ends by itself
	}
	r.turn++
	r.m, r.typed, r.secret = setupModel{Kind: newPC}, state.settings, ""
	r.show(state)
}

func hasToken(state *appState) bool {
	if state.settings.Address == "" {
		return false
	}
	token, err := state.vault.Load(state.settings.Address)
	return err != nil || token != ""
}

func (r *setupRun) do(state *appState, act setupAction) {
	switch act {
	case actClose:
		account := r.m.Code && r.m.Page == pageDone && !r.m.Account
		r.close(state)
		if account {
			showWindow(state)
			if state.win != nil && state.win.desk != nil {
				state.win.showAdmin()
				state.win.desk.Retry() // the page may have been waiting for the VPN
			}
		}
		return
	case actNotNow:
		state.settings.NoVPNSetup = true
		if err := core.SaveSettings(state.settings); err != nil {
			appLog("setup: \"Not now\" was not saved, so the window may open again: %v", err)
		}
		r.close(state)
		return
	case actSubmit:
		r.submit(state)
	case actFile:
		r.file(state)
		return
	case actLook:
		r.look(state)
	case actWork:
		r.work(state)
	case actCancel:
		r.cancel()
	case actYes, actNo:
		if r.m.Ask == askCert {
			r.certificate(state, act == actYes)
			return
		}
		if r.m.Ask == askReplace {
			if act == actYes {
				r.replace, r.replaced, r.m.Agreed = true, true, r.m.Route
				r.work(state)
				break
			}
			if !r.m.Back { // nothing was typed here
				r.close(state)
				return
			}
			r.conf, r.private, r.typed = nil, "", state.settings
			r.m = setupModel{Kind: newPC, Address: state.settings.Address}
			break
		}
		if r.answer != nil {
			r.answer <- act == actYes // it has room for one
			r.answer = nil
		}
		r.m.Page = pageWorking
	case actApps:
		openInstalledApps()
	case actLeaks, actKill:
		r.protect(state, act)
	}
	r.show(state)
}

// protect turns one of the two switches. The window shows what the service answers.
func (r *setupRun) protect(state *appState, act setupAction) {
	p := r.m.Service.Protection
	q := wire.Request{Op: wire.OpLeaks, On: !p.DNS}
	if act == actKill {
		q = wire.Request{Op: wire.OpBlock, On: !p.Kill}
	}
	go func() {
		defer safe.Catch(appLog, "setup protection", func(err error) {
			r.tell(state, func() { r.m.Problem = err.Error() })
		})
		out, err := ask(q)
		r.tell(state, func() {
			if r.m.Problem = ""; err != nil {
				r.m.Problem = sentence(err.Error())
			}
			if out.Status != nil {
				state.vpn.status, r.m.Service = out.Status, out.Status
			}
		})
	}()
}

// later runs f on the UI thread if the window still waits for this turn.
func (r *setupRun) later(state *appState, turn int, f func()) {
	post(state, func() {
		if state.setup == r && r.turn == turn {
			f()
		}
	})
}

// look asks the server about this PC. While it is not connected this repeats by itself.
func (r *setupRun) look(state *appState) {
	if r.asking {
		return
	}
	client, err := tokenClient(state)
	if err != nil {
		r.m.Kind = r.m.typed()
		r.m.Page = pageInput
		return
	}
	r.asking = true
	r.turn++
	turn := r.turn
	go func() {
		defer safe.Catch(appLog, "setup look", func(err error) {
			post(state, func() { r.asking = false })
			r.later(state, turn, func() {
				r.m.Page, r.m.Failed, r.m.Problem = pageFailed, oldUntouched, err.Error()
				r.show(state)
			})
		})
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		found := lookAt(ctx, client)
		post(state, func() { r.asking = false })
		r.later(state, turn, func() {
			act := r.m.Looked(found)
			if found.status != nil {
				state.status = found.status
				if state.update.Link != core.Live && !state.vpn.changing.Load() {
					restartClient(state) // it may be in a long wait after failures
				}
			}
			r.do(state, act)
			if r.m.Page == pageOffline {
				r.again(state)
			}
		})
	}()
}

func (r *setupRun) again(state *appState) {
	turn := r.turn
	time.AfterFunc(5*time.Second, func() {
		r.later(state, turn, func() {
			if r.m.Page == pageOffline {
				r.look(state)
			}
		})
	})
}

func (r *setupRun) certificate(state *appState, yes bool) {
	if !yes && r.secret != "" {
		r.m.Page, r.m.Problem = pageInput, "The certificate was not accepted, so nothing was sent to that server."
		r.show(state)
		return
	}
	if !yes {
		r.close(state)
		return
	}
	if r.secret != "" { // for the server that was just typed
		r.typed.PinSHA256 = r.m.Cert
		r.connect(state)
		r.show(state)
		return
	}
	if err := trustCertificate(state, r.m.Cert); err != nil {
		r.m.Page, r.m.Problem = pageFailed, err.Error()
		r.show(state)
		return
	}
	r.do(state, r.m.Look())
}

// submit uses what was typed.
func (r *setupRun) submit(state *appState) {
	address, secret := strings.TrimSpace(r.win.typed(idAddress)), strings.TrimSpace(r.win.typed(idCode))
	r.m.Problem = ""
	if wire.IsCode(address) { // pasted in the first field
		address, secret = "", address
	}
	for _, text := range []string{address, secret} {
		if link.Is(text) {
			r.link(state, text)
			return
		}
	}
	if wire.IsCode(secret) {
		r.newServer(state, secret, "")
		return
	}
	if address == "" || secret == "" {
		r.m.Problem = missing(address, secret)
		return
	}
	if !sameAddress(address, r.typed.Address) {
		r.typed.PinSHA256 = ""
	}
	r.typed.Address, r.m.Address, r.secret = address, address, secret
	r.connect(state)
}

// missing says which of the two boxes is still empty.
func missing(address, secret string) string {
	switch {
	case address == "" && secret == "":
		return "Fill in both boxes, or paste the link from your server in either one."
	case address == "":
		return "Type the server address too."
	}
	return "Type the one-time code or app token too."
}

// newServer takes the code that a new server's installer showed: a VPN file, the server's address and its
// certificate in one. There is no account yet, so no token follows.
// origin is the server's address outside its VPN when the app is signed in there already, or "".
func (r *setupRun) newServer(state *appState, code, origin string) {
	s, private, address, cert, err := wire.ParseCode(code)
	if err != nil {
		r.m.Problem = sentence(err.Error())
		return
	}
	r.win.forget()
	r.conf, r.private = s, private
	if r.m.Account = origin != ""; r.m.Account {
		address = origin
	}
	r.typed.Address, r.typed.PinSHA256, r.m.Address = address, cert, address
	r.m.Kind, r.m.Page, r.m.At, r.m.Code, r.m.Back = fromFile, pageReady, stepInstalled, true, true
	r.m.Route, r.m.Agreed = s, nil
	if state.vpn.status.There() {
		r.m.Page, r.m.Ask = pageAsk, askReplace
	}
}

// link hands a new server's link to the app's own window, which opens it.
func (r *setupRun) link(state *appState, text string) {
	if r.win.forget(); state.winFail != "" {
		r.m.Problem = "The app's window cannot open on this PC. Open the link in your browser."
		return
	}
	r.close(state)
	showWindow(state)
	if h := state.win; h != nil && h.desk != nil {
		h.admin = true
		h.desk.Connect(text)
		h.layout()
	}
}

// laterCode is where the VPN of a new server's link waits, with the other secrets: it holds this PC's key, and nobody has the
// link any more. It goes once a VPN is on or another server is set up.
const laterCode = "a new server's link"

func keepLater(state *appState, code string) {
	if code == state.later {
		return
	}
	err := state.vault.Delete(laterCode)
	if code != "" {
		err = state.vault.Save(laterCode, code)
	}
	if err != nil {
		appLog("setup: the VPN of the link was not kept or removed: %v", err)
	}
	state.later = code
}

// openLater asks again whether the VPN that waits may be turned on.
func openLater(state *appState) {
	origin := ""
	if h := state.win; h != nil && h.desk != nil && h.desk.Settings().SignedIn {
		origin = h.desk.Settings().Address
	}
	openCode(state, state.later, origin)
}

// openCode opens the setup window with a new server's code from the app's own window. The code is kept before anything is asked.
func openCode(state *appState, code, origin string) {
	if _, _, _, _, err := wire.ParseCode(code); err == nil && !state.vpn.status.There() {
		keepLater(state, code)
	}
	openSetup(state, newPC, false)
	r := state.setup
	if r == nil || r.win == nil || r.cancel != nil || r.m.Page != pageInput {
		return // it is busy with something else, and is in front now
	}
	r.m.Problem = ""
	r.newServer(state, code, origin)
	r.m.Back = false // nothing was typed here
	r.show(state)
}

// connect tries the typed address. A code is only sent once the certificate is trusted.
func (r *setupRun) connect(state *appState) {
	back := func(text string) {
		r.m.Page, r.m.At, r.m.Problem = pageInput, stepConnected, text
	}
	client, err := core.New(r.typed, r.secret)
	if err != nil {
		back(err.Error())
		return
	}
	code := core.JoinCode(r.secret)
	if code != "" && r.m.Kind == fromFile {
		back("With a file, an app token is needed here. A one-time code is for a PC without a file.")
		return
	}
	if r.m.Kind == moveVPN {
		r.m.Kind = newPC
	}
	r.m.Page, r.m.At = pageLooking, stepConnected
	r.turn++
	turn := r.turn
	go func() {
		defer safe.Catch(appLog, "setup connect", func(err error) {
			r.later(state, turn, func() {
				back(err.Error())
				r.show(state)
			})
		})
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		var st *core.Status
		var err error
		if code != "" {
			err = client.Reach(ctx)
		} else {
			st, err = client.Check(ctx)
		}
		r.later(state, turn, func() {
			var cert *core.CertError
			switch {
			case errors.As(err, &cert):
				r.m.Looked(look{kind: lookCert, cert: cert.SHA256})
			case errors.Is(err, core.ErrRefused):
				back(brand.This.Name + " does not accept this token. Check it, or make a new one.")
			case err != nil:
				back("The server did not answer at this address. Let its TCP port, usually 8090, in on your hosting company's website, under Firewall. " + sentence(err.Error()))
			case code != "":
				r.do(state, actWork)
				return
			default:
				r.connected(state, st)
				return
			}
			r.show(state)
		})
	}()
}

// connected saves a token that works, and goes on with the VPN when this PC can have it here.
func (r *setupRun) connected(state *appState, st *core.Status) {
	if err := saveConnection(state, r.typed, r.secret, st); err != nil {
		r.m.Page, r.m.Problem = pageInput, err.Error()
		r.show(state)
		return
	}
	r.secret, r.m.Alone, r.m.FileKey = "", false, false
	r.win.forget()
	ask := state.settings
	ask.NoVPNSetup = ask.NoVPNSetup && !r.wanted
	switch {
	case r.m.Kind == fromFile:
		r.do(state, r.m.Look())
	case opensItself(ask, st, true, win.Installed(), win.Installed(), state.vpn.status):
		r.m.Kind, r.m.Auto = moveVPN, true
		r.do(state, r.m.Look())
	default:
		showBalloon(state, "Connected to "+brand.This.Name, "The icon next to the clock shows whether the VPN is on.")
		r.close(state)
	}
}

// joinTyped gives this PC the VPN of a server whose name was typed and where somebody is signed in now, as the phone does. That
// is what "Connect" was pressed for, so only a VPN of another server that is here already is a question.
func joinTyped(state *appState, to core.Settings) {
	if state.setup != nil || !state.vpn.seen || !win.Installed() || state.vpn.changing.Load() {
		return
	}
	st, here := state.vpn.status, serverInVPN()
	go func() {
		same := false
		_ = safe.Do(appLog, "compare servers", func() {
			same = st.There() && sameServer(st.Server, to.Address, here, net.DefaultResolver.LookupHost)
		})
		post(state, func() {
			if same || state.setup != nil {
				return
			}
			r := &setupRun{typed: to, join: true, m: setupModel{Kind: fromFile, Code: true, Account: true, At: stepInstalled, Address: to.Address}}
			state.setup = r
			if state.vpn.status.There() {
				r.m.Page, r.m.Ask = pageAsk, askReplace
				r.show(state)
				return
			}
			r.do(state, actWork)
		})
	}()
}

// sameServer says whether the page at origin is of the server that the VPN's endpoint is. here is its address inside the VPN.
func sameServer(endpoint, origin, here string, lookup func(context.Context, string) ([]string, error)) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return true
	}
	at, _, _ := net.SplitHostPort(endpoint)
	page := u.Hostname()
	if strings.EqualFold(page, at) || page == here {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pages, _ := lookup(ctx, page)
	ends, _ := lookup(ctx, at)
	return len(pages) == 0 || slices.ContainsFunc(pages, func(a string) bool { return a == here || slices.Contains(ends, a) })
}

// fromPage asks the server's page for the settings of a new device.
func (r *setupRun) fromPage(state *appState) {
	r.m.Page, r.m.At, r.m.Problem = pageLooking, stepInstalled, ""
	r.turn++
	turn := r.turn
	name, _ := os.Hostname()
	if h := state.win; h != nil && h.desk != nil {
		ask, _ := json.Marshal(map[string]string{"device": name})
		h.desk.PostDesktop(string(ask))
	}
	time.AfterFunc(30*time.Second, func() {
		r.later(state, turn, func() { r.given(state, "", "Your server did not make a connection for this PC in time.") })
	})
}

// given takes the page's answer. Nobody else asks for one, so any other is dropped.
func (r *setupRun) given(state *appState, conf, said string) {
	if !r.join || r.conf != nil || r.m.Page != pageLooking {
		return
	}
	r.turn++
	if said == "" {
		s, private, err := wire.ParseConf(conf)
		if err != nil {
			said = "The settings that your server gave are not valid: " + err.Error()
		}
		r.conf, r.private, r.m.Route, r.m.Agreed = s, private, s, s
	}
	if said != "" {
		r.conf, r.m.Route, r.m.Page, r.m.Failed, r.m.Problem = nil, nil, pageFailed, oldUntouched, sentence(said)
		appLog("[warn] setup: no device for this PC: %s", said)
		r.show(state)
		return
	}
	r.do(state, actWork)
}

// file lets the person choose a WireGuard file and shows what it would send through the VPN.
func (r *setupRun) file(state *appState) {
	owner := uintptr(0)
	if r.win != nil {
		owner = r.win.hwnd
	}
	s, private, err := chooseConf(owner)
	switch {
	case state.setup != r:
		return
	case err != nil:
		r.m.Kind, r.m.Page, r.m.Problem = newPC, pageInput, "The file was not used: "+sentence(err.Error())
	case s == nil && r.win == nil:
		r.close(state)
		return
	case s == nil:
	default:
		r.conf, r.private = s, private
		r.m.Back = r.win != nil
		r.m.Kind, r.m.Page, r.m.At, r.m.Problem = fromFile, pageReady, stepInstalled, ""
		r.m.Route, r.m.Agreed = s, nil
		if state.vpn.status.There() {
			r.m.Page, r.m.Ask = pageAsk, askReplace
		}
	}
	r.show(state)
}

// ensure puts the service there, with Windows' own question when it is needed. It waits for the
// person as long as it takes: no time limit runs meanwhile.
func (r *setupRun) ensure(state *appState) func() error {
	return func() error {
		if serviceAnswers() {
			return nil
		}
		return errors.New("The VPN part of " + brand.This.Name + " is not running. Restart the PC, or repair " +
			brand.This.Name + " in Windows' list of installed apps.")
	}
}

// tell changes the model from the work's side and draws it.
func (r *setupRun) tell(state *appState, f func()) {
	post(state, func() {
		if state.setup != r {
			return
		}
		if f(); r.win != nil {
			r.show(state)
		}
	})
}

// work starts the run that fits: the file first, otherwise this PC's own key.
func (r *setupRun) work(state *appState) {
	if r.join && r.conf == nil {
		r.fromPage(state)
		return
	}
	if state.vpn.changing.Swap(true) {
		r.m.Page, r.m.Failed, r.m.Problem = pageFailed, oldUntouched, "The VPN is being changed right now. Try again in a minute."
		return
	}
	r.m.Work()
	r.turn++
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	if r.m.Kind == fromFile && !r.imported {
		state.vpn.replaced = true // this window does that
		ensure, conf, private, saved, replace := r.ensure(state), r.conf, r.private, state.settings.Address, r.replace
		if h := state.win; saved == "" && h != nil && h.desk != nil {
			saved = h.desk.Settings().Address // the window can know one that the rest of the app does not
		}
		go func() {
			// After a fault the window must not stay on "working" with the VPN marked as changing.
			defer safe.Catch(appLog, "vpn import", afterFault(state, func(err error) {
				r.faulted(state, err, oldOff, nil)
			}))
			r.importFile(ctx, state, ensure, conf, private, saved, replace)
		}()
		return
	}
	job := &vpnJob{ask: win.Ask, ensure: r.ensure(state), agreed: r.m.Agreed, service: r.m.Kind == fromFile || r.win == nil,
		step:     func(id stepID) { r.tell(state, func() { r.m.At = id }) },
		final:    func() { r.tell(state, func() { r.m.Final = true }) },
		settling: func() { r.tell(state, func() { r.m.Undo = true }) },
		question: func(ctx context.Context, kind askKind, s *wire.Settings, wider []string) bool {
			answer := make(chan bool, 1)
			post(state, func() {
				if state.setup != r || ctx.Err() != nil {
					answer <- false
					return
				}
				r.answer = answer
				r.m.Asked(kind, s, wider)
				r.show(state)
				if r.win != nil {
					r.win.toFront()
				}
			})
			select {
			case yes := <-answer:
				return yes
			case <-ctx.Done():
				return false
			}
		},
		// Connections made through the old tunnel are of no use after it.
		replacing: func() { post(state, func() { stopClient(state); pushWindow(state) }) },
	}
	settings, vault, typed, code := state.settings, state.vault, r.typed, core.JoinCode(r.secret)
	saved := func() (*core.Client, error) {
		token, err := vault.Load(settings.Address)
		if err != nil || token == "" {
			return nil, errors.New("There is no saved token.")
		}
		return core.New(settings, token)
	}
	inside := func(reply *core.VPNReply) core.Settings {
		return core.Settings{Address: reply.Base, PinSHA256: reply.Cert}
	}
	if r.m.Kind == newPC {
		job.agreed = nil
		job.prepare = func(ctx context.Context, key string) (*core.VPNReply, error) {
			client, err := core.New(typed, code)
			if err != nil {
				return nil, err
			}
			return client.VPNJoin(ctx, key, code)
		}
		job.confirm = func(ctx context.Context, reply *core.VPNReply, key string) error {
			client, err := core.New(inside(reply), reply.Token)
			if err != nil {
				return &core.VPNError{Text: err.Error()}
			}
			return client.VPNConfirm(ctx, key)
		}
	} else {
		job.prepare = func(ctx context.Context, key string) (*core.VPNReply, error) {
			client, err := saved()
			if err != nil {
				return nil, &core.VPNError{Text: err.Error()}
			}
			return client.VPNPrepare(ctx, key)
		}
		// It only counts through the new connection, where no name can be looked up yet: so to the server's own address
		// there. A proxy at the saved address has another certificate than the server, which WireGuard proves here.
		job.confirm = func(ctx context.Context, reply *core.VPNReply, key string) error {
			client, err := saved()
			if err != nil {
				return &core.VPNError{Text: err.Error()}
			}
			client.At(reply.Settings.Check)
			err = client.VPNConfirm(ctx, key)
			var cert *core.CertError
			token, _ := vault.Load(settings.Address)
			if errors.As(err, &cert) {
				if client, err = core.New(core.Settings{Address: "https://" + reply.Settings.Check, PinSHA256: cert.SHA256}, token); err == nil {
					err = client.VPNConfirm(ctx, key)
				}
			}
			return err
		}
		// This call is only answered for a PC that comes from its own VPN address.
		job.reach = func(ctx context.Context) error {
			client, err := saved()
			if err == nil {
				_, err = client.VPNSettings(ctx)
			}
			return err
		}
	}
	go func() {
		var res vpnResult
		err := safe.Call(appLog, "vpn setup", func() error { res = job.run(ctx); return nil })
		post(state, func() {
			if err != nil {
				r.faulted(state, err, oldOpen, inside)
				return
			}
			r.ended(state, res, inside)
		})
	}()
}

// faulted ends a run that stopped on a fault in this app. The service keeps going by itself: once
// it had the new settings (Final), it is told as "sent" so the window does not claim nothing changed.
func (r *setupRun) faulted(state *appState, err error, sent oldState, inside func(*core.VPNReply) core.Settings) {
	res := vpnResult{err: err, old: oldUntouched}
	if r.m.Final || r.m.Undo {
		res.old = sent
	}
	if inside != nil {
		r.ended(state, res, inside)
		return
	}
	state.vpn.changing.Store(false)
	r.cancel, r.answer = nil, nil
	if state.setup != r {
		return
	}
	act, _ := r.m.Ended(res)
	r.do(state, act)
}

// ended puts everything in order after a run, also when the window is gone.
func (r *setupRun) ended(state *appState, res vpnResult, inside func(*core.VPNReply) core.Settings) {
	state.vpn.changing.Store(false)
	r.cancel, r.answer = nil, nil
	if res.err == nil {
		state.vpn.status = res.status
	}
	if res.err == nil && r.m.Kind == newPC {
		if err := saveConnection(state, inside(res.reply), res.reply.Token, nil); err != nil {
			res.err, res.old = errors.New("The VPN works, but the app's token could not be saved. "+err.Error()), oldNone
		}
		if r.secret = ""; r.win != nil {
			r.win.forget()
		}
		tendExit(state)
	} else if state.session == nil {
		restartClient(state)
	}
	if state.setup != r {
		return
	}
	act, note := r.m.Ended(res)
	if r.win == nil { // a key that was replaced quietly
		title, text := "VPN connected", "This PC now uses its own key."
		if res.err != nil {
			title, text = "VPN key not replaced", res.err.Error()
		}
		showBalloon(state, title, text)
		act = actClose
	} else if note != "" {
		showBalloon(state, vpnTitle, note)
	}
	r.do(state, act)
	switch {
	case state.setup != r: // closed
	case r.m.Page == pageOffline:
		r.again(state)
	default:
		r.win.toFront()
	}
}

// importFile starts the VPN with the person's file and waits for the first answer. Without one the service goes back to
// what was there: the PC keeps the VPN or the internet it had. saved is the address of the server that the app knows.
func (r *setupRun) importFile(ctx context.Context, state *appState, ensure func() error, s *wire.Settings, private, saved string, replace bool) {
	res, elsewhere := vpnResult{old: oldUntouched}, false
	res.err = ensure()
	if res.err == nil && ctx.Err() != nil {
		res.err = errCancelled
	}
	if res.err == nil {
		res = bring(ask, wire.Request{Op: wire.OpImport, Settings: s, PrivateKey: private, Replace: replace},
			func() { r.tell(state, func() { r.m.At, r.m.Final = stepFile, true }) }, func() { time.Sleep(time.Second) })
		elsewhere = res.err == nil && (replace || gone(saved, s))
	}
	if errors.Is(res.err, errReplace) { // the window did not know of it yet
		post(state, func() {
			state.vpn.changing.Store(false)
			r.cancel = nil
			r.tell(state, func() { r.m.Page, r.m.Ask = pageAsk, askReplace })
		})
		return
	}
	if res.err != nil {
		appLog("[warn] setup: the VPN was not set up: %v", res.err)
	}
	post(state, func() {
		state.vpn.changing.Store(false)
		r.cancel = nil
		if state.setup != r {
			return
		}
		if res.err != nil {
			act, _ := r.m.Ended(res)
			r.do(state, act)
			return
		}
		keepLater(state, "")
		r.imported, r.private, r.m.Final = true, "", false
		r.m.Agreed, r.m.Service, state.vpn.status = s, res.status, res.status
		defer tendExit(state)
		if h := state.win; h != nil && (!r.m.Code || r.m.Account) {
			h.showClient("") // its VPN, not the page that connects a PC
		}
		if r.m.Code {
			if err := saveServer(state, r.typed, r.replaced); err != nil {
				r.m.Problem = sentence("The VPN works, but the server's address could not be saved. " + err.Error())
			} else if r.join {
				r.close(state) // the window behind says that it is on
				return
			}
			r.m.Page = pageDone
			r.show(state)
			return
		}
		if elsewhere { // the window finds the page of the new server through its VPN
			if err := saveServer(state, core.Settings{}, true); err != nil {
				appLog("[warn] setup: the server before was not forgotten: %v", err)
			}
		}
		if hasToken(state) {
			r.do(state, r.m.Look())
			return
		}
		// The VPN works. Signing in to a server as well is a choice, not a step.
		r.m.Page, r.m.FileKey, r.m.Alone = pageDone, true, true
		r.show(state)
	})
}

// replaceKey gives a PC that runs with a file's key its own one. It is quiet unless the server
// wants more than was agreed: then the window opens with that question.
func replaceKey(state *appState) {
	r := &setupRun{m: setupModel{Kind: moveVPN}, typed: state.settings}
	state.setup = r
	r.work(state)
	if r.m.Page == pageFailed {
		state.setup = nil
	}
}

// seenVPN runs after each look at the service, every few seconds.
func seenVPN(state *appState) {
	if r := state.setup; r != nil && r.win != nil {
		was := r.m.View()
		r.m.Service = state.vpn.status
		if r.m.Seen(state.vpn.status); !reflect.DeepEqual(was, r.m.View()) {
			r.show(state)
		}
	}
	if st := state.vpn.status; !state.vpn.seen && quietStartup() && st != nil && st.Phase == "active" && !st.Want {
		show(state, VPNOff.Place, toast.Note{ID: "vpn-off", Group: "tray", Title: VPNOff.Title, Body: VPNOff.Body})
	}
	state.vpn.seen = true
	if h := state.win; state.session == nil && state.vpn.status.There() && (h == nil || !h.wiping) {
		restartClient(state) // no token: this PC speaks for itself
	}
	if h := state.win; h != nil && h.desk != nil && serverThere(state.vpn.status) && h.desk.Settings().Address == "" {
		h.desk.Find(serverInVPN())
	}
	offerSetup(state)
}

// offerSetup opens the window by itself, once, after an install or update from a download.
func offerSetup(state *appState) {
	if !state.installed || !state.vpn.seen || state.setup != nil || state.vpn.changing.Load() ||
		!opensItself(state.settings, state.status, state.update.Link == core.Live, win.Installed(), win.Installed(), state.vpn.status) {
		return
	}
	state.installed = false
	openSetup(state, moveVPN, true)
}

// tokenClient is a fresh client: connections made through the old tunnel are of no use.
func tokenClient(state *appState) (*core.Client, error) {
	token, err := state.vault.Load(state.settings.Address)
	if err != nil || token == "" {
		return nil, errors.New("There is no saved token.")
	}
	return core.New(state.settings, token)
}

func restartClient(state *appState) {
	if state.settings.Address == "" {
		return
	}
	if token, err := state.vault.Load(state.settings.Address); err == nil && (token != "" || state.vpn.status.There()) {
		startClient(state, token)
	}
}

// serverClient asks the server with the token, or as this PC itself when there is none.
func serverClient(settings core.Settings, token string) (*core.Client, error) {
	if token == "" {
		return core.NewDevice(settings, serverInVPN)
	}
	return core.New(settings, token)
}

// gone says whether the saved server was only there in a VPN that this PC no longer has: its address is a private one that
// the new VPN does not name, and nothing answers there.
func gone(saved string, s *wire.Settings) bool {
	u, err := url.Parse(saved)
	if err != nil {
		return false
	}
	at, err := netip.ParseAddr(u.Hostname())
	if err != nil || !at.IsPrivate() || at.String() == s.Check || slices.Contains(s.DNS, at.String()) {
		return false
	}
	c, err := net.DialTimeout("tcp", u.Host, 5*time.Second)
	if err == nil {
		_ = c.Close()
	}
	return err != nil
}

// saveServer keeps the address and certificate of a new server, and opens it in the app's window.
// replaced: the person agreed that the sign-in for the server before is deleted.
func saveServer(state *appState, to core.Settings, replaced bool) error {
	old, settings := state.settings, state.settings
	settings.Address, settings.PinSHA256 = to.Address, to.PinSHA256
	if err := core.SaveSettings(settings); err != nil {
		return err
	}
	stopClient(state) // it was for the server before
	state.settings, state.status = settings, nil
	// Two servers can have the same address inside their VPN, so after a replacement the token always goes.
	switch {
	case old.Address == "":
	case !replaced && sameAddress(old.Address, settings.Address):
		restartClient(state)
	default:
		if err := state.vault.Delete(old.Address); err != nil {
			appLog("setup: the token of the server before was not removed: %v", err)
		}
	}
	syncDeskAddress(state, settings.Address)
	return nil
}

// saveConnection keeps an address and token that work and connects with them. st may be nil: it comes with the first status.
func saveConnection(state *appState, to core.Settings, token string, st *core.Status) error {
	old := state.settings
	settings := core.Settings{Address: to.Address, PinSHA256: to.PinSHA256,
		NoAutoUpdate: old.NoAutoUpdate, FailedUpdate: old.FailedUpdate, NoStartup: old.NoStartup, NoVPNSetup: old.NoVPNSetup}
	if err := state.vault.Save(settings.Address, token); err != nil {
		return errors.New("The token could not be saved. " + err.Error())
	}
	if err := core.SaveSettings(settings); err != nil {
		return err
	}
	keepLater(state, "")
	state.settings = settings
	syncDeskAddress(state, settings.Address)
	if st != nil || old.Address != settings.Address {
		state.status = st
	}
	if old.Address != "" && !sameAddress(old.Address, settings.Address) {
		if err := state.vault.Delete(old.Address); err != nil {
			appLog("setup: the token of the server before was not removed: %v", err)
		}
	}
	startClient(state, token)
	return nil
}

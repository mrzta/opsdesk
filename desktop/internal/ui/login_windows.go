package ui

import (
	"context"
	"errors"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/windows/registry"

	"wintray/brand"
	"wintray/internal/core"
	"wintray/internal/desk/address"
	"wintray/internal/desk/invitation"
	"wintray/internal/desk/probe"
	"wintray/internal/safe"
	"wintray/internal/vpn/wire"
	webwindow "wintray/internal/window"
)

// login is the page that connects this PC: first the server, then the name and the password that somebody gave the person.
type login struct {
	webwindow.Login
	at   string // the server that was found
	turn int    // answers for an earlier turn are too late
}

const loginPort = "8090"

// openLogin shows the page for another server than the one this PC has.
func openLogin(state *appState) {
	state.login = login{turn: state.login.turn + 1}
	state.login.Open = true
	showWindow(state)
}

// signInAgain shows it for the server that this PC has, which does not know this PC any more: it was set up again.
func signInAgain(state *appState) {
	u, err := url.Parse(state.settings.Address)
	if err != nil || u.Host == "" {
		openLogin(state)
		return
	}
	state.login = login{turn: state.login.turn + 1, at: state.settings.Address, Login: webwindow.Login{Open: true, Who: true, Server: u.Host}}
	showWindow(state)
}

// loginBack goes one step back: to the server, or to the VPN that is here.
func loginBack(state *appState) {
	l := &state.login
	if l.turn++; l.Who {
		l.Who, l.Busy, l.Problem = false, false, ""
		return
	}
	state.login = login{turn: l.turn}
}

func (state *appState) loginSays(problem string) {
	state.login.Busy, state.login.Problem = false, problem
}

// loginServer takes what was typed as the server.
func loginServer(state *appState, typed string) {
	l := &state.login
	if l.turn++; l.Busy || state.setup != nil {
		return
	}
	typed = strings.TrimSpace(typed)
	l.Problem = ""
	switch {
	case setupLink(typed) != "":
		openInBrowser(setupLink(typed))
		state.loginSays(loginLink)
		return
	}
	if link, ok, err := invitation.ReadLink(typed); err != nil {
		state.loginSays(err.Error())
		return
	} else if ok {
		lookAtLink(state, link, "")
		return
	}
	tries, err := address.Candidates(typed)
	if err != nil {
		state.loginSays(err.Error())
		return
	}
	l.Busy, l.Server = true, typed
	turn := l.turn
	go func() {
		defer safe.Catch(appLog, "look for the server", func(err error) { state.loginLater(turn, func() { state.loginSays(err.Error()) }) })
		at, problem := findOpsDesk(tries)
		state.loginLater(turn, func() {
			if l.Busy, l.Problem = false, problem; problem == "" {
				l.at, l.Who = at, true
			}
		})
	}()
}

// lookAtLink looks at the one-time link of an invitation, asks, and only then uses it up. pin is a certificate that the person said yes to.
func lookAtLink(state *appState, link invitation.Link, pin string) {
	l := &state.login
	l.turn++
	l.Busy, l.Problem = true, ""
	turn := l.turn
	pushWindow(state)
	go func() {
		defer safe.Catch(appLog, "invitation", func(err error) { state.loginLater(turn, func() { state.loginSays(err.Error()) }) })
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		var found invitation.Found
		var own string
		var err error
		if pin != "" {
			found, err = link.Look(ctx, pin)
		} else if found, pin, err = link.Known(ctx); errors.Is(err, invitation.ErrCertificate) {
			own = probe.Fingerprint(ctx, link.Origin)
		}
		state.loginLater(turn, func() {
			switch {
			case own != "":
				yes := askBox(certText(link.Origin, own), "Is this your server?", "Continue", "Cancel", true)
				state.loginLater(turn, func() {
					if state.loginSays(""); yes {
						lookAtLink(state, link, own)
					}
				})
			case err != nil:
				state.loginSays(sentence(err.Error()))
			default:
				yes := askBox(joinText(found, link.Origin), "Join this VPN?", "Join", "Cancel", false)
				state.loginLater(turn, func() {
					if state.loginSays(""); yes {
						joinLink(state, link, found, pin)
					}
				})
			}
		})
	}()
}

// joinLink uses the link up and connects.
func joinLink(state *appState, link invitation.Link, found invitation.Found, pin string) {
	l := &state.login
	if state.setup != nil {
		return
	}
	l.turn++
	l.Busy, l.Problem = true, ""
	turn := l.turn
	// Anybody can make an invitation, and chooses where its name leads to: only the same address with the same certificate is the server of now.
	same := state.vpn.status.There() && state.settings.Address == link.Origin && strings.EqualFold(strings.ReplaceAll(state.settings.PinSHA256, ":", ""), pin)
	pushWindow(state)
	go func() {
		defer safe.Catch(appLog, "join", func(err error) { state.loginLater(turn, func() { state.loginSays(err.Error()) }) })
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		j, err := joinWith(ctx, link, found, pin, machineID())
		post(state, func() { // also when the page went on: a password is shown only now
			if j.opened.Password != "" {
				tellBox(passwordText(link, j.opened), "Write your password down")
			}
			state.loginLater(turn, func() {
				if err != nil {
					appLog("[warn] join: %v", err)
					state.loginSays(sentence(err.Error()))
					return
				}
				s, private, err := wire.ParseConf(j.conf)
				if err != nil {
					state.loginSays("The settings that your server gave are not valid: " + sentence(err.Error()))
					return
				}
				l.Busy = false
				signedIn(state, j.where, s, private, same)
			})
		})
	}()
}

func (state *appState) loginLater(turn int, f func()) {
	post(state, func() {
		if state.login.turn == turn {
			f()
		}
	})
}

// loginPerson signs in, and connects.
func loginPerson(state *appState, name, password string) {
	l := &state.login
	if l.Busy || l.at == "" || state.setup != nil {
		return
	}
	if l.turn++; strings.TrimSpace(name) == "" || strings.TrimSpace(password) == "" {
		state.loginSays("Type your name and your password.")
		return
	}
	l.Busy, l.Problem, l.Name = true, "", strings.TrimSpace(name)
	turn, at, now, here := l.turn, l.at, state.vpn.status, serverInVPN()
	go func() {
		defer safe.Catch(appLog, "sign in", func(err error) { state.loginLater(turn, func() { state.loginSays(err.Error()) }) })
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		device, _ := os.Hostname()
		conf, where, err := core.SignIn(ctx, at, name, password, device, machineID())
		same := err == nil && now.There() && sameServer(now.Server, at, here, net.DefaultResolver.LookupHost)
		state.loginLater(turn, func() {
			if err != nil {
				appLog("[warn] login: %v", err)
				state.loginSays(sentence(err.Error()))
				return
			}
			s, private, err := wire.ParseConf(conf)
			if err != nil {
				state.loginSays("The settings that your server gave are not valid: " + sentence(err.Error()))
				return
			}
			l.Busy = false
			signedIn(state, where, s, private, same)
		})
	}()
}

// signedIn connects with the settings that the server gave. A VPN of another server that is here already is a question; one of
// the same server is only set up again.
func signedIn(state *appState, to core.Settings, s *wire.Settings, private string, same bool) {
	r := &setupRun{typed: to, join: true, conf: s, private: private, replace: same,
		m: setupModel{Kind: fromFile, Code: true, At: stepInstalled, Address: to.Address, Route: s, Agreed: s}}
	state.setup = r
	if state.vpn.status.There() && !same {
		r.m.Page, r.m.Ask = pageAsk, askReplace
		r.show(state)
		return
	}
	r.do(state, actWork)
}

// machineID is this PC's own number, which stays when the app is installed again. SignIn sends only a hash of it.
func machineID() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return ""
	}
	defer k.Close()
	id, _, _ := k.GetStringValue("MachineGuid")
	return id
}

// findServer looks for the server at the other end of the VPN while no address is known, as with a file: then the exit node can
// be chosen too. The VPN's own keys prove who answers there, so its certificate is kept without a question.
func findServer(state *appState) {
	host := serverInVPN()
	if host == "" || state.settings.Address != "" || time.Now().Before(state.findNext) {
		return
	}
	state.findNext = time.Now().Add(time.Minute)
	go func() {
		defer safe.Recover(appLog, "server in the VPN")
		ctx, cancel := context.WithTimeout(context.Background(), probe.Timeout+5*time.Second)
		defer cancel()
		at := "https://" + net.JoinHostPort(host, loginPort)
		pin := ""
		if f := probe.Check(ctx, at, ""); f != nil {
			if pin = probe.OwnCertificate(ctx, at); pin == "" {
				return
			}
		}
		post(state, func() {
			if state.settings.Address != "" || !serverThere(state.vpn.status) {
				return
			}
			state.settings.Address, state.settings.PinSHA256 = at, pin
			if err := core.SaveSettings(state.settings); err != nil {
				appLog("the server in the VPN was not saved: %v", err)
			}
			restartClient(state)
		})
	}()
}

// oldCode is where versions before 4.5 kept the VPN of a new server's link.
const oldCode = "a new server's link"

// removeOldPages takes away what the pages inside the app kept before version 4.5, a sign-in of the admin among it.
func removeOldPages() {
	local := os.Getenv("LOCALAPPDATA")
	if local == "" {
		return
	}
	if err := errors.Join(forgetPages(local+`\`+brand.This.Folder), core.NewVault().Delete(oldCode)); err != nil {
		appLog("[warn] the pages of the version before were not removed: %v", err)
	}
}

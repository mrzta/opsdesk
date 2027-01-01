package ui

import (
	"context"
	"time"

	"wintray/internal/core"
	"wintray/internal/safe"
	"wintray/internal/vpn/wire"
)

// tellLAN tells the server which network this PC offers, "" for none any more.
func tellLAN(settings core.Settings, network, key string, exit bool) (*core.LAN, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client, err := deviceClient(ctx, settings)
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()
	return client.ShareLAN(ctx, network, key, exit)
}

// heardLAN keeps the server's answer until it is asked again.
func (state *appState) heardLAN(lan *core.LAN) {
	if state.status != nil {
		now := *state.status
		now.Me.LAN = lan
		state.status = &now
	}
}

// setShare is the switch. A network that the server does not take is not offered by this PC either.
func setShare(state *appState, on bool) {
	if state.shareBusy {
		return
	}
	state.shareBusy, state.shareSaid = true, ""
	settings := state.settings
	go func() {
		defer safe.Catch(appLog, "share the network", afterFault(state, func(err error) {
			state.shareBusy = false
			tellBox(err.Error(), vpnTitle)
		}))
		out, err := ask(wire.Request{Op: wire.OpShare, On: on})
		var lan *core.LAN
		if err == nil && on {
			if lan, err = tellLAN(settings, out.Status.Share.Net, out.Status.Share.Key, out.Status.Share.Exit); err != nil {
				if back, no := ask(wire.Request{Op: wire.OpShare}); no == nil {
					out = back
				}
			}
		} else if err == nil {
			var late error
			if lan, late = tellLAN(shareLeft(settings, out.Status)); late != nil {
				appLog("share: the server was not told that it ended: %v", late) // tendShare does it later
			}
		}
		post(state, func() {
			state.shareBusy, state.shareNext = false, time.Time{}
			if out.Status != nil {
				state.vpn.status = out.Status
			}
			if lan != nil {
				state.heardLAN(lan)
			}
			tendShare(state)
			pushWindow(state)
			if err != nil {
				tellBox("The network is not shared. "+sentence(err.Error()), vpnTitle)
			}
		})
	}()
}

// tendShare brings the server's answer about the network, and the names, to the service, and to the server what it has missed.
func tendShare(state *appState) {
	live := state.update.Link == core.Live
	if state.shareBusy || !live || state.status == nil || time.Now().Before(state.shareNext) {
		return
	}
	step, networks := nextShareStep(state.status.Me.LAN, state.vpn.status), newNetworks(state.status, live, state.vpn.status)
	names, ending, other := newNames(state.status, live, state.vpn.status)
	if step == (shareStep{}) && networks == nil && !other {
		return
	}
	var ways []string
	if other {
		ways = newWays(state.status, state.vpn.status)
	}
	state.shareBusy, state.shareNext = true, time.Now().Add(10*time.Second)
	settings := state.settings
	go func() {
		defer safe.Catch(appLog, "shared network", afterFault(state, func(error) { state.shareBusy = false }))
		var out wire.Response
		var lan *core.LAN
		var err error
		if step.Offer {
			lan, err = tellLAN(settings, step.Net, step.Key, step.Exit)
		} else if step.Link != nil {
			out, err = ask(wire.Request{Op: wire.OpShare, On: true, Link: step.Link})
		}
		if networks != nil && err == nil {
			out, err = ask(wire.Request{Op: wire.OpNetworks, Networks: networks})
		}
		if other {
			told, no := ask(wire.Request{Op: wire.OpNames, Names: names, Ending: ending, Ways: ways})
			if told.Status != nil {
				out = told
			}
			if no != nil {
				appLog("names: %v", no)
			}
		}
		post(state, func() {
			state.shareBusy, state.shareSaid = false, ""
			if err != nil {
				state.shareSaid, state.shareNext = sentence(err.Error()), time.Now().Add(time.Minute)
				appLog("shared network: %v", err)
			}
			if lan != nil {
				state.shareNext = time.Time{}
				state.heardLAN(lan)
			}
			if out.Status != nil {
				state.vpn.status = out.Status
			}
			pushWindow(state)
		})
	}()
}

// tendPeers reaches the other devices without the server in between where that works: the server hears that this PC wants it, and the
// service which devices those are (share.go).
func tendPeers(state *appState) {
	step := nextPeersStep(state.status, state.update.Link == core.Live, state.vpn.status)
	if step == (peersStep{}) || state.peersBusy || time.Now().Before(state.peersNext) {
		return
	}
	state.peersBusy, state.peersNext = true, time.Now().Add(10*time.Second)
	settings, local, peers := state.settings, state.vpn.status.Local, state.status.Me.Peers
	go func() {
		defer safe.Catch(appLog, "other devices", afterFault(state, func(error) { state.peersBusy = false }))
		var out wire.Response
		var err error
		if step.Say {
			err = sayPeers(settings, step.On, local)
		}
		if step.Tell && err == nil {
			out, err = ask(wire.Request{Op: wire.OpPeers, Peers: peers})
		}
		post(state, func() {
			state.peersBusy = false
			if err != nil {
				state.peersNext = time.Now().Add(time.Minute)
				appLog("other devices without the server: %v", err)
			} else if step.Say && state.status != nil {
				state.status = saidPeers(state.status, step.On, local)
			}
			if out.Status != nil {
				state.vpn.status = out.Status
			}
		})
	}()
}

// setDirect is the switch for that in the settings. The service keeps the choice. The server hears a no from tendPeers, and a yes here:
// it may have an older no.
func setDirect(state *appState, on bool) {
	if state.vpn.status == nil {
		return
	}
	settings, local := state.settings, state.vpn.status.Local
	go func() {
		defer safe.Catch(appLog, "other devices, the switch", afterFault(state, func(error) {}))
		var out wire.Response
		var err error
		if on {
			err = sayPeers(settings, true, local)
		}
		if err == nil {
			out, err = ask(wire.Request{Op: wire.OpDirect, On: on})
		}
		post(state, func() {
			if err != nil {
				showBalloon(state, "Nothing has changed", err.Error())
			} else if on && state.status != nil {
				state.status = saidPeers(state.status, true, local)
			}
			if out.Status != nil {
				state.vpn.status = out.Status
			}
			state.peersNext = time.Time{}
			pushWindow(state)
		})
	}()
}

// sayPeers tells the server whether this PC wants to reach its other devices by itself, and where it is on its own network.
func sayPeers(settings core.Settings, on bool, local string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client, err := deviceClient(ctx, settings)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	return client.WantDirect(ctx, on, local)
}

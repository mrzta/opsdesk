package ui

import (
	"context"
	"time"

	"wintray/internal/core"
	"wintray/internal/safe"
	"wintray/internal/vpn/wire"
)

// tellLAN tells the server which network this PC offers, "" for none any more.
func tellLAN(settings core.Settings, network, key string) (*core.LAN, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client, err := deviceClient(ctx, settings)
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()
	return client.ShareLAN(ctx, network, key)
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
			if lan, err = tellLAN(settings, out.Status.Share.Net, out.Status.Share.Key); err != nil {
				if back, no := ask(wire.Request{Op: wire.OpShare}); no == nil {
					out = back
				}
			}
		} else if err == nil {
			var late error
			if lan, late = tellLAN(settings, "", ""); late != nil {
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

// allowNames is the person's yes to names whose ending is also a domain on the internet.
func allowNames(state *appState) {
	names, ending, _ := newNames(state.status, state.update.Link == core.Live, state.vpn.status)
	if len(names) > 0 {
		vpnRequest(state, wire.Request{Op: wire.OpNames, Names: names, Ending: ending, Widen: true})
	}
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
	state.shareBusy, state.shareNext = true, time.Now().Add(10*time.Second)
	settings := state.settings
	go func() {
		defer safe.Catch(appLog, "shared network", afterFault(state, func(error) { state.shareBusy = false }))
		var out wire.Response
		var lan *core.LAN
		var err error
		if step.Offer {
			lan, err = tellLAN(settings, step.Net, step.Key)
		} else if step.Link != nil {
			out, err = ask(wire.Request{Op: wire.OpShare, On: true, Link: step.Link})
		}
		if networks != nil && err == nil {
			out, err = ask(wire.Request{Op: wire.OpNetworks, Networks: networks})
		}
		if other {
			told, no := ask(wire.Request{Op: wire.OpNames, Names: names, Ending: ending})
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

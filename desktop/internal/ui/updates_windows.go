//go:build windows

package ui

import (
	"fmt"
	"time"

	"wintray/brand"
	"wintray/internal/safe"
	"wintray/internal/vpn/wire"
)

// updateNotice shows the notifications when an install starts and ends, and asks the person at
// the PC before restarting to finish. Server-requested restarts use the normal power action.
func updateNotice(state *appState, st *wire.Status) {
	if st == nil || st.Updates == nil {
		return
	}
	u := st.Updates
	v := &state.vpn
	active := u.State == "searching" || u.State == "downloading" || u.State == "installing"
	if active && u.Started != 0 && u.Started != v.updNotifiedStart {
		v.updNotifiedStart = u.Started
		if !state.localPageAloneInFront() {
			showBalloon(state, "Windows updates", brand.This.Name+" started installing Windows updates on this PC.", "")
		}
	}
	if active && u.Started != 0 && u.Started != v.updLoggedStart {
		v.updLoggedStart = u.Started
		state.logf("[info] update: installing Windows updates")
	}
	if (u.State == "done" || u.State == "failed") && u.Finished != 0 {
		if u.Finished != v.updLoggedEnd {
			v.updLoggedEnd = u.Finished
			if u.State == "failed" {
				state.logf("[error] update: Windows update failed: %s", u.Error)
			} else {
				text := fmt.Sprintf("%d Windows update(s) installed", u.Done)
				if u.Warning != "" {
					text += " with warning: " + u.Warning
				}
				state.logf("[info] update: %s", text)
			}
		}
	}
	if (u.State == "done" || u.State == "failed") && u.Finished != 0 && u.Finished != v.updNotifiedEnd {
		v.updNotifiedEnd = u.Finished
		if u.State == "failed" {
			showBalloon(state, "Windows update failed", u.Error, "")
			return
		}
		text := fmt.Sprintf("%d Windows update(s) installed.", u.Done)
		if u.Warning != "" {
			text += " " + u.Warning
		}
		if u.Warning != "" || !state.localPageAloneInFront() {
			showBalloon(state, "Windows updates", text, "")
		}
		if u.Reboot && v.rebootLater != u.Finished {
			answer := choiceDialog("Windows updates",
				"Restart to finish\n\nWindows needs a restart to finish installing updates. Restart this PC now? Save your work first.",
				"Restart now", "Later")
			if answer == 0 {
				safe.Go(appLog, "restart for updates", func() {
					err := state.manage.agent.Sys.Power(true, 60)
					if err != nil {
						appLog("updates: the restart was not started: %v", err)
					}
					post(state, func() {
						if err != nil {
							showBalloon(state, "Restart to finish", "Windows did not start the restart. Restart this PC yourself.", "")
							return
						}
						showBalloon(state, "Restart to finish", "Restarting in 1 minute. Save your work.", "")
					})
				})
			} else {
				v.rebootLater = u.Finished
			}
		}
	}
}

// avoid an unused import warning when time is only used in future edits
var _ = time.Second

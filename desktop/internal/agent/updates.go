package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"wintray/internal/core"
	"wintray/internal/safe"
	"wintray/internal/winupd"
)

// UpdateSource is Windows' update agent plus the VPN service's one update message. Tests
// replace it with a small stand-in.
type UpdateSource interface {
	// Read asks Windows Update what is waiting and the last 50 history events.
	Read(ctx context.Context, asked bool) (winupd.Record, error)
	// Service says whether the VPN service is there and its latest install progress.
	Service() (present bool, status *winupd.Progress)
	// Install sends the chosen update ids to the service.
	Install(ids []string) error
}

// Variables so tests can shorten them.
var (
	updatesFirst = 10 * time.Minute
	updatesEvery = 12 * time.Hour
	updatesPoll  = 5 * time.Second
)

var errNoUpdateService = errors.New("This PC does not run the VPN service, so install updates in Windows' own settings.")

// startUpdates starts the periodic reader and service-status reporter. It stops with ctx.
func (a *Agent) startUpdates(ctx context.Context) {
	if a.source() == nil {
		return
	}
	go safe.Loop(a.Log.Printf, "updates", ctx.Done(), func() { a.updatesLoop(ctx) })
}

func (a *Agent) updatesLoop(ctx context.Context) {
	first := time.NewTimer(updatesFirst)
	defer first.Stop()
	every := time.NewTicker(updatesEvery)
	defer every.Stop()
	poll := time.NewTicker(updatesPoll)
	defer poll.Stop()
	lastState := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-first.C:
			_, _ = a.checkUpdates(ctx, false) // it logs a failure itself
		case <-every.C:
			_, _ = a.checkUpdates(ctx, false)
		case <-poll.C:
			src := a.source()
			if src == nil {
				continue
			}
			present, st := src.Service()
			if !present || st == nil {
				continue
			}
			if err := a.postInstallStatus(ctx, present, st); err != nil {
				a.Log.Printf("updates: status not sent: %s", err)
				continue
			}
			active := st.State == "searching" || st.State == "downloading" || st.State == "installing"
			if lastState != "" && (lastState == "searching" || lastState == "downloading" || lastState == "installing") && !active &&
				(st.State == "done" || st.State == "failed") {
				safe.Go(a.Log.Printf, "updates after install", func() {
					select {
					case <-ctx.Done():
						return
					case <-time.After(2 * time.Second):
					}
					_, _ = a.checkUpdates(ctx, true) // it logs a failure itself
				})
			}
			lastState = st.State
		}
	}
}

// checkUpdates reads Windows Update and sends the record. asked skips the battery/metered guard.
func (a *Agent) checkUpdates(ctx context.Context, asked bool) (winupd.Record, error) {
	return a.checkUpdatesSend(ctx, asked, true)
}

// source makes the reader once: the agent and the window both ask for it.
func (a *Agent) source() UpdateSource {
	a.recordMu.Lock()
	defer a.recordMu.Unlock()
	if a.Updates == nil {
		a.Updates = NewUpdateSource(a.Log)
	}
	return a.Updates
}

// ReadUpdates reads Windows Update for the window. The record is sent only when send is true.
func (a *Agent) ReadUpdates(ctx context.Context, asked, send bool) (winupd.Record, error) {
	if a.source() == nil {
		return winupd.Record{}, errors.New("Windows Update is not available on this PC.")
	}
	return a.checkUpdatesSend(ctx, asked, send)
}

func (a *Agent) checkUpdatesSend(ctx context.Context, asked, send bool) (winupd.Record, error) {
	src := a.source()
	if src == nil {
		return winupd.Record{}, errors.New("Windows Update is not available on this PC.")
	}
	if asked {
		a.scanMu.Lock()
		defer a.scanMu.Unlock()
	} else if !a.scanMu.TryLock() {
		return winupd.Record{}, nil // a scan is already running
	} else {
		defer a.scanMu.Unlock()
	}
	rec, err := src.Read(ctx, asked)
	if err != nil {
		if winupd.IsSkipped(err) {
			a.Log.Printf("[warn] updates: %s", err)
		} else {
			a.Log.Printf("updates: the check failed: %s", err)
		}
		return winupd.Record{}, err
	}
	rec.Checked = time.Now().Unix()
	rec.OK = true
	rec.Error = ""
	rec.App = core.Version
	present, st := src.Service()
	rec.CanInstall = present
	rec.Install = st
	rec = winupd.Normalize(rec)
	a.recordMu.Lock()
	a.lastRecord, a.haveRecord = rec, true
	a.scans++
	a.recordMu.Unlock()
	if send {
		if err := a.postUpdates(ctx, rec); err != nil {
			a.Log.Printf("updates: record not accepted: %s", err)
		}
	}
	return rec, nil
}

// UpdateSnapshot returns the last Windows Update record read on this PC.
func (a *Agent) UpdateSnapshot() (winupd.Record, bool) {
	a.recordMu.Lock()
	defer a.recordMu.Unlock()
	if !a.haveRecord {
		return winupd.Record{}, false
	}
	return a.lastRecord, true
}

// InstallUpdates asks the VPN service to install these waiting update ids.
func (a *Agent) InstallUpdates(ctx context.Context, ids []string) error {
	clean, err := winupd.CleanIDs(ids)
	if err != nil {
		return err
	}
	src := a.source()
	if src == nil {
		return errNoUpdateService
	}
	if present, _ := src.Service(); !present {
		return errNoUpdateService
	}
	return src.Install(clean)
}

func (a *Agent) postUpdates(ctx context.Context, rec winupd.Record) error {
	raw, err := json.Marshal(map[string]any{"updates": rec})
	if err != nil {
		return err
	}
	return a.post(ctx, "/api/agent/updates", "application/json", raw)
}

// postInstallStatus reports the service's progress; a dropped VPN keeps retrying because the
// signature is only remembered after the server accepted it.
func (a *Agent) postInstallStatus(ctx context.Context, present bool, st *winupd.Progress) error {
	a.recordMu.Lock()
	sig := fmt.Sprintf("%v|%s|%d|%d|%s|%s|%v|%d|%d", present, st.State, st.Done, st.Total, st.Error, st.Warning, st.Reboot, st.Started, st.Finished)
	// Without a record of this run there is nothing to add the progress to: an empty one would
	// replace what the server has. The first check carries the progress.
	if sig == a.lastStatusSig || !a.haveRecord {
		a.recordMu.Unlock()
		return nil
	}
	a.lastRecord.App, a.lastRecord.CanInstall, a.lastRecord.Install = core.Version, present, st
	a.lastRecord = winupd.Normalize(a.lastRecord)
	rec, scans := a.lastRecord, a.scans
	a.recordMu.Unlock()
	if err := a.postUpdates(ctx, rec); err != nil {
		return err
	}
	a.recordMu.Lock()
	if scans == a.scans { // else a newer record came meanwhile: the next poll sends that one again
		a.lastStatusSig = sig
	}
	a.recordMu.Unlock()
	return nil
}

func (a *Agent) updatesCheck(ctx context.Context, _ *job) (any, string, error) {
	rec, err := a.checkUpdates(ctx, true)
	if err != nil {
		return nil, "", err
	}
	return rec, fmt.Sprintf("%d waiting", len(rec.Waiting)), nil
}

func (a *Agent) updatesInstall(_ context.Context, j *job) (any, string, error) {
	if len(j.Input) == 0 {
		return nil, "", errors.New("Choose at least one Windows update.")
	}
	var raw map[string]json.RawMessage
	if json.Unmarshal(j.Input, &raw) != nil || len(raw) != 1 || raw["ids"] == nil {
		return nil, "", errors.New("That request must carry only update ids.")
	}
	var in struct {
		IDs []string `json:"ids"`
	}
	if err := json.Unmarshal(raw["ids"], &in.IDs); err != nil {
		return nil, "", errors.New("The update ids could not be read.")
	}
	ids, err := winupd.CleanIDs(in.IDs)
	if err != nil {
		return nil, "", err
	}
	if err := a.InstallUpdates(context.Background(), ids); err != nil {
		return nil, "", err
	}
	return map[string]any{"started": true}, fmt.Sprintf("%d update(s)", len(ids)), nil
}

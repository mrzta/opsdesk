//go:build windows

package agent

import (
	"context"
	"errors"

	"wintray/internal/vpn/win"
	"wintray/internal/vpn/wire"
	"wintray/internal/winupd"
)

type windowsUpdateSource struct{ log *Log }

// NewUpdateSource is the real Windows update agent and VPN service.
func NewUpdateSource(log ...*Log) UpdateSource {
	var l *Log
	if len(log) > 0 {
		l = log[0]
	}
	return windowsUpdateSource{log: l}
}

func (s windowsUpdateSource) Read(ctx context.Context, asked bool) (winupd.Record, error) {
	logf := func(format string, a ...any) {
		if s.log != nil {
			s.log.Printf("updates: "+format, a...)
		}
	}
	return winupd.Read(ctx, asked, logf)
}

func (windowsUpdateSource) Service() (bool, *winupd.Progress) {
	if !win.Installed() {
		return false, nil
	}
	r, err := win.Ask(wire.Request{Op: wire.OpStatus})
	if err != nil || r.Status == nil {
		return false, nil
	}
	return true, r.Status.Updates
}

func (windowsUpdateSource) Install(ids []string) error {
	if !win.Installed() {
		return errNoUpdateService
	}
	r, err := win.Ask(wire.Request{Op: wire.OpUpdates, UpdateIDs: ids})
	if err != nil {
		return err
	}
	if r.Error != "" {
		return errors.New(r.Error)
	}
	return nil
}

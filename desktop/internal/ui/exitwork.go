package ui

import (
	"context"
	"errors"
	"time"

	"wintray/internal/core"
	"wintray/internal/vpn/wire"
)

// This file connects the PC to its exit node. It has no Windows calls, so that the order is tested: the service holds
// everything back before the server is asked for anything.

type exitServer interface {
	Check(context.Context) (*core.Status, error)
	DirectExit(ctx context.Context, exit, publicKey string) (*wire.Exit, string, error)
	CloseIdleConnections()
}

type exitWork struct {
	ask    func(wire.Request) (wire.Response, error) // the service; a no is an error
	server func(context.Context) (exitServer, error)
	held   func(*wire.Status) // nothing goes out from now on, which is shown at once
}

// connect makes this PC's own connection to an exit node: the key is made here and the server makes it known there.
// From the choice on nothing passes the server.
func (w exitWork) connect(ctx context.Context, exit string) (*wire.Status, error) {
	held, err := w.ask(wire.Request{Op: wire.OpExit, Exit: &wire.Exit{Name: exit}})
	if err != nil {
		return nil, err
	}
	w.held(held.Status)
	server, err := w.server(ctx)
	if err != nil {
		return nil, err
	}
	defer server.CloseIdleConnections()
	made, err := w.ask(wire.Request{Op: wire.OpExitKey})
	if err != nil {
		return nil, err
	}
	direct, _, err := server.DirectExit(ctx, exit, made.PublicKey)
	if err != nil {
		return nil, err
	}
	if direct == nil {
		return nil, errors.New("The server can't connect this PC straight to that exit node now.")
	}
	out, err := w.ask(wire.Request{Op: wire.OpExit, Exit: direct})
	return out.Status, err
}

// find asks the server where the internet of this PC goes and tells the service, which holds it back until then.
func (w exitWork) find(ctx context.Context) (string, *wire.Status, error) {
	server, err := w.server(ctx)
	if err != nil {
		return "", nil, err
	}
	defer server.CloseIdleConnections()
	exit, err := whereTo(server.Check(ctx))
	if err != nil {
		return "", nil, err
	}
	if exit != "" {
		st, err := w.connect(ctx, exit)
		return exit, st, err
	}
	out, err := w.ask(wire.Request{Op: wire.OpExit})
	return "", out.Status, err
}

// exitTimes says when this PC tries again to connect to its exit node, or to find out where the internet goes. It waits longer after
// each try. The window apps and the terminal app decide with it, so that they decide the same.
type exitTimes struct {
	next time.Time
	wait time.Duration
}

// due: try now, for the exit node that exitToMake named. settled: there is nothing to do, and nothing is on hold.
func (e *exitTimes) due(exit string, vpn *wire.Status, busy bool, now time.Time) (try, settled bool) {
	if exit == "" && (vpn == nil || !vpn.Waiting || !serverThere(vpn)) {
		e.wait = 0
		if vpn != nil && !vpn.OnHold() {
			e.next = time.Time{}
			return false, true
		}
		return false, false
	}
	return !busy && !now.Before(e.next), false
}

// tried counts one try: the next is later.
func (e *exitTimes) tried(exit string, now time.Time) {
	first, most := 30*time.Second, 5*time.Minute
	if exit == "" {
		first, most = 5*time.Second, time.Minute
	}
	e.wait = min(max(2*e.wait, first), most)
	e.next = now.Add(e.wait)
}

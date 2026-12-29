package ui

import (
	"context"
	"errors"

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

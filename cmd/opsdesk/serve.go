package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/mrzta/opsdesk/internal/config"
	"github.com/mrzta/opsdesk/internal/container"
	"github.com/mrzta/opsdesk/internal/core"
	"github.com/mrzta/opsdesk/internal/helper"
	"github.com/mrzta/opsdesk/internal/logs"
	"github.com/mrzta/opsdesk/internal/server"
)

// serve is the web interface. Told to stop, it finishes the requests and the work of the minute first.
func serve(cfg config.Config) error {
	if len(cfg.BindAddresses) == 0 {
		return errors.New("OPSDESK_VPN_BIND is empty: set space-separated LAN/VPN addresses (0.0.0.0 is refused)")
	}
	srv := server.New(cfg, helper.SocketClient{})
	secure, err := server.NewTLSConfig(cfg.TLSCertFile(), cfg.Path("tls/key.pem"))
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	handler := srv.Handler()
	pages := func(secure *tls.Config) *http.Server {
		s := &http.Server{
			Handler: handler, TLSConfig: secure,
			ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 64 << 10,
			ReadTimeout: 10 * time.Minute, WriteTimeout: 10 * time.Minute, // a backup on a slow line takes a while, but nobody holds a connection for ever
			IdleTimeout: 75 * time.Second, // a page that is open asks again and again: no new connection each time
		}
		s.RegisterOnShutdown(srv.EndStreams)
		return s
	}
	web, named := pages(secure), pages(srv.Domain.TLS(secure))
	failed, worked := make(chan error, 2*len(cfg.BindAddresses)), make(chan struct{})
	for _, host := range cfg.BindAddresses {
		l, err := container.Listen(net.JoinHostPort(host, strconv.Itoa(cfg.AppPort)))
		if err != nil {
			return err
		}
		go func() { failed <- web.ServeTLS(l, "", "") }()
	}
	if cfg.Domain != "" {
		doors := container.Doors()
		srv.Domain.Opened(len(doors) > 0)
		for _, l := range doors {
			go func() { failed <- named.ServeTLS(l, "", "") }()
		}
		go srv.Domain.Run(ctx)
	}
	go srv.Hidden.Run(ctx, func() netip.Addr { return core.OwnAddress(ctx, srv.OpContext) })
	go func() {
		defer close(worked)
		srv.RunJobs(ctx)
	}()
	logs.Notice("OpsDesk VPN %s started", cfg.Version)
	select {
	case <-ctx.Done():
	case err = <-failed:
		stop()
	}
	most, cancel := context.WithTimeout(context.Background(), container.AtMost)
	defer cancel()
	var ending sync.WaitGroup
	for _, s := range []*http.Server{web, named} {
		ending.Go(func() { _ = s.Shutdown(most) })
	}
	ending.Wait()
	select {
	case <-worked:
	case <-most.Done():
	}
	logs.Notice("OpsDesk VPN stopped")
	return err
}

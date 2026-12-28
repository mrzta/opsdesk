package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/mrzta/opsdesk/internal/config"
	"github.com/mrzta/opsdesk/internal/container"
	"github.com/mrzta/opsdesk/internal/helper"
	"github.com/mrzta/opsdesk/internal/logs"
	"github.com/mrzta/opsdesk/internal/server"
)

// serve is the web interface. Told to stop, it finishes the requests and the work of the minute first.
func serve(cfg config.Config, level string) error {
	if len(cfg.BindAddresses) == 0 {
		return errors.New("OPSDESK_VPN_BIND is empty: set space-separated LAN/VPN addresses (0.0.0.0 is refused)")
	}
	srv := server.New(cfg, helper.NewSocketClient(cfg.HelperSocket))
	keep := srv.Logs
	if cfg.Backend == "fake" { // the demo keeps no lines of its own
		keep = nil
	}
	defer logs.Start(keep, cfg.Version, level)()

	var secure *tls.Config
	if _, err := os.Stat(cfg.TLSCertFile()); err == nil {
		if secure, err = server.NewSNITLSConfig(cfg.TLSCertFile(), cfg.TLSKeyFile(), cfg.TLSZonesDir()); err != nil {
			return fmt.Errorf("failed to load TLS certificate: %w", err)
		}
	} else if cfg.Backend != "fake" {
		return fmt.Errorf("TLS certificate missing: %s", cfg.TLSCertFile())
	} else if err := validateFakeLoopbackBind(cfg.BindAddresses); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	web := &http.Server{
		Handler: srv.Handler(), TLSConfig: secure,
		ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 64 << 10,
		IdleTimeout: 75 * time.Second, // a page that is open asks again and again: no new connection each time
	}
	web.RegisterOnShutdown(srv.EndStreams)
	failed, worked := make(chan error, len(cfg.BindAddresses)), make(chan struct{})
	for _, host := range cfg.BindAddresses {
		l, err := listen(net.JoinHostPort(host, strconv.Itoa(cfg.AppPort)))
		if err != nil {
			return err
		}
		go func() {
			if secure != nil {
				failed <- web.ServeTLS(l, "", "")
			} else {
				failed <- web.Serve(l)
			}
		}()
	}
	go func() {
		defer close(worked)
		if cfg.Backend != "fake" {
			srv.RunJobs(ctx)
		}
	}()
	logs.Notice("OpsDesk VPN %s started", cfg.Version)
	var err error
	select {
	case <-ctx.Done():
	case err = <-failed:
		stop()
	}
	most, cancel := context.WithTimeout(context.Background(), container.AtMost)
	defer cancel()
	_ = web.Shutdown(most)
	select {
	case <-worked:
	case <-most.Done():
	}
	logs.Notice("OpsDesk VPN stopped")
	return err
}

// listen waits for an address that this machine does not have yet: the network can come up later than the container.
func listen(address string) (net.Listener, error) {
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(500 * time.Millisecond) {
		l, err := net.Listen("tcp", address)
		if !errors.Is(err, syscall.EADDRNOTAVAIL) || time.Now().After(end) {
			return l, err
		}
	}
}

// validateFakeLoopbackBind: the demo without a certificate is for this computer only.
func validateFakeLoopbackBind(addrs []string) error {
	for _, host := range addrs {
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.IsLoopback() {
			return fmt.Errorf("the fake backend without TLS listens on loopback only (got %q)", host)
		}
	}
	return nil
}

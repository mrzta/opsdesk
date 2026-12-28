// Command opsdesk is the Go backend entrypoint replacing app.py and gunicorn.conf.py.
// Subcommands mirror app.py so docker/jobs.sh can cut over incrementally.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/mrzta/opsdesk/internal/config"
	"github.com/mrzta/opsdesk/internal/helper"
	"github.com/mrzta/opsdesk/internal/logs"
	"github.com/mrzta/opsdesk/internal/root"
	"github.com/mrzta/opsdesk/internal/server"
)

var buildVersion = ""

func envOr(key, otherwise string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return otherwise
}

func main() {
	cmd := "serve"
	if len(os.Args) >= 2 {
		cmd = os.Args[1]
	}
	if cmd == "helper" { // as root
		logs.StartHelper(envOr("OPSDESK_VPN_SYSTEM_LOG", "/var/log/opsdesk-vpn/system.log"), os.Getenv("OPSDESK_VPN_LOG_LEVEL"))
		os.Exit(root.New().Main(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}

	root := "."
	if _, statErr := os.Stat("pyproject.toml"); statErr != nil {
		if exe, err := os.Executable(); err == nil {
			cand := filepath.Dir(exe)
			if _, statErr2 := os.Stat(filepath.Join(cand, "pyproject.toml")); statErr2 == nil {
				root = cand
			}
		}
	}

	cfg, err := config.FromEnv(root, os.LookupEnv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(2)
	}
	if cfg.Version == "unknown" && buildVersion != "" {
		cfg.Version = buildVersion
	}

	switch cmd {
	case "serve":
		runServe(cfg)
	case "version":
		fmt.Println(cfg.Version)
	case "set-password":
		os.Exit(runSetPassword(cfg, os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	case "collect-history":
		os.Exit(runCollect(cfg))
	default:
		fmt.Fprintf(os.Stderr, "usage: opsdesk serve | version | set-password | collect-history\n")
		os.Exit(2)
	}
}

func runServe(cfg config.Config) {
	if len(cfg.BindAddresses) == 0 {
		log.Fatal("OPSDESK_VPN_BIND is empty: set space-separated LAN/VPN addresses (0.0.0.0 is refused)")
	}

	srv := server.New(cfg, helper.NewSocketClient(cfg.HelperSocket))
	keep := srv.Logs
	if cfg.Backend == "fake" { // the demo keeps no lines of its own
		keep = nil
	}
	stopLog := logs.Start(keep, cfg.Version, os.Getenv("OPSDESK_VPN_LOG_LEVEL"))
	defer stopLog()
	if raw := os.Getenv("OPSDESK_VPN_PYTHON_UPSTREAM"); raw != "" {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme == "" || u.Host == "" {
			log.Fatalf("invalid OPSDESK_VPN_PYTHON_UPSTREAM %q", raw)
		}
		srv.PythonUpstream = u
		log.Printf("proxying unmigrated routes to Python upstream %s", u.String())
	}

	var tlsCfg *tls.Config
	certFile, keyFile := cfg.TLSCertFile(), cfg.TLSKeyFile()
	if _, err := os.Stat(certFile); err == nil {
		tlsCfg, err = server.NewSNITLSConfig(certFile, keyFile, cfg.TLSZonesDir())
		if err != nil {
			log.Fatalf("failed to load TLS certificate: %v", err)
		}
	} else if cfg.Backend != "fake" {
		log.Fatalf("TLS certificate missing: %s", certFile)
	} else if err := validateFakeLoopbackBind(cfg.BindAddresses); err != nil {
		log.Fatal(err)
	}

	httpSrv := &http.Server{
		Handler:           srv.Handler(),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       75 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	if cfg.Backend != "fake" {
		go srv.RunJobs(ctx)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, len(cfg.BindAddresses))
	for _, host := range cfg.BindAddresses {
		addr := net.JoinHostPort(host, strconv.Itoa(cfg.AppPort))
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			log.Fatalf("listen %s failed: %v", addr, err)
		}
		log.Printf("INFO opsdesk %s listening on %s (tls=%v helper=%s)", cfg.Version, addr, tlsCfg != nil, cfg.HelperSocket)
		wg.Add(1)
		go func(l net.Listener) {
			defer wg.Done()
			var sErr error
			if tlsCfg != nil {
				sErr = httpSrv.ServeTLS(l, "", "")
			} else {
				sErr = httpSrv.Serve(l)
			}
			if sErr != nil && sErr != http.ErrServerClosed {
				errCh <- sErr
			}
		}(ln)
	}
	logs.Notice("OpsDesk VPN %s started", cfg.Version)
	wg.Wait()
	select {
	case err := <-errCh:
		log.Printf("ERROR server failed: %v", err)
		stopLog()
		os.Exit(1)
	default:
	}
	logs.Notice("OpsDesk VPN stopped")
}

// runCollect does the work of one minute and prints what it found.
func runCollect(cfg config.Config) int {
	defer logs.Start(nil, cfg.Version, os.Getenv("OPSDESK_VPN_LOG_LEVEL"))()
	found := server.New(cfg, helper.NewSocketClient(cfg.HelperSocket)).Collect(context.Background())
	if err := json.NewEncoder(os.Stdout).Encode(found); err != nil {
		return 1
	}
	return 0
}

// validateFakeLoopbackBind matches gunicorn.conf.py: the fake backend without
// TLS refuses every address except loopback.
func validateFakeLoopbackBind(addrs []string) error {
	for _, host := range addrs {
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.IsLoopback() {
			return fmt.Errorf("the fake backend without TLS listens on loopback only (got %q)", host)
		}
	}
	return nil
}

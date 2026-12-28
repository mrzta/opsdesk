// Command opsdesk is the Go backend entrypoint replacing app.py.
// Subcommands mirror app.py so docker/jobs.sh can cut over incrementally.
package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/mrzta/opsdesk/internal/config"
	"github.com/mrzta/opsdesk/internal/helper"
	"github.com/mrzta/opsdesk/internal/server"
)

var buildVersion = ""

func main() {
	cmd := "serve"
	if len(os.Args) >= 2 {
		cmd = os.Args[1]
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
	case "set-password", "collect-history", "collect-patching", "cves-refresh",
		"backups", "heal", "home-look", "alert-causes", "morning":
		fmt.Fprintf(os.Stderr, "subcommand %q is not yet migrated to Go; use python3 app.py %s\n", cmd, cmd)
		os.Exit(1)
	default:
		fmt.Fprintf(os.Stderr, "usage: opsdesk serve | version | set-password | collect-history | collect-patching | cves-refresh | backups | heal | home-look | alert-causes | morning\n")
		os.Exit(2)
	}
}

func runServe(cfg config.Config) {
	addr := fmt.Sprintf(":%d", cfg.AppPort)
	if host := os.Getenv("OPSDESK_VPN_BIND"); host != "" {
		addr = fmt.Sprintf("%s:%d", host, cfg.AppPort)
	}

	srv := server.New(cfg, helper.NewSocketClient(cfg.HelperSocket))
	if raw := os.Getenv("OPSDESK_VPN_PYTHON_UPSTREAM"); raw != "" {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme == "" || u.Host == "" {
			log.Fatalf("invalid OPSDESK_VPN_PYTHON_UPSTREAM %q", raw)
		}
		srv.PythonUpstream = u
		log.Printf("proxying unmigrated routes to Python upstream %s", u.String())
	}

	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	certFile := os.Getenv("OPSDESK_VPN_TLS_CERT")
	keyFile := os.Getenv("OPSDESK_VPN_TLS_KEY")
	log.Printf("opsdesk (go) %s listening on %s (helper: %s)", cfg.Version, addr, cfg.HelperSocket)

	var err error
	if certFile != "" && keyFile != "" {
		err = httpSrv.ListenAndServeTLS(certFile, keyFile)
	} else {
		err = httpSrv.ListenAndServe()
	}
	if err != nil && err != http.ErrServerClosed {
		log.Fatalf("server failed: %v", err)
	}
}

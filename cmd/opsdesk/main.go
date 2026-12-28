// Command opsdesk is the Go backend entrypoint replacing app.py.
// Subcommands mirror app.py so docker/jobs.sh can cut over incrementally.
package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/mrzta/opsdesk/internal/config"
	"github.com/mrzta/opsdesk/internal/helper"
	"github.com/mrzta/opsdesk/internal/server"
)

func main() {
	cmd := "serve"
	if len(os.Args) >= 2 {
		cmd = os.Args[1]
	}

	root := "."
	if exe, err := os.Executable(); err == nil {
		// When run from the repo root or container WORKDIR, prefer cwd if pyproject.toml is there.
		if _, statErr := os.Stat("pyproject.toml"); statErr != nil {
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

	switch cmd {
	case "serve":
		addr := fmt.Sprintf(":%d", cfg.AppPort)
		if host := os.Getenv("OPSDESK_VPN_BIND"); host != "" {
			addr = fmt.Sprintf("%s:%d", host, cfg.AppPort)
		}
		srv := server.New(cfg, helper.NewSocketClient(cfg.HelperSocket))
		httpSrv := &http.Server{
			Addr:              addr,
			Handler:           srv.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
		}
		log.Printf("opsdesk (go) %s listening on %s (helper: %s)", cfg.Version, addr, cfg.HelperSocket)
		if err := httpSrv.ListenAndServe(); err != nil {
			log.Fatalf("server failed: %v", err)
		}
	case "set-password", "collect-history", "collect-patching", "cves-refresh",
		"backups", "heal", "home-look", "alert-causes", "morning":
		fmt.Fprintf(os.Stderr, "subcommand %q is not yet migrated to Go; use python3 app.py %s\n", cmd, cmd)
		os.Exit(1)
	default:
		fmt.Fprintf(os.Stderr, "usage: opsdesk serve | set-password | collect-history | collect-patching | cves-refresh | backups | heal | home-look | alert-causes | morning\n")
		os.Exit(2)
	}
}

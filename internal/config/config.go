// Package config loads runtime configuration once from the environment,
// matching opsdesk/config.py.
package config

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	DefaultState        = "/var/lib/opsdesk-vpn"
	DefaultActionLog    = "/var/log/opsdesk-vpn/actions.log"
	DefaultSystemLog    = "/var/log/opsdesk-vpn/system.log"
	DefaultHelperSocket = "/run/opsdesk/helper.sock"
	DefaultPort         = 8090
	DefaultOnlineSecs   = 180
)

// Config holds immutable runtime settings parsed from OPSDESK_VPN_* env vars.
type Config struct {
	Root               string
	State              string
	ActionLog          string
	HistoryDB          string
	LogsDB             string
	SystemLog          string
	UpdateSettingsFile string
	Auth               string // "password" or "none"
	Backend            string // "system" or "fake"
	Devtools           bool
	ServerName         string
	CanonicalURL       string
	AppPort            int
	Version            string
	HelperSocket       string
	OnlineSecs         int
}

// FromEnv builds a Config from the provided lookup function (e.g. os.LookupEnv).
func FromEnv(root string, lookup func(string) (string, bool)) (Config, error) {
	get := func(key, fallback string) string {
		if v, ok := lookup(key); ok && v != "" {
			return v
		}
		return fallback
	}

	auth := strings.ToLower(strings.TrimSpace(get("OPSDESK_VPN_AUTH", "password")))
	if auth != "password" && auth != "none" {
		return Config{}, fmt.Errorf("OPSDESK_VPN_AUTH must be 'password' or 'none'")
	}

	backend := strings.ToLower(strings.TrimSpace(get("OPSDESK_VPN_BACKEND", "system")))
	if backend != "system" && backend != "fake" {
		return Config{}, fmt.Errorf("OPSDESK_VPN_BACKEND must be 'system' or 'fake'")
	}

	state := get("OPSDESK_VPN_STATE", DefaultState)
	port := DefaultPort
	if raw := get("OPSDESK_VPN_PORT", ""); raw != "" {
		if p, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil && p >= 1 && p <= 65535 {
			port = p
		}
	}

	historyDB := get("OPSDESK_VPN_HISTORY_DB", filepath.Join(state, "history.db"))
	logsDir := filepath.Dir(historyDB)
	if logsDir == "" || logsDir == "." {
		logsDir = state
	}

	devtools := backend == "fake" || get("OPSDESK_VPN_DEVTOOLS", "") == "1"

	return Config{
		Root:               root,
		State:              state,
		ActionLog:          get("OPSDESK_VPN_LOG", DefaultActionLog),
		HistoryDB:          historyDB,
		LogsDB:             get("OPSDESK_VPN_LOGS_DB", filepath.Join(logsDir, "logs.db")),
		SystemLog:          get("OPSDESK_VPN_SYSTEM_LOG", DefaultSystemLog),
		UpdateSettingsFile: get("OPSDESK_VPN_UPDATE_SETTINGS", filepath.Join(state, "updates.json")),
		Auth:               auth,
		Backend:            backend,
		Devtools:           devtools,
		ServerName:         get("OPSDESK_VPN_SERVER_NAME", ""),
		CanonicalURL:       get("OPSDESK_VPN_CANONICAL_URL", ""),
		AppPort:            port,
		Version:            ReadVersion(root),
		HelperSocket:       get("OPSDESK_VPN_HELPER_SOCKET", DefaultHelperSocket),
		OnlineSecs:         DefaultOnlineSecs,
	}, nil
}

// ReadVersion parses [project].version from pyproject.toml without external deps.
func ReadVersion(root string) string {
	f, err := os.Open(filepath.Join(root, "pyproject.toml"))
	if err != nil {
		return "unknown"
	}
	defer f.Close()

	inProject := false
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inProject = line == "[project]"
			continue
		}
		if inProject && strings.HasPrefix(line, "version") {
			parts := strings.SplitN(line, "=", 2)
			if len(parts) != 2 || strings.TrimSpace(parts[0]) != "version" {
				continue
			}
			val := strings.TrimSpace(parts[1])
			if idx := strings.IndexByte(val, '#'); idx >= 0 {
				val = strings.TrimSpace(val[:idx])
			}
			val = strings.Trim(val, `"'`)
			if val != "" {
				return val
			}
		}
	}
	return "unknown"
}

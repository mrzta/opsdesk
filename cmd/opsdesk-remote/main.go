// Command opsdesk-remote starts the static Go replacement for bin/opsdesk-remote,
// the patching agent invoked over forced-command SSH on managed Linux hosts.
//
// Wire protocol: one JSON object on stdin {"op": "...", "mode": "...", "input": {...}},
// one JSON object on stdout. Errors return {"error": {"code", "message"}} with exit 2.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"strings"
)

const (
	scriptVersion = "1"
	osReleasePath = "/etc/os-release"
	bootIDPath    = "/proc/sys/kernel/random/boot_id"
)

type request struct {
	Op    string         `json:"op"`
	Mode  string         `json:"mode"`
	Input map[string]any `json:"input"`
}

type errorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type errorReply struct {
	Error errorBody `json:"error"`
}

func main() {
	os.Exit(run(os.Stdin, os.Stdout, osReleasePath, bootIDPath))
}

func run(stdin io.Reader, stdout io.Writer, osRel, bootFile string) int {
	raw, err := io.ReadAll(stdin)
	if err != nil {
		writeErr(stdout, "read_failed", err.Error())
		return 2
	}
	if strings.TrimSpace(string(raw)) == "" {
		raw = []byte("{}")
	}
	var req request
	if err := json.Unmarshal(raw, &req); err != nil {
		writeErr(stdout, "bad_json", "request is not JSON")
		return 2
	}

	switch req.Op {
	case "hello":
		writeJSON(stdout, buildHello(osRel, bootFile))
		return 0
	case "":
		writeErr(stdout, "missing_op", "request has no op")
		return 2
	default:
		writeErr(stdout, "not_migrated", "operation "+req.Op+" is not yet migrated to Go")
		return 2
	}
}

func buildHello(osRel, bootFile string) map[string]any {
	kv := readKV(osRel)
	osID := strings.ToLower(kv["ID"])
	osVer := kv["VERSION"]
	if osVer == "" {
		osVer = kv["VERSION_ID"]
	}
	host, _ := os.Hostname()
	bootID := ""
	if b, err := os.ReadFile(bootFile); err == nil {
		bootID = strings.TrimSpace(string(b))
	}
	return map[string]any{
		"version":    scriptVersion,
		"sha256":     selfSHA256(),
		"hostname":   host,
		"os":         osID,
		"os_version": osVer,
		"supported":  osID == "debian" || osID == "ubuntu",
		"boot_id":    bootID,
	}
}

func selfSHA256() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func readKV(path string) map[string]string {
	out := map[string]string{}
	data, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	return out
}

func writeErr(w io.Writer, code, msg string) {
	writeJSON(w, errorReply{Error: errorBody{Code: code, Message: msg}})
}

func writeJSON(w io.Writer, v any) {
	_ = json.NewEncoder(w).Encode(v)
}

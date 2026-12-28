// Command opsdesk-fetch ports docker/fetch.py to Go.
// Usage: opsdesk-fetch URL OUTPUT_FILE
//
// Only http and https are allowed (including redirects), and https -> http
// downgrades are refused. When OPSDESK_VPN_RESTORE_SHA256 is set the downloaded
// file must match; plain http requires a SHA-256 pin.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const maxBytes = 64 * 1024 * 1024

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: opsdesk-fetch URL OUTPUT_FILE")
		os.Exit(1)
	}
	want := strings.ToLower(strings.TrimSpace(os.Getenv("OPSDESK_VPN_RESTORE_SHA256")))
	if err := fetch(os.Args[1], os.Args[2], want); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
}

func fetch(rawURL, outPath, wantSHA256 string) error {
	low := strings.ToLower(rawURL)
	if !strings.HasPrefix(low, "http://") && !strings.HasPrefix(low, "https://") {
		return fmt.Errorf("the restore link must start with https:// or http://")
	}
	if wantSHA256 == "" && !strings.HasPrefix(low, "https://") {
		return fmt.Errorf("an http:// restore link also needs OPSDESK_VPN_RESTORE_SHA256")
	}

	client := &http.Client{
		Timeout: 180 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			next := strings.ToLower(req.URL.String())
			if !strings.HasPrefix(next, "http://") && !strings.HasPrefix(next, "https://") {
				return fmt.Errorf("refusing to follow a redirect to %s", req.URL.Scheme)
			}
			if len(via) > 0 && strings.ToLower(via[len(via)-1].URL.Scheme) == "https" && !strings.HasPrefix(next, "https://") {
				return fmt.Errorf("refusing to follow a redirect from https to http")
			}
			if len(via) >= 10 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		},
	}

	resp, err := client.Get(rawURL)
	if err != nil {
		return fmt.Errorf("download failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("download failed: HTTP %d", resp.StatusCode)
	}

	f, err := os.Create(outPath)
	if err != nil {
		return fmt.Errorf("download failed: %w", err)
	}
	defer f.Close()

	h := sha256.New()
	limited := io.LimitReader(resp.Body, maxBytes+1)
	n, err := io.Copy(io.MultiWriter(f, h), limited)
	if err != nil {
		return fmt.Errorf("download failed: %w", err)
	}
	if n > maxBytes {
		return fmt.Errorf("the backup is larger than %d MiB", maxBytes>>20)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if wantSHA256 != "" && got != wantSHA256 {
		return fmt.Errorf("the download does not match OPSDESK_VPN_RESTORE_SHA256")
	}
	return nil
}

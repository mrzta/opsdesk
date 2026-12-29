package ui

import (
	"context"
	"net/url"
	"strings"
	"sync"
	"time"

	"wintray/internal/desk/probe"
)

// What the page that connects a PC has in common on Windows and Ubuntu.

const (
	loginLink = "That link is for your browser, which opens it now. Make your account there, then add a person under People. " +
		"The server, name and password that you get there are for this page."
	loginSilent = "The server did not answer at this address. Is it right? A new server also needs TCP port 8090 open, on your hosting company's website, under Firewall."
)

// setupLink is the link that a new server's installer shows, or "". It makes the first account, on the server's web page. A
// terminal can break it into lines.
func setupLink(typed string) string {
	whole := strings.Join(strings.Fields(typed), "")
	u, err := url.Parse(whole)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "/setup" || u.Query().Get("token") == "" {
		return ""
	}
	return whole
}

// findOpsDesk tries the addresses side by side and gives the first that is a server of ours. Who it really is shows the sign-in.
func findOpsDesk(tries []string) (origin, problem string) {
	works, failed := make([]bool, len(tries)), make([]*probe.Failure, len(tries))
	var wait sync.WaitGroup
	for i, at := range tries {
		wait.Go(func() {
			ctx, cancel := context.WithTimeout(context.Background(), probe.Timeout+5*time.Second)
			defer cancel()
			if failed[i] = probe.Check(ctx, at, ""); failed[i] == nil || failed[i].Kind == probe.BadCertificate && probe.OwnCertificate(ctx, at) != "" {
				works[i] = true
			}
		})
	}
	wait.Wait()
	for i, at := range tries {
		if works[i] {
			return at, ""
		}
	}
	last := failed[len(failed)-1]
	appLog("[warn] login: no server at this address: %s", last.Detail)
	if last.Kind == probe.NoAnswer {
		return "", loginSilent
	}
	return "", last.Reason
}

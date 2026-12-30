package ui

import (
	"context"
	"errors"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"wintray/internal/core"
	"wintray/internal/desk/invitation"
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

// samePin is whether two certificates are the same one: anybody can make an invitation, and chooses where its address leads to.
func samePin(a, b string) bool {
	return strings.EqualFold(strings.ReplaceAll(a, ":", ""), strings.ReplaceAll(b, ":", ""))
}

// joinText is the question before a link is used up.
func joinText(f invitation.Found, origin string) string {
	whom := f.Person
	if whom == "" {
		whom = f.Device
	}
	return "The invitation is for " + whom + ", on " + strings.TrimPrefix(origin, "https://") + ". It works once, and this PC uses it now. " +
		"The internet of this PC then goes through that VPN. Do you not know who sent it? Press Cancel."
}

// certText is the question about a server that nobody vouches for, when the link says nothing about its certificate.
func certText(origin, sha string) string {
	return strings.TrimPrefix(origin, "https://") + " made its own certificate, as new OpsDesk servers do, so nobody else vouches for it. Continue only if the invitation " +
		"came from somebody you trust, and not on a strange Wi-Fi.\n\nSHA-256: " + sha
}

// joined is what an invitation gave. opened has a password only when the server is from before core.Join: then the link was opened as in a browser, and the
// person has to hear the password, also when the sign-in failed after it.
type joined struct {
	conf   string
	where  core.Settings
	opened invitation.Opened
}

// joinWith uses the link up for this PC.
func joinWith(ctx context.Context, l invitation.Link, f invitation.Found, pin, machine string) (j joined, err error) {
	device, _ := os.Hostname()
	if j.conf, j.where, err = core.Join(ctx, l.Origin, pin, l.Token, f.Person, device, machine); !errors.Is(err, core.ErrNoJoin) {
		return j, err
	}
	if j.opened, err = l.Open(ctx, pin); err != nil || j.opened.Conf != "" {
		j.conf = j.opened.Conf
		return j, err
	}
	j.conf, j.where, err = core.SignIn(ctx, l.Origin, j.opened.Person, j.opened.Password, device, machine)
	return j, err
}

// passwordText is said once, for a server from before core.Join.
func passwordText(l invitation.Link, o invitation.Opened) string {
	return "Write your password down\n\nServer: " + strings.TrimSuffix(strings.TrimPrefix(l.Origin, "https://"), ":8090") + "\nName: " + o.Person + "\nPassword: " + o.Password +
		"\n\nYou need these to connect another PC or a phone. They are shown only now."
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

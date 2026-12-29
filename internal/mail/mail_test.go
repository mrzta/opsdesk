package mail

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"strings"
	"testing"
	"time"
)

// post is a mail server that keeps what it was told.
type post struct {
	offers  string // after EHLO, before encryption
	auth    string // the ways to sign in, after it
	refuses string // the beginning of a command
	heard   chan string
}

func certificate(t *testing.T, name string) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{name}, NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, x, x, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	made, _ := x509.ParseCertificate(der)
	roots = x509.NewCertPool()
	roots.AddCert(made)
	t.Cleanup(func() { roots = nil })
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func (p *post) serve(t *testing.T, cert tls.Certificate) Account {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	p.heard = make(chan string, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		var log strings.Builder
		defer func() { conn.Close(); p.heard <- log.String() }()
		in, offers, safe := bufio.NewReader(conn), p.offers, false
		say := func(text string) { fmt.Fprintf(conn, "%s\r\n", text) }
		hear := func() (string, bool) {
			line, err := in.ReadString('\n')
			fmt.Fprintf(&log, "%v %s", safe, line)
			return strings.TrimSpace(line), err == nil
		}
		say("220 here")
		for line, ok := hear(); ok; line, ok = hear() {
			switch word := strings.ToUpper(line); {
			case p.refuses != "" && strings.HasPrefix(word, p.refuses):
				say("550 not for me")
			case strings.HasPrefix(word, "EHLO"):
				say("250-here")
				say("250 " + offers)
			case word == "STARTTLS":
				say("220 go")
				over := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}})
				if over.Handshake() != nil {
					return
				}
				conn, in, offers, safe = over, bufio.NewReader(over), "AUTH "+p.auth, true
			case word == "AUTH LOGIN":
				say("334 " + base64.StdEncoding.EncodeToString([]byte("Username:")))
				hear()
				say("334 " + base64.StdEncoding.EncodeToString([]byte("Password:")))
				hear()
				say("235 ok")
			case strings.HasPrefix(word, "AUTH"):
				say("235 ok")
			case word == "DATA":
				say("354 go on")
				for line, ok := hear(); ok && line != "."; line, ok = hear() {
				}
				say("250 taken")
			default:
				say("250 ok")
			}
		}
	}()
	return Account{Host: "localhost", Port: l.Addr().(*net.TCPAddr).Port, User: "me", Password: "secret", From: "vpn@example.com"}
}

func TestSend(t *testing.T) {
	cert := certificate(t, "localhost")
	word := func(text string) string { return base64.StdEncoding.EncodeToString([]byte(text)) }
	for auth, want := range map[string]string{"PLAIN LOGIN": "true AUTH PLAIN " + word("\x00me\x00secret"), "LOGIN": "true " + word("secret")} {
		p := &post{offers: "STARTTLS", auth: auth}
		text := "Grüße\nhttps://203.0.113.5:8090/i/" + strings.Repeat("x", 90) + "\n.\nend"
		if err := Send(t.Context(), p.serve(t, cert), "Anna <anna@example.com>", "Exit node „Köln“ is gone\r\nBcc: x@example.com", text); err != nil {
			t.Fatalf("%s: %v", auth, err)
		}
		heard := <-p.heard
		if !strings.Contains(heard, want) || strings.Contains(heard, "false AUTH") || !strings.Contains(heard, "true RCPT TO:<anna@example.com>") {
			t.Fatalf("%s: %s", auth, heard)
		}
		_, letter, _ := strings.Cut(strings.ReplaceAll(heard, "\ntrue ", "\n"), "DATA\r\n")
		got, err := mail.ReadMessage(strings.NewReader(letter))
		if err != nil || got.Header.Get("Bcc") != "" || got.Header.Get("To") != "<anna@example.com>" {
			t.Fatalf("%v: %q", err, letter)
		}
		body, _ := io.ReadAll(quotedprintable.NewReader(got.Body))
		if !strings.HasPrefix(string(body), strings.ReplaceAll(strings.ReplaceAll(text, "\n.\n", "\n..\n"), "\n", "\r\n")) {
			t.Fatalf("%q", body)
		}
	}
}

// Nothing secret goes to a server that is not encrypted, or not the one it says.
func TestNothingUnsafe(t *testing.T) {
	cert := certificate(t, "localhost")
	open := &post{offers: "AUTH PLAIN"}
	if err := Send(t.Context(), open.serve(t, cert), "anna@example.com", "s", "t"); err == nil || !strings.Contains(err.Error(), "no encryption") {
		t.Fatal(err)
	}
	other := &post{offers: "STARTTLS", auth: "PLAIN"}
	if err := Send(t.Context(), other.serve(t, certificate(t, "mail.example.com")), "anna@example.com", "s", "t"); err == nil || !strings.Contains(err.Error(), "nothing was sent") {
		t.Fatal(err)
	}
	for _, p := range []*post{open, other} {
		if heard := <-p.heard; strings.Contains(heard, "AUTH") || strings.Contains(heard, "MAIL") {
			t.Fatal(heard)
		}
	}
}

func TestWhatIsWrong(t *testing.T) {
	cert := certificate(t, "localhost")
	for refuses, want := range map[string]string{"AUTH": "app password", "RCPT": "did not take the mail: not for me"} {
		p := &post{offers: "STARTTLS", auth: "PLAIN", refuses: refuses}
		if err := Send(t.Context(), p.serve(t, cert), "anna@example.com", "s", "t"); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: %v", refuses, err)
		}
	}
	for _, bad := range []string{"", "anna", "anna@example.com, bob@example.com", "anna@example.com\r\nBcc: bob@example.com"} {
		if got, err := Address(bad); err == nil {
			t.Fatalf("%q is %q", bad, got)
		}
	}
}

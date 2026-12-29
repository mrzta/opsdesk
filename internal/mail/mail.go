// Package mail sends the server's mails through the owner's own mail account, and only ever encrypted.
package mail

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	encrypted = 465 // from the first byte; on every other port STARTTLS comes first
	patience  = 20 * time.Second
	checking  = time.Minute // what a server may take to look at a mail before it takes it: given up too early, it would come twice
)

var roots *x509.CertPool // of a test; nil: the system's

// Account is where mails go out.
type Account struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
	From     string `json:"from"`
}

// Address is one plain mail address, or an error.
func Address(text string) (string, error) {
	a, err := mail.ParseAddress(strings.TrimSpace(text))
	if err != nil || strings.ContainsAny(a.Address, "\r\n \"") {
		return "", errors.New("This is not a mail address: " + strings.TrimSpace(text))
	}
	return a.Address, nil
}

// Send hands one mail to the server of the account. Its errors are for the owner to read.
func Send(ctx context.Context, a Account, to, subject, text string) error {
	from, err := Address(a.From)
	if err != nil {
		return err
	}
	if to, err = Address(to); err != nil {
		return err
	}
	ctx, stop := context.WithTimeout(ctx, patience)
	defer stop()
	at := net.JoinHostPort(a.Host, strconv.Itoa(a.Port))
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", at)
	if err != nil {
		return errors.New("No answer from " + at + ". Check the name and the port. Some hosting companies block mail: then ask them to allow it.")
	}
	defer conn.Close()
	until, _ := ctx.Deadline()
	_ = conn.SetDeadline(until)
	safe := &tls.Config{ServerName: a.Host, MinVersion: tls.VersionTLS12, RootCAs: roots}
	if a.Port == encrypted {
		over := tls.Client(conn, safe)
		if err := over.HandshakeContext(ctx); err != nil {
			return unsafe(a.Host, err)
		}
		conn = over
	}
	c, err := smtp.NewClient(conn, a.Host)
	if err != nil {
		return said(a.Host, err)
	}
	defer c.Close()
	if a.Port != encrypted {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New(a.Host + " offers no encryption on this port, so nothing was sent. Try port 465 or 587.")
		}
		if err := c.StartTLS(safe); err != nil {
			return unsafe(a.Host, err)
		}
	}
	if a.User != "" {
		if err := c.Auth(way(c, a)); err != nil {
			return errors.New(a.Host + " refused the name or the password. Gmail, Yahoo and others want an app password here, not the one you sign in with.")
		}
	}
	body, err := message(from, to, subject, text)
	if err != nil {
		return err
	}
	if err := errors.Join(c.Mail(from), c.Rcpt(to)); err != nil {
		return said(a.Host, err)
	}
	w, err := c.Data()
	if err != nil {
		return said(a.Host, err)
	}
	_ = conn.SetDeadline(time.Now().Add(checking))
	_, err = w.Write(body)
	if err := errors.Join(err, w.Close()); err != nil { // Close waits for "accepted"
		return said(a.Host, err)
	}
	_ = c.Quit()
	return nil
}

func unsafe(host string, err error) error {
	return fmt.Errorf("The connection to %s could not be made safe, so nothing was sent: %w", host, err)
}

func said(host string, err error) error {
	var answer *textproto.Error
	if errors.As(err, &answer) {
		return fmt.Errorf("%s did not take the mail: %s", host, answer.Msg)
	}
	return fmt.Errorf("%s did not take the mail: %w", host, err)
}

// way is PLAIN, or LOGIN with a server that only knows that. The connection is encrypted by now, and both check it.
func way(c *smtp.Client, a Account) smtp.Auth {
	_, ways := c.Extension("AUTH")
	if list := strings.Fields(strings.ToUpper(ways)); !slices.Contains(list, "PLAIN") && slices.Contains(list, "LOGIN") {
		return login{a.User, a.Password}
	}
	return smtp.PlainAuth("", a.User, a.Password, a.Host)
}

type login struct{ user, password string }

func (login) Start(s *smtp.ServerInfo) (string, []byte, error) {
	if !s.TLS {
		return "", nil, errors.New("not encrypted")
	}
	return "LOGIN", nil, nil
}

func (l login) Next(asked []byte, more bool) ([]byte, error) {
	switch question := strings.ToLower(string(asked)); {
	case !more:
		return nil, nil
	case strings.HasPrefix(question, "user"):
		return []byte(l.user), nil
	case strings.HasPrefix(question, "pass"):
		return []byte(l.password), nil
	}
	return nil, errors.New("unknown question")
}

// message is plain text: nothing in it is loaded from anywhere, so nobody learns when it is read.
func message(from, to, subject, text string) ([]byte, error) {
	var b bytes.Buffer
	id := make([]byte, 12)
	_, _ = rand.Read(id)
	for _, h := range [][2]string{
		{"From", (&mail.Address{Name: "OpsDesk VPN", Address: from}).String()}, {"To", (&mail.Address{Address: to}).String()},
		{"Subject", mime.QEncoding.Encode("utf-8", subject)}, {"Date", time.Now().Format(time.RFC1123Z)},
		{"Message-ID", fmt.Sprintf("<%x%s>", id, from[strings.LastIndexByte(from, '@'):])}, {"Auto-Submitted", "auto-generated"},
		{"MIME-Version", "1.0"}, {"Content-Type", "text/plain; charset=utf-8"}, {"Content-Transfer-Encoding", "quoted-printable"},
	} {
		fmt.Fprintf(&b, "%s: %s\r\n", h[0], h[1])
	}
	b.WriteString("\r\n")
	w := quotedprintable.NewWriter(&b)
	_, err := w.Write([]byte(strings.ReplaceAll(text, "\n", "\r\n")))
	err = errors.Join(err, w.Close()) // the last line comes with it
	return b.Bytes(), err
}

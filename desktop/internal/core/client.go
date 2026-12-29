package core

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	maxStatusBytes = 2 << 20 // 2 MB
	maxLineBytes   = maxStatusBytes + 1024
)

// Tuning used by the stream; variables so tests can make the 45 s rule and waits short.
var (
	deadAfter  = 45 * time.Second
	minBackoff = time.Second
	maxBackoff = 5 * time.Minute
)

// ErrRefused means the server answered 401: the token is unknown, revoked or expired.
// There is no point trying again with the same token.
var ErrRefused = errors.New("The server no longer accepts this app: its sign-in was ended or ran out, or two-factor sign-in was turned off. On the server's page press the three dots at this PC and then \"Code for the Windows app\", and type the one-time code here.")

// CertError means the server's certificate was not trusted. SHA256 is the leaf
// certificate's fingerprint ("AA:BB:..") so a person can compare it before pinning.
type CertError struct {
	SHA256 string
	Err    error
}

func (e *CertError) Error() string {
	if e.SHA256 == "" {
		if e.Err != nil {
			return "The server's certificate could not be checked: " + e.Err.Error()
		}
		return "The server's certificate could not be checked."
	}
	msg := "The server's certificate is not trusted. SHA-256: " + e.SHA256
	if e.Err != nil {
		msg += " (" + e.Err.Error() + ")"
	}
	return msg
}

func (e *CertError) Unwrap() error { return e.Err }

type pinVerifyError struct {
	sha string
	err error
}

func (e *pinVerifyError) Error() string { return e.err.Error() }
func (e *pinVerifyError) Unwrap() error { return e.err }

type busyError struct {
	wait    time.Duration
	hasWait bool
}

func (e *busyError) Error() string {
	if e.hasWait && e.wait > 0 {
		return "The server is busy. Try again in " + formatWait(e.wait) + "."
	}
	return "The server is busy. Try again soon."
}

func formatWait(d time.Duration) string {
	if d < time.Second {
		d = time.Second
	}
	d = d.Round(time.Second)
	if d >= time.Minute {
		m := int(d / time.Minute)
		s := int((d % time.Minute) / time.Second)
		if s == 0 {
			return fmt.Sprintf("%dm", m)
		}
		return fmt.Sprintf("%dm %ds", m, s)
	}
	return fmt.Sprintf("%ds", int(d/time.Second))
}

type safeError struct {
	msg   string
	cause error
}

func (e *safeError) Error() string { return e.msg }
func (e *safeError) Unwrap() error { return e.cause }

// Client talks to one server with one read-only token.
type Client struct {
	base      string
	host      string
	pin       string
	token     string
	http      *http.Client
	statusURL string
	streamURL string
	device    bool // no token: the server knows this PC by its address in the VPN
}

// NewDevice makes a client for this PC itself, without a token: it sees and changes this PC's own exit node.
// inVPN gives the server's address inside the VPN, and may wait for it: only there the server can tell which device is asking. The
// certificate is checked for the saved address, as always.
func NewDevice(s Settings, inVPN func(context.Context) string) (*Client, error) {
	c, err := New(s, "device")
	if err != nil {
		return nil, err
	}
	c.token, c.device = "", true
	c.statusURL = c.base + "/api/v1/device"
	tr := c.http.Transport.(*http.Transport)
	dial := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host := inVPN(ctx)
		if err := ctx.Err(); err != nil {
			return nil, err // it is not looked for anywhere else meanwhile
		}
		if host != "" {
			if _, port, err := net.SplitHostPort(address); err == nil {
				address = net.JoinHostPort(host, port)
			}
		}
		return dial(ctx, network, address)
	}
	return c, nil
}

// At makes every connection go to this host and port, whatever the saved address says. The certificate is still checked
// for the saved address.
func (c *Client) At(place string) {
	tr := c.http.Transport.(*http.Transport)
	dial := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) { return dial(ctx, network, place) }
}

// sign says who is asking: the token, or this PC itself. The server also has to know that this app goes to an exit node by
// itself: when one is chosen there, it carries nothing more of this PC and leaves the rest to the app.
func (c *Client) sign(req *http.Request) {
	req.Header.Set("X-OpsDesk-Straight", "1")
	if c.device {
		req.Header.Set("X-OpsDesk-Device", "1")
		return
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
}

// New checks the address (https only) and token, and makes a client that verifies TLS
// normally or against the exact pinned leaf certificate.
func New(s Settings, token string) (*Client, error) {
	if token == "" {
		return nil, errors.New("Type the one-time code of this PC.")
	}
	if strings.ContainsAny(token, "\r\n\t ") {
		return nil, errors.New("The app token has an invalid character.")
	}
	base, host, _, err := normalizeAddress(s.Address)
	if err != nil {
		return nil, err
	}
	pin, err := normalizePin(s.PinSHA256)
	if err != nil {
		return nil, err
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: host,
	}
	if pin != "" {
		// Check the exact leaf ourselves: validity dates and the pin, which is the trust root. No name: a server's own
		// certificate has its addresses, not the name that the person gave it, and whose it is the person compared.
		tlsCfg.InsecureSkipVerify = true
		expectedPin := pin
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return &pinVerifyError{err: errors.New("the server sent no certificate")}
			}
			leaf, parseErr := x509.ParseCertificate(rawCerts[0])
			if parseErr != nil {
				return &pinVerifyError{err: errors.New("the server's certificate could not be read")}
			}
			got := certFingerprint(leaf)
			now := time.Now()
			if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
				return &pinVerifyError{sha: got, err: errors.New("the certificate is expired or not yet valid")}
			}
			if subtle.ConstantTimeCompare([]byte(strings.ReplaceAll(got, ":", "")), []byte(strings.ReplaceAll(expectedPin, ":", ""))) != 1 {
				return &pinVerifyError{sha: got, err: errors.New("the certificate does not match the saved fingerprint")}
			}
			return nil
		}
	}

	tr := &http.Transport{
		Proxy:                 nil, // only ever talk to the address the user entered
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		ResponseHeaderTimeout: deadAfter,
		TLSClientConfig:       tlsCfg,
	}

	c := &Client{
		base:      base,
		host:      host,
		pin:       pin,
		token:     token,
		statusURL: base + "/api/v1/ops/app.status",
		streamURL: base + "/api/stream",
	}
	c.http = &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("the server redirected too many times")
			}
			first := via[0].URL
			if !strings.EqualFold(req.URL.Scheme, "https") {
				use := req.URL.Host
				if use == "" {
					use = req.URL.String()
				}
				return fmt.Errorf("the server redirected to %s, which is not secure. Use https://%s instead.", req.URL.String(), use)
			}
			if !sameHostPort(first, req.URL) {
				return fmt.Errorf("the server redirected to %s. Use %s://%s instead.", req.URL.String(), req.URL.Scheme, req.URL.Host)
			}
			c.sign(req)
			req.Header.Set("Accept", "application/json, text/event-stream")
			return nil
		},
	}
	return c, nil
}

func certFingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

func (c *Client) redact(s string) string {
	if c.token != "" && strings.Contains(s, c.token) {
		return strings.ReplaceAll(s, c.token, "[hidden]")
	}
	return s
}

func (c *Client) safe(err error) error {
	if err == nil {
		return nil
	}
	var ce *CertError
	if errors.As(err, &ce) {
		return ce
	}
	if errors.Is(err, ErrRefused) {
		return ErrRefused
	}
	msg := c.redact(err.Error())
	if msg == err.Error() {
		return err
	}
	return &safeError{msg: msg, cause: err}
}

func (c *Client) safeText(msg string) error {
	return &safeError{msg: c.redact(msg)}
}

func (c *Client) mapNetError(err error) error {
	var ce *CertError
	if errors.As(err, &ce) {
		return ce
	}
	var cve *tls.CertificateVerificationError
	if errors.As(err, &cve) {
		sha := ""
		if len(cve.UnverifiedCertificates) > 0 && cve.UnverifiedCertificates[0] != nil {
			sha = certFingerprint(cve.UnverifiedCertificates[0])
		}
		reason := cve.Err
		if reason == nil {
			reason = errors.New("the certificate is not trusted")
		}
		return &CertError{SHA256: sha, Err: reason}
	}
	var pve *pinVerifyError
	if errors.As(err, &pve) {
		return &CertError{SHA256: pve.sha, Err: pve.err}
	}
	return c.safe(err)
}

func retryAfterValue(h string, now time.Time) (time.Duration, bool) {
	s := strings.TrimSpace(h)
	if s == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(s); err == nil {
		if secs < 0 {
			secs = 0
		}
		if secs > 7*24*3600 {
			secs = 7 * 24 * 3600
		}
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(s); err == nil {
		d := t.Sub(now)
		if d < 0 {
			d = 0
		}
		if d > 7*24*3600*time.Second {
			d = 7 * 24 * 3600 * time.Second
		}
		return d, true
	}
	return 0, false
}

func parseStatusEnvelope(body []byte) (*Status, error) {
	var env struct {
		OK     bool   `json:"ok"`
		Result Status `json:"result"`
		Error  *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, errors.New("The server sent a status that could not be read.")
	}
	if !env.OK {
		if env.Error != nil && strings.TrimSpace(env.Error.Message) != "" {
			msg := strings.TrimSpace(env.Error.Message)
			if len(msg) > 200 {
				msg = msg[:200] + "…"
			}
			return nil, errors.New("The server did not send a status: " + msg)
		}
		return nil, errors.New("The server did not send a status.")
	}
	res := env.Result
	return &res, nil
}

// Check does one read of the server status, for first-run setup.
func (c *Client) Check(ctx context.Context) (*Status, error) { return c.read(ctx, c.statusURL) }

// Newest has the server look for the newest version of this app now, instead of telling what it last heard.
func (c *Client) Newest(ctx context.Context) (*Status, error) {
	return c.read(ctx, c.statusURL+"?newest_app=true")
}

func (c *Client) read(ctx context.Context, address string) (*Status, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, c.safe(err)
	}
	c.sign(req)
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, c.mapNetError(err)
	}
	defer resp.Body.Close()

	switch {
	case c.device && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusNotFound):
		return nil, errOldServer
	case c.device && resp.StatusCode == http.StatusForbidden:
		return nil, errNotThisDevice
	case resp.StatusCode == http.StatusUnauthorized:
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, ErrRefused
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable:
		wait, hasWait := retryAfterValue(resp.Header.Get("Retry-After"), time.Now())
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, &busyError{wait: wait, hasWait: hasWait}
	case resp.StatusCode != http.StatusOK:
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, c.safeText(fmtHTTPStatus(resp.StatusCode))
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxStatusBytes+1))
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, c.mapNetError(err)
	}
	if len(body) > maxStatusBytes {
		return nil, c.safeText("The status from the server is too large.")
	}
	st, err := parseStatusEnvelope(body)
	if err != nil {
		return nil, c.safeText(err.Error())
	}
	return st, nil
}

func (c *Client) emit(ctx context.Context, out chan<- Update, u Update) bool {
	select {
	case out <- u:
		return true
	case <-ctx.Done():
		return false
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func backoffWait(failures int) time.Duration {
	if failures < 1 {
		failures = 1
	}
	base := minBackoff
	for i := 1; i < failures && base < maxBackoff; i++ {
		base *= 2
		if base > maxBackoff {
			base = maxBackoff
			break
		}
	}
	if base > maxBackoff {
		base = maxBackoff
	}
	if base <= 0 {
		return 0
	}
	// Random extra up to half the base, never past the 5 minute cap.
	span := int64(base / 2)
	var extra time.Duration
	if span > 0 {
		extra = time.Duration(rand.Int64N(span + 1))
	}
	wait := base + extra
	if wait > maxBackoff {
		wait = maxBackoff
	}
	return wait
}

var (
	errOldServer     = errors.New("Your server is too old for this app, or something else answers at its address. Update the server, or go out through your server.")
	errNotThisDevice = errors.New("Your server does not know this PC by its VPN address.")
	devicePoll       = 10 * time.Second
)

// NoAnswer is said when the server can not be asked. What exactly went wrong is for the log.
const NoAnswer = "Your server does not answer right now. The app tries again by itself."

// runDevice looks at this PC's own state every few seconds, until ctx ends. One look that fails is not told yet: the VPN is
// made anew when the exit node changes, and the network can be away for a moment.
func (c *Client) runDevice(ctx context.Context, out chan<- Update) {
	var last *Status
	var lastAt time.Time
	if !c.emit(ctx, out, Update{Link: Connecting, Why: "Connecting"}) {
		return
	}
	for failed := false; ; {
		one, cancel := context.WithTimeout(ctx, devicePoll)
		st, err := c.Check(one)
		cancel()
		if ctx.Err() != nil {
			return
		}
		u := Update{Link: Live, Status: st, At: time.Now()}
		var ce *CertError
		var ne net.Error
		silent := errors.As(err, &ne) || errors.Is(err, context.DeadlineExceeded)
		if silent && !failed && last != nil {
			if failed = true; !sleepCtx(ctx, devicePoll/5) {
				return
			}
			continue
		}
		if failed = err != nil; !failed {
			last, lastAt = st, u.At
		} else if u = (Update{Link: Offline, Status: last, At: lastAt, Why: err.Error(), Detail: err.Error()}); errors.As(err, &ce) {
			u.Link, u.CertSHA256 = BadCert, ce.SHA256
		} else if silent {
			u.Why = NoAnswer
		}
		if !c.emit(ctx, out, u) || !sleepCtx(ctx, devicePoll) {
			return
		}
	}
}

// Run follows the status stream and reconnects until ctx ends, or until the server
// refuses the token. A bad certificate is reported and retried with the growing wait.
// Updates are sent to out; the channel is owned by the caller and is not closed by Run.
func (c *Client) Run(ctx context.Context, out chan<- Update) {
	if c.device {
		c.runDevice(ctx, out)
		return
	}
	var last *Status
	var lastAt time.Time
	if !c.emit(ctx, out, Update{Link: Connecting, Why: "Connecting"}) {
		return
	}
	failures := 0
	needWait := false
	for {
		if ctx.Err() != nil {
			return
		}
		if needWait {
			if !sleepCtx(ctx, backoffWait(failures)) {
				return
			}
		}
		needWait = false

		hadLive, err := c.stream(ctx, out, &last, &lastAt)
		if ctx.Err() != nil {
			return
		}
		if hadLive {
			// A good connection resets the wait back to 1 s.
			failures = 0
		}
		if err == nil {
			// The server ended the stream on purpose. Reconnect without saying
			// offline, but always wait at least the normal reconnect delay so a
			// stream that ends right after its first status cannot spin.
			if hadLive {
				failures = 1
				needWait = true
				continue
			}
			failures++
			if !c.emit(ctx, out, Update{Link: Offline, Status: last, At: lastAt, Why: "The server closed the live stream before sending its status."}) {
				return
			}
			needWait = true
			continue
		}
		if errors.Is(err, ErrRefused) {
			c.emit(ctx, out, Update{Link: Refused, Status: last, At: lastAt, Why: ErrRefused.Error()})
			return
		}
		var ce *CertError
		if errors.As(err, &ce) {
			if !c.emit(ctx, out, Update{Link: BadCert, Status: last, At: lastAt, Why: ce.Error(), CertSHA256: ce.SHA256}) {
				return
			}
			failures++
			needWait = true
			continue
		}
		failures++
		var be *busyError
		if errors.As(err, &be) && be.hasWait && be.wait > 0 {
			if !c.emit(ctx, out, Update{Link: Offline, Status: last, At: lastAt, Why: be.Error()}) {
				return
			}
			if !sleepCtx(ctx, be.wait) {
				return
			}
			continue
		}
		if !c.emit(ctx, out, Update{Link: Offline, Status: last, At: lastAt, Why: c.redact(err.Error())}) {
			return
		}
		needWait = true
	}
}

// CloseIdleConnections closes any idle HTTP connections held by this client.
func (c *Client) CloseIdleConnections() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}

func (c *Client) stream(ctx context.Context, out chan<- Update, last **Status, lastAt *time.Time) (bool, error) {
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()

	req, err := http.NewRequestWithContext(sctx, http.MethodGet, c.streamURL, nil)
	if err != nil {
		return false, c.safe(err)
	}
	c.sign(req)
	req.Header.Set("Accept", "text/event-stream")
	resp, err := c.http.Do(req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return false, ctxErr
		}
		return false, c.mapNetError(err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return false, ErrRefused
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		wait, hasWait := retryAfterValue(resp.Header.Get("Retry-After"), time.Now())
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return false, &busyError{wait: wait, hasWait: hasWait}
	default:
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return false, c.safeText("The server answered the live stream with HTTP " + strconv.Itoa(resp.StatusCode) + ".")
	}

	var watchdogFired atomic.Bool
	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().Round(0).UnixNano())
	stopWatch := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		every := deadAfter / 4
		if every > time.Second {
			every = time.Second
		}
		if every < 10*time.Millisecond {
			every = 10 * time.Millisecond
		}
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for {
			select {
			case <-stopWatch:
				return
			case <-sctx.Done():
				return
			case <-ticker.C:
				// Compare wall-clock time, not elapsed timer ticks: a PC that slept
				// must notice that more than 45 s passed as soon as it wakes.
				now := time.Now().Round(0)
				if now.UnixNano()-lastActivity.Load() >= int64(deadAfter) {
					watchdogFired.Store(true)
					cancel()
					return
				}
			}
		}
	}()
	defer func() {
		close(stopWatch)
		<-watchDone
	}()

	br := bufio.NewReaderSize(resp.Body, 32*1024)
	var event string
	var data []byte
	hadLive := false

	for {
		line, err := readSSELine(br, maxLineBytes)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return hadLive, ctxErr
			}
			if watchdogFired.Load() {
				return hadLive, c.safeText("The server sent nothing for too long.")
			}
			if errors.Is(err, io.EOF) {
				return hadLive, nil
			}
			if errors.Is(err, errLineTooLong) {
				return hadLive, c.safeText("A line from the server was too long.")
			}
			return hadLive, c.safe(err)
		}
		if line == "" {
			switch event {
			case "ping":
				lastActivity.Store(time.Now().Round(0).UnixNano())
			case "status":
				if len(data) > maxStatusBytes {
					return hadLive, c.safeText("The status from the server is too large.")
				}
				st, err := parseStatusEvent(data)
				if err != nil {
					return hadLive, c.safeText(err.Error())
				}
				copySt := *st
				now := time.Now()
				*last = &copySt
				*lastAt = now
				hadLive = true
				lastActivity.Store(time.Now().Round(0).UnixNano())
				if !c.emit(ctx, out, Update{Link: Live, Status: &copySt, At: now}) {
					return hadLive, ctx.Err()
				}
			}
			event = ""
			data = data[:0]
			continue
		}
		if strings.HasPrefix(line, ":") {
			lastActivity.Store(time.Now().Round(0).UnixNano())
			continue
		}
		field, value, found := strings.Cut(line, ":")
		if found && strings.HasPrefix(value, " ") {
			value = value[1:]
		}
		switch field {
		case "event":
			event = value
		case "data":
			if len(data)+len(value)+1 > maxStatusBytes {
				return hadLive, c.safeText("The status from the server is too large.")
			}
			if len(data) > 0 {
				data = append(data, '\n')
			}
			data = append(data, value...)
		case "retry":
			// Accepted but our own random growing reconnect waits follow the brief.
		}
	}
}

var errLineTooLong = errors.New("line too long")

// readSSELine reads one line with a hard size cap, so an endless line is an error and
// never grows memory without bound.
func readSSELine(br *bufio.Reader, limit int) (string, error) {
	buf := make([]byte, 0, 512)
	for {
		frag, err := br.ReadSlice('\n')
		if len(buf)+len(frag) > limit {
			return "", errLineTooLong
		}
		buf = append(buf, frag...)
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			if len(buf) == 0 {
				return "", io.EOF
			}
			break
		}
		return "", err
	}
	if n := len(buf); n > 0 && buf[n-1] == '\n' {
		buf = buf[:n-1]
	}
	if n := len(buf); n > 0 && buf[n-1] == '\r' {
		buf = buf[:n-1]
	}
	return string(buf), nil
}

func parseStatusEvent(data []byte) (*Status, error) {
	var st Status
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, errors.New("The server sent a status that could not be read.")
	}
	return &st, nil
}

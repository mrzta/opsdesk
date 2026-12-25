package core

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

// Me is what the server says about this app token: "look", "exit" or "manage".
// Only "manage" lets this PC be managed.
type Me struct {
	Device     string   `json:"device"`
	Scope      string   `json:"scope"`
	Exit       string   `json:"exit"`
	Choices    []string `json:"choices"`
	CanSetExit bool     `json:"can_set_exit"`
}

// Version is the app's version, set by build.sh.
var Version = "dev"

// AgentRequest sends one request under /api/agent/ to the configured server, with the same TLS
// rules (and pin) as everything else. A redirect is never followed. The caller closes the body.
func (c *Client) AgentRequest(ctx context.Context, method, path, contentType string, body io.Reader) (*http.Response, error) {
	if !strings.HasPrefix(path, "/api/agent/") || strings.Contains(path, "..") {
		return nil, errors.New("Not an agent address.")
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return nil, c.safe(err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	hc := &http.Client{
		Transport:     c.http.Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := hc.Do(req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, c.mapNetError(err)
	}
	return resp, nil
}

// Backoff is the reconnect wait after that many failures: growing, random, 5 minutes at most.
func Backoff(failures int) time.Duration { return backoffWait(failures) }

// RetryAfter reads a Retry-After header.
func RetryAfter(h string) (time.Duration, bool) { return retryAfterValue(h, time.Now()) }

// ReadSSELine reads one line of an event stream with a hard size cap.
func ReadSSELine(br *bufio.Reader, limit int) (string, error) { return readSSELine(br, limit) }

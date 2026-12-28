package core

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
)

// LogLine is one line sent to the central log with logs.send.
type LogLine struct {
	Ref   string  `json:"ref"`
	At    float64 `json:"at"`
	Level string  `json:"level"`
	Part  string  `json:"part"`
	Text  string  `json:"text"`
}

// LogsPayload is the input for logs.send.
type LogsPayload struct {
	App     string    `json:"app"`
	Version string    `json:"version"`
	Device  string    `json:"device"`
	Lines   []LogLine `json:"lines"`
}

// LogsResult is the server's answer for logs.send.
type LogsResult struct {
	Accepted int `json:"accepted"`
	Repeated int `json:"repeated"`
}

// LogsBusyError means the server has too many lines just now; Wait is how long to wait,
// when the server said so.
type LogsBusyError struct {
	Wait    time.Duration
	HasWait bool
}

func (e *LogsBusyError) Error() string {
	if e.HasWait && e.Wait > 0 {
		return "The server is busy with log lines. Try again in " + formatWait(e.Wait) + "."
	}
	return "The server is busy with log lines. Try again soon."
}

// SendLogs posts app log lines to /api/v1/ops/logs.send over the same pinned HTTPS client.
// Redirects are never followed: the lines only ever go to the configured server.
func (c *Client) SendLogs(ctx context.Context, p LogsPayload) (*LogsResult, error) {
	if !strings.HasPrefix(c.base, "https://") {
		return nil, c.safeText("Log lines are only sent over https.")
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, c.safeText("The log lines could not be prepared.")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/api/v1/ops/logs.send", bytes.NewReader(raw))
	if err != nil {
		return nil, c.safe(err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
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
	defer resp.Body.Close()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, (64<<10)+1))
	if readErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, c.mapNetError(readErr)
	}
	if len(body) > 64<<10 {
		return nil, c.safeText("The server's answer about the log lines was too large.")
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, ErrRefused
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
		wait, has := retryAfterValue(resp.Header.Get("Retry-After"), time.Now())
		return nil, &LogsBusyError{Wait: wait, HasWait: has}
	}
	var env struct {
		OK     bool `json:"ok"`
		Result struct {
			Accepted int `json:"accepted"`
			Repeated int `json:"repeated"`
		} `json:"result"`
		Error *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if len(body) == 0 || json.Unmarshal(body, &env) != nil {
		return nil, c.safeText(fmtHTTPStatus(resp.StatusCode))
	}
	if !env.OK {
		code := ""
		msg := ""
		if env.Error != nil {
			code = strings.TrimSpace(env.Error.Code)
			msg = strings.TrimSpace(env.Error.Message)
		}
		if code == "busy" || strings.EqualFold(code, "busy") {
			wait, has := retryAfterValue(resp.Header.Get("Retry-After"), time.Now())
			return nil, &LogsBusyError{Wait: wait, HasWait: has}
		}
		if msg == "" {
			msg = "the server refused the log lines"
			if code != "" {
				msg += " (" + code + ")"
			}
		}
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return nil, c.safeText(msg)
	}
	if resp.StatusCode/100 != 2 {
		return nil, c.safeText(fmtHTTPStatus(resp.StatusCode))
	}
	return &LogsResult{Accepted: env.Result.Accepted, Repeated: env.Result.Repeated}, nil
}

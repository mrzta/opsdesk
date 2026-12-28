// Package helper implements the length-prefixed JSON RPC client for the
// privileged helper daemon (opsdesk/helper_rpc.py & opsdesk/adapters/helper.py).
package helper

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	DefaultSocket = "/run/opsdesk/helper.sock"
	MaxRequest    = 96 * 1024 * 1024
	MaxReply      = 256 * 1024 * 1024
)

// Client invokes commands on the privileged helper daemon.
type Client interface {
	Call(ctx context.Context, argv []string, stdin []byte) ([]byte, error)
	JSON(ctx context.Context, dst any, argv ...string) error
}

// HelperError matches opsdesk.errors.HelperError (truncated to last 500 chars when surfaced).
type HelperError struct {
	Message string
}

func (e *HelperError) Error() string {
	if len(e.Message) > 500 {
		return e.Message[len(e.Message)-500:]
	}
	return e.Message
}

type rpcRequest struct {
	Argv  []string `json:"argv"`
	Stdin string   `json:"stdin"`
}

type rpcReply struct {
	Code int    `json:"code"`
	Out  string `json:"out"`
	Err  string `json:"err"`
}

// SocketClient talks to opsdesk-vpn-helper over a Unix domain socket.
type SocketClient struct {
	Path    string
	Timeout time.Duration
}

// NewSocketClient returns a SocketClient with sensible defaults.
func NewSocketClient(path string) *SocketClient {
	if path == "" {
		path = DefaultSocket
	}
	return &SocketClient{
		Path:    path,
		Timeout: 180 * time.Second,
	}
}

// Call sends one framed request and reads one framed reply.
func (c *SocketClient) Call(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 180 * time.Second
	}
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "unix", c.Path)
	if err != nil {
		return nil, &HelperError{Message: fmt.Sprintf("helper unavailable: %v", err)}
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}

	req := rpcRequest{
		Argv:  argv,
		Stdin: base64.StdEncoding.EncodeToString(stdin),
	}
	if err := SendFrame(conn, req, MaxRequest); err != nil {
		return nil, &HelperError{Message: fmt.Sprintf("helper unavailable: %v", err)}
	}

	var reply rpcReply
	if err := RecvFrame(conn, &reply, MaxReply); err != nil {
		return nil, &HelperError{Message: fmt.Sprintf("helper unavailable: %v", err)}
	}
	out, err := base64.StdEncoding.DecodeString(reply.Out)
	if err != nil {
		return nil, &HelperError{Message: fmt.Sprintf("helper unavailable: bad base64: %v", err)}
	}
	if reply.Code != 0 {
		msg := reply.Err
		if msg == "" {
			msg = "helper failed"
		}
		return nil, &HelperError{Message: msg}
	}
	return out, nil
}

// JSON calls the helper and unmarshals the reply stdout into dst.
func (c *SocketClient) JSON(ctx context.Context, dst any, argv ...string) error {
	out, err := c.Call(ctx, argv, nil)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(out, dst); err != nil {
		return fmt.Errorf("invalid helper JSON: %w", err)
	}
	return nil
}

// SendFrame writes a 4-byte big-endian length prefix followed by JSON.
func SendFrame(w io.Writer, v any, limit int) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(data) > limit {
		return errors.New("frame too large")
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

// RecvFrame reads a 4-byte big-endian length prefix followed by a JSON object.
func RecvFrame(r io.Reader, dst any, limit int) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if int64(n) > int64(limit) {
		return errors.New("frame too large")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	return json.Unmarshal(buf, dst)
}

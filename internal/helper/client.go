// Package helper is how the web interface, which has no rights, asks the root helper (package root) for something:
// one request and one reply on a socket, each a length and JSON.
package helper

import (
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	MaxRequest = 96 * 1024 * 1024
	MaxReply   = 256 * 1024 * 1024
	patience   = 180 * time.Second // unless the caller says otherwise
)

// Caller asks for something.
type Caller interface {
	Call(ctx context.Context, argv []string, stdin []byte) ([]byte, error)
}

// Client also reads the answer.
type Client interface {
	Caller
	JSON(ctx context.Context, dst any, argv ...string) error
}

// HelperError is what the root helper refuses, in its own words.
type HelperError struct{ Message string }

func (e *HelperError) Error() string { return e.Message[max(0, len(e.Message)-500):] }

// Request and Reply are what goes over the socket.
type Request struct {
	Argv  []string `json:"argv"`
	Stdin []byte   `json:"stdin"`
}

type Reply struct {
	Code int    `json:"code"`
	Out  []byte `json:"out"`
	Err  string `json:"err"`
}

// SocketClient talks to the root helper over its socket.
type SocketClient struct{}

// Call sends one request and reads one reply.
func (SocketClient) Call(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	var reply Reply
	if err := exchange(ctx, Request{argv, stdin}, &reply); err != nil {
		return nil, &HelperError{Message: fmt.Sprintf("helper unavailable: %v", err)}
	}
	if reply.Code != 0 {
		return nil, &HelperError{Message: cmp.Or(reply.Err, "helper failed")}
	}
	return reply.Out, nil
}

func exchange(ctx context.Context, request Request, reply *Reply) error {
	if _, limited := ctx.Deadline(); !limited {
		var stop context.CancelFunc
		ctx, stop = context.WithTimeout(ctx, patience)
		defer stop()
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", "/run/opsdesk/helper.sock")
	if err != nil {
		return err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	if err := SendFrame(conn, request, MaxRequest); err != nil {
		return err
	}
	return RecvFrame(conn, reply, MaxReply)
}

// SendFrame writes the length of the JSON in four bytes, and the JSON.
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

// RecvFrame reads the same.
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

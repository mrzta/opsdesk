package root

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/mrzta/opsdesk/internal/helper"
)

const webUser = "opsdesk-vpn" // the web interface runs as this user

// Main is "opsdesk helper": one command from a root shell, or "serve" for the web interface.
func (h *Helper) Main(args []string, in io.Reader, out, errs io.Writer) int {
	var answer []byte
	var err error
	if len(args) == 1 && args[0] == "serve" {
		err = h.Serve()
	} else {
		answer, err = h.safely(args, in)
	}
	_, _ = out.Write(answer)
	h.later.Wait()
	if r := refusal(""); err != nil && !errors.As(err, &r) {
		err = die("helper failed: %v", err)
	}
	if err != nil {
		fmt.Fprintln(errs, err)
		return 1
	}
	return 0
}

// Serve answers the web interface on a socket that only root and its user can reach.
func (h *Helper) Serve() error {
	uid, gid := webIDs()
	dir := filepath.Join(h.Run, "opsdesk")
	path := filepath.Join(dir, "helper.sock")
	err := os.MkdirAll(dir, 0o750)
	err = errors.Join(err, os.Chown(dir, 0, gid), os.Chmod(dir, 0o750), removeFile(path)) //nolint:gosec // its group reaches the socket
	if err != nil {
		return err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return err
	}
	defer l.Close()
	if err = errors.Join(os.Chown(path, 0, gid), os.Chmod(path, 0o660)); err != nil { //nolint:gosec // as above
		return err
	}
	for {
		conn, err := l.AcceptUnix()
		if err != nil {
			return err
		}
		go func() {
			defer conn.Close()
			if from, err := peerUID(conn); err != nil || from != 0 && from != uid {
				log.Printf("refused a connection from user %d", from)
				return
			}
			h.handle(conn)
		}()
	}
}

func (h *Helper) handle(conn net.Conn) {
	var req helper.Request
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second)) // one who says nothing must not hold a place
	if err := helper.RecvFrame(conn, &req, helper.MaxRequest); err != nil || len(req.Argv) == 0 {
		_ = helper.SendFrame(conn, helper.Reply{Code: 2, Err: fmt.Sprintf("bad request: %v", err)}, helper.MaxReply)
		return
	}
	out, err := h.safely(req.Argv, bytes.NewReader(req.Stdin))
	reply := helper.Reply{Out: out}
	if err != nil {
		reply = helper.Reply{Code: 1, Err: tail(err.Error(), 500)}
	}
	_ = helper.SendFrame(conn, reply, helper.MaxReply)
}

// safely runs a command. What nobody expected goes to the log, with the command's name only:
// its arguments can hold names and secrets.
func (h *Helper) safely(argv []string, in io.Reader) (out []byte, err error) {
	name, began := strings.Join(argv[:min(1, len(argv))], ""), time.Now()
	defer func() {
		if p := recover(); p != nil {
			log.Printf("ERROR helper %s broke off: %v\n%s", name, p, debug.Stack())
			err = die("helper failed while running %s (see the log)", name)
		}
	}()
	out, err = h.Do(argv, in)
	if r := refusal(""); err != nil && !errors.As(err, &r) {
		log.Printf("helper %s: %v", name, err)
		err = die("helper failed: %v", err)
	}
	if took := time.Since(began); took > 20*time.Second {
		log.Printf("helper %s took %d s", name, int(took.Seconds()))
	}
	return out, err
}

// webIDs is the web interface's user and group; root's where it does not exist.
func webIDs() (uid, gid int) {
	u, err := user.Lookup(webUser)
	if err != nil {
		return 0, 0
	}
	uid, _ = strconv.Atoi(u.Uid)
	gid, _ = strconv.Atoi(u.Gid)
	return uid, gid
}

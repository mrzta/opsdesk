package ui

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"

	"wintray/internal/safe"
	"wintray/internal/window"
)

// pane is the window (desktop/gtk): a program of its own, that this one starts and talks to through two pipes, one message on each line.
type pane struct {
	in   io.WriteCloser
	last []byte
}

// openPane starts it. closed hears when it is gone; nil: the person closed it.
func openPane(program, place string, act func(window.Action), closed func(error)) (*pane, error) {
	cmd := exec.Command(program, place)
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, errors.New("the window could not be opened: " + err.Error())
	}
	go func() {
		defer safe.Recover(logApp, "window")
		lines := bufio.NewScanner(out)
		lines.Buffer(nil, window.MaxMessage)
		for lines.Scan() {
			if strings.HasPrefix(lines.Text(), "window ") {
				continue
			}
			a, err := window.ParseAction(lines.Text())
			if err != nil {
				logApp("[warn] the window's message was refused: %v", err)
				continue
			}
			act(a)
		}
		closed(cmd.Wait())
	}()
	return &pane{in: in}, nil
}

func (p *pane) view(data []byte) {
	if !bytes.Equal(data, p.last) {
		p.last = data
		_, _ = p.in.Write(append(bytes.Clone(data), '\n')) // when it is gone, closed says so
	}
}

func (p *pane) show(token string) {
	_, _ = io.WriteString(p.in, strings.TrimSpace("show "+token)+"\n")
}

package agent

import (
	"context"
	"errors"
	"fmt"

	"wintray/internal/safe"
)

const maxTerminalOutput = 512 << 20

func size(cols, rows int) (int, int) {
	if cols <= 0 || rows <= 0 {
		return 80, 24
	}
	return min(cols, 500), min(rows, 300)
}

// terminal runs one shell: its output goes up as data pieces, keys and resizes come down
// as events. The whole process tree dies with the job.
func (a *Agent) terminal(ctx context.Context, j *job) (any, string, error) {
	in, err := input[struct {
		Cols int `json:"cols"`
		Rows int `json:"rows"`
	}](j)
	if err != nil {
		return nil, "", err
	}
	t, err := a.Sys.OpenTerminal(size(in.Cols, in.Rows))
	if err != nil {
		return nil, "", err
	}
	done := make(chan struct{})
	defer close(done)
	defer t.Close()

	code := make(chan int, 1)
	go func() {
		code <- t.Wait()
		t.Close() // ends the output
	}()
	go func() {
		select {
		case <-ctx.Done():
			t.Close()
		case <-done:
		}
	}()
	go func() { // keys, apart from output so a busy shell cannot block Cancel
		defer safe.Recover(a.Log.Printf, "terminal keys")
		said := false // once is enough; what was typed is never logged
		for {
			var err error
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case e := <-j.events:
				if e.data != nil {
					_, err = t.Write(e.data)
				} else if e.cols > 0 && e.rows > 0 {
					err = t.Resize(size(e.cols, e.rows))
				}
			}
			if err != nil && !said {
				said = true
				a.Log.Printf("[error] term %.8s: the terminal did not take keys or a new size: %s", j.ID, err)
			}
		}
	}()

	chunks := make(chan []byte, 32)
	go func() {
		defer close(chunks)
		buf := make([]byte, 32<<10)
		for {
			n, err := t.Read(buf)
			if n > 0 {
				chunks <- append([]byte(nil), buf[:n]...)
			}
			if err != nil {
				return
			}
		}
	}()

	seq, total := 0, 0
	var failed error
	for piece := range chunks {
		// Put together what is already waiting, up to one piece.
		for more := true; more && len(piece) < pieceSize-(32<<10); {
			select {
			case next, ok := <-chunks:
				piece = append(piece, next...)
				more = ok
			default:
				more = false
			}
		}
		total += len(piece)
		// After a failure keep draining, so closing the terminal cannot block.
		if failed != nil || ctx.Err() != nil {
			continue
		}
		if total > maxTerminalOutput {
			failed = errors.New("The terminal wrote too much and was closed.")
		} else {
			failed = a.post(ctx, fmt.Sprintf("/api/agent/data/%s?seq=%d", j.ID, seq), "application/octet-stream", piece)
		}
		if failed != nil {
			go t.Close()
		}
		seq++
	}
	if failed != nil {
		return nil, "", failed
	}
	select {
	case exit := <-code:
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		return map[string]any{"exit_code": exit}, "", nil
	case <-ctx.Done():
		return nil, "", ctx.Err()
	}
}

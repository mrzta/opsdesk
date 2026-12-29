package helper

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

type counting struct {
	calls int
	err   error
}

func (c *counting) Call(context.Context, []string, []byte) ([]byte, error) {
	c.calls++
	return []byte{'0' + byte(c.calls)}, c.err
}

func TestCache(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		inner := &counting{}
		c := NewCachedClient(inner)
		ask := func(command string, answer, calls int) {
			t.Helper()
			var got int
			err := c.JSON(t.Context(), &got, command)
			if synctest.Wait(); err != nil || got != answer || inner.calls != calls {
				t.Errorf("%s: %d after %d calls, %v", command, got, inner.calls, err)
			}
		}
		ask("dns-status", 1, 1)
		ask("dns-status", 1, 1)
		ask("status", 2, 2) // quick ones are always asked
		c.Invalidate("cert-status")
		ask("dns-status", 1, 2)
		c.Invalidate("dns-status")
		ask("dns-status", 3, 3)
		time.Sleep(freshFor)
		ask("dns-status", 3, 4) // the old answer at once, and a new one behind it
		ask("dns-status", 4, 4)
		time.Sleep(goodFor)
		ask("dns-status", 5, 5)
		time.Sleep(freshFor)
		inner.err = errors.New("no")
		ask("dns-status", 5, 6)
		if _, err := c.Call(t.Context(), []string{"dns-status"}, nil); err == nil {
			t.Error("an answer is kept although there is none any more")
		}
	})
}

func TestFrames(t *testing.T) {
	var wire bytes.Buffer
	var got Request
	if err := SendFrame(&wire, Request{[]string{"status"}, []byte("in")}, MaxRequest); err != nil {
		t.Fatal(err)
	}
	frame := wire.Bytes()
	if err := RecvFrame(bytes.NewReader(frame), &got, MaxRequest); err != nil || got.Argv[0] != "status" || string(got.Stdin) != "in" {
		t.Error(got, err)
	}
	if RecvFrame(bytes.NewReader(frame), &got, 9) == nil || RecvFrame(bytes.NewReader(frame[:9]), &got, MaxRequest) == nil || SendFrame(&wire, frame, 9) == nil {
		t.Error("a frame that is too large, or cut off, is taken")
	}
}

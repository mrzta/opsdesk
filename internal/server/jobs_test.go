package server

import (
	"context"
	"testing"
	"time"
)

type breaking struct{ asked int }

func (b *breaking) Call(context.Context, []string, []byte) ([]byte, error) {
	b.asked++
	panic("a mistake in here")
}

// What breaks in the work of the first moment does not take the web interface, and the VPN with it, at each start anew.
func TestTheFirstWorkEndsNothingElse(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer stop()
	b := &breaking{}
	serverWith(t, b, 8, 1, "").RunJobs(ctx)
	if b.asked == 0 {
		t.Error("nothing was done")
	}
}

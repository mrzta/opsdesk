package core

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mrzta/opsdesk/internal/config"
	"github.com/mrzta/opsdesk/internal/helper"
	"github.com/mrzta/opsdesk/internal/invites"
	"github.com/mrzta/opsdesk/internal/jsonstate"
)

func TestPCCodes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pc-vpn.json")
	s := NewPCStore(path)
	first, _, err := s.NewCode("pc")
	if err != nil {
		t.Fatal(err)
	}
	second, _, _ := s.NewCode("pc")
	if d, _, _ := s.UseCode(first); d != "" {
		t.Error("an earlier code for the same device still works")
	}
	saved := s.read()
	saved.Next = &Place{Endpoint: "a:1"} // as versions up to 4.3 announced it
	if err := jsonstate.WriteJSON(path, saved); err != nil {
		t.Fatal(err)
	}
	again := NewPCStore(path) // after a restart
	if d, _, _ := again.UseCode(" " + second[:9] + "  " + second[10:]); d != "pc" {
		t.Errorf("the code is for %q", d)
	}
	if d, _, _ := again.UseCode(second); d != "" {
		t.Error("a code worked twice")
	}
	if n := again.Next(); n == nil || n.Endpoint != "a:1" {
		t.Errorf("the move was forgotten: %v", n)
	}
	for range maxPCCodes + 5 {
		if _, _, err := again.NewCode(first); err != nil {
			t.Fatal(err)
		}
		first += "x"
	}
	if n := len(again.read().Codes); n != maxPCCodes {
		t.Errorf("%d codes kept", n)
	}
}

// slowPC is a root helper that takes a moment to let a key in, and may refuse it.
type slowPC struct {
	namesHelper
	refuses bool
}

func (h *slowPC) Call(ctx context.Context, argv []string, body []byte) ([]byte, error) {
	if argv[0] == "client-key-prepare" {
		if time.Sleep(time.Second); h.refuses {
			return nil, &helper.HelperError{Message: "no"}
		}
	}
	return h.namesHelper.Call(ctx, argv, body)
}

// A code works once, and counts as used only when the PC got in with it.
func TestACodeIsNotUsedUpForNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir, h := t.TempDir(), &slowPC{namesHelper: namesHelper{own: map[string]string{}}, refuses: true}
		op := NewOpContext(config.Config{State: dir, ActionLog: filepath.Join(dir, "actions.log"), Auth: "password"}, h)
		admin := func(more string) {
			if err := os.WriteFile(op.Config.AdminFile(), []byte(`{"user":"admin"`+more+`}`), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		key := base64.StdEncoding.EncodeToString(make([]byte, 32))
		join := func(code string) string {
			found, err := PCJoin(t.Context(), op, code, key)
			var refused *OpError
			switch {
			case err == nil && found["token"] != "":
				return "in"
			case errors.As(err, &refused):
				return refused.Code
			}
			return fmt.Sprint(err)
		}
		code, _, err := op.PCs.NewCode("pc")
		if err != nil {
			t.Fatal(err)
		}
		admin("")
		if got := join(code); got != "invalid_code" {
			t.Errorf("without a second factor: %s", got)
		}
		admin(`,"totp":{"secret":"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ","last_step":-1,"recovery":[]}`)
		if got := join(code); got != "refused" {
			t.Fatalf("the helper refuses: %s", got)
		}
		h.refuses = false
		// Three at the same moment: one gets in.
		got := make(chan string, 3)
		for range cap(got) {
			go func() { got <- join(code) }()
		}
		all := []string{<-got, <-got, <-got}
		if slices.Sort(all); !slices.Equal(all, []string{"in", "invalid_code", "invalid_code"}) {
			t.Errorf("three at once: %v", all)
		}
		if got := join(code); got != "invalid_code" {
			t.Errorf("once more: %s", got)
		}
		// While it is tried somebody makes a newer one, or its time ends: then it does not come back.
		h.refuses = true
		older, _, _ := op.PCs.NewCode("pc")
		go join(older)
		synctest.Wait()
		newer, _, _ := op.PCs.NewCode("pc")
		time.Sleep(2 * time.Second)
		if d, _, _ := op.PCs.UseCode(older); d != "" {
			t.Error("the older one came back")
		}
		if d, _, _ := op.PCs.UseCode(newer); d != "pc" {
			t.Error("the newer one is gone")
		}
		late, _, _ := op.PCs.NewCode("pc")
		time.Sleep(pcCodeSecs*time.Second - time.Second/2)
		join(late)
		if d, _, _ := op.PCs.UseCode(late); d != "" {
			t.Error("a code works after its time")
		}
	})
}

// Whoever has something of a device that was removed gets no other device of that name with it.
func TestNothingOfARemovedDeviceIsLeft(t *testing.T) {
	dir := t.TempDir()
	op := NewOpContext(config.Config{State: dir, ActionLog: filepath.Join(dir, "actions.log")}, &slowPC{namesHelper: namesHelper{own: map[string]string{}}})
	code, _, err1 := op.PCs.NewCode("pc")
	others, _, err2 := op.PCs.NewCode("tv")
	token, _, err3 := op.AppTokens.Create("PC pc", "manage", "pc", 0)
	_, _, err4 := op.Invites.Create("pc", "", "24h", "admin")
	// The links can not be saved: that keeps nothing else. There the path of a new file beside them is too long.
	deep := dir
	for len(deep) < 4080 {
		deep = filepath.Join(deep, strings.Repeat("d", min(200, 4080-len(deep))))
	}
	if err := errors.Join(err1, err2, err3, err4, os.MkdirAll(deep, 0o700), os.Link(op.Config.Path("invites.json"), filepath.Join(deep, "i"))); err != nil {
		t.Fatal(err)
	}
	op.Invites = invites.NewStore(filepath.Join(deep, "i"))
	if said := op.endAccess("pc"); len(said) != 1 {
		t.Errorf("the admin is told %v", said)
	}
	if op.AppTokens.Verify(token, "10.8.0.2") != nil {
		t.Error("its app goes on")
	}
	if d, _, _ := op.PCs.UseCode(code); d != "" {
		t.Error("its code works")
	}
	if d, _, _ := op.PCs.UseCode(others); d != "tv" {
		t.Error("the code of another device is gone")
	}
}

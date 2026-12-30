package core

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mrzta/opsdesk/internal/config"
	"github.com/mrzta/opsdesk/internal/domain"
	"github.com/mrzta/opsdesk/internal/history"
	"github.com/mrzta/opsdesk/internal/invites"
	"github.com/mrzta/opsdesk/internal/mail"
	"github.com/mrzta/opsdesk/internal/updates"
)

// exitsHelper is the root helper as far as mails need it.
type exitsHelper struct {
	lost   map[string]int64
	silent bool // no exit looks alive, as just after a start
	broken bool
}

func (h *exitsHelper) Call(_ context.Context, argv []string, _ []byte) ([]byte, error) {
	if argv[0] == "snapshot" {
		return []byte(`{"clients":[{"name":"phone","ip":"10.8.0.2","enabled":true}]}`), nil
	}
	if h.broken {
		return nil, errors.New("clients.txt can not be read")
	}
	nodes := []any{map[string]any{"name": "home-lan", "exit": false, "lost": 9999}}
	for name, lost := range h.lost {
		nodes = append(nodes, map[string]any{"name": name, "exit": true, "lost": lost, "alive": lost == 0 && !h.silent})
	}
	return json.Marshal(map[string]any{"nodes": nodes})
}

type sentMail struct {
	mail.Account
	to, subject, text string
}

func postOffice(t *testing.T, h *exitsHelper) (op OpContext, sent *[]sentMail, broken *error) {
	t.Helper()
	dir := t.TempDir()
	op = NewOpContext(config.Config{State: dir, ActionLog: filepath.Join(dir, "actions.log"), ServerName: "tower", Version: "4.9.0"}, h)
	sent, broken = &[]sentMail{}, new(error)
	var one sync.Mutex // some mails go out in the background
	op.Mail.Send = func(_ context.Context, a mail.Account, to, subject, text string) error {
		one.Lock()
		defer one.Unlock()
		if *broken == nil {
			*sent = append(*sent, sentMail{a, to, subject, text})
		}
		return *broken
	}
	return op, sent, broken
}

var account = saveMailInput{Host: "SMTP.example.com ", Port: 587, User: "me", Password: "secret-word", From: "vpn@example.com", To: "Owner <me@example.com>"}

func TestTheMailAccount(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		op, sent, broken := postOffice(t, &exitsHelper{})
		*broken = errors.New("it refused the password of me@example.com")
		if _, err := saveMail(ctx, op, account); err == nil || err.Error() != (*broken).Error() || op.Mail.load().Host != "" {
			t.Fatalf("an account that does not work is kept: %v", err)
		}
		if _, err := chooseNews(ctx, op, chooseNewsInput{On: []string{"exit"}}); err == nil {
			t.Error("news without an account")
		}
		*broken = nil
		if _, err := saveMail(ctx, op, account); err != nil {
			t.Fatal(err)
		}
		if got := (*sent)[0]; got.Host != "smtp.example.com" || got.Password != "secret-word" || got.to != "me@example.com" || !strings.Contains(got.subject, "tower") {
			t.Errorf("%+v", got)
		}
		view, _ := viewMail(ctx, op, noInput{})
		shown, _ := json.Marshal(view)
		file, _ := os.ReadFile(op.Config.Path("mail.json"))
		log, _ := os.ReadFile(op.Config.ActionLog)
		for what, text := range map[string]string{"the page": string(shown), "the file": string(file), "the log": string(log)} {
			if strings.Contains(text, "secret-word") || what != "the page" && strings.Contains(text, "@example.com") {
				t.Errorf("%s says too much: %s", what, text)
			}
		}
		if !strings.Contains(string(shown), `"on":[]`) || !strings.Contains(string(shown), `"has_password":true`) {
			t.Errorf("%s", shown)
		}

		// Without the password: the same server is fine, any other never gets it. The old address hears that it was replaced.
		same := account
		same.Password, same.To = "", "other@example.com"
		_, err := saveMail(ctx, op, same)
		synctest.Wait()
		if err != nil || len(*sent) != 3 || (*sent)[1].Password != "secret-word" || (*sent)[1].to != "other@example.com" {
			t.Fatal(err, *sent)
		}
		if last := (*sent)[2]; last.to != "me@example.com" || !strings.Contains(last.text, "another address") || strings.Contains(last.text, "other@") {
			t.Errorf("%+v", last)
		}
		for _, change := range []func(in *saveMailInput){
			func(in *saveMailInput) { in.Host = "smtp.example.org" }, func(in *saveMailInput) { in.Port = 465 }, func(in *saveMailInput) { in.User = "you" },
			func(in *saveMailInput) { in.Host = "https://smtp.example.com" }, func(in *saveMailInput) { in.Port = 0 }, func(in *saveMailInput) { in.To = "nobody" },
		} {
			in := same
			change(&in)
			if _, err := saveMail(ctx, op, in); err == nil || len(*sent) != 3 {
				t.Errorf("%+v was taken", in)
			}
		}
		if _, err := chooseNews(ctx, op, chooseNewsInput{On: []string{"exit", "weather"}}); err == nil {
			t.Error("news about the weather")
		}

		// An intruder signs in and takes the account away: the owner hears of both.
		if _, err := chooseNews(ctx, op, chooseNewsInput{On: []string{"signin"}}); err != nil {
			t.Fatal(err)
		}
		SignedIn(op, "")
		Guessed(op, 20)
		Knows(op, 5)
		_, err = removeMail(ctx, op, noInput{})
		synctest.Wait()
		all := ""
		for _, m := range (*sent)[3:] {
			all += m.to + " " + m.text
		}
		if err != nil || op.Mail.load().Host != "" || op.Mail.load().Password != "" || !strings.Contains(all, "other@example.com") ||
			!strings.Contains(all, "Somebody signed in") || !strings.Contains(all, "20 wrong passwords") || !strings.Contains(all, "5 wrong two-factor codes") || !strings.Contains(all, "its last mail") {
			t.Error(err, all)
		}
		if _, err := os.Stat(op.Config.Path("mail.json")); err == nil {
			t.Error("the account is still there")
		}
	})
}

func TestNews(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, h := t.Context(), &exitsHelper{lost: map[string]int64{"PIA": 0}}
		op, sent, broken := postOffice(t, h)
		added, over := []history.Event{{Type: "client_added", Client: "phone"}, {Type: "client_online", Client: "phone"}, {Type: "tunnel_up"}}, []string{"tv"}
		seen := 0
		minute := func(want ...string) {
			t.Helper()
			err := op.mailNews(ctx, added, over)
			synctest.Wait()
			if err != nil && *broken == nil && !h.broken {
				t.Fatal(err)
			}
			got := []string{}
			for _, m := range (*sent)[seen:] {
				got = append(got, m.subject+"|"+m.text)
			}
			if seen = len(*sent); len(got) != min(1, len(want)) {
				t.Fatalf("%d mails: %q", len(got), got)
			}
			for _, w := range want {
				if !strings.Contains(got[0], w) {
					t.Errorf("no %q in %q", w, got[0])
				}
			}
			added, over = nil, nil
			time.Sleep(time.Minute)
		}
		minute()
		if _, err := saveMail(ctx, op, account); err != nil {
			t.Fatal(err)
		}
		seen = len(*sent)
		SignedIn(op, "")
		added, over = []history.Event{{Type: "client_added", Client: "phone"}}, []string{"tv"}
		minute() // nothing is chosen yet, so nothing is told
		released := func(version string) {
			t.Helper()
			if err := op.Updates.Change(func(x *updates.Settings) {
				x.Last = map[string]any{"latest": map[string]any{"version": version}, "newer": []any{map[string]any{"version": version}}}
			}); err != nil {
				t.Fatal(err)
			}
		}
		choose := func(on ...string) {
			t.Helper()
			if _, err := chooseNews(ctx, op, chooseNewsInput{On: on}); err != nil {
				t.Fatal(err)
			}
		}
		released("5.0.0")
		choose("exit", "update", "signin")
		minute() // 5.0.0 was out already
		h.lost["PIA"] = exitGone - 1
		minute()
		h.lost["PIA"] = exitGone
		minute("tower: Exit node PIA is gone", "for 5 minutes", "OpsDesk VPN on tower")
		h.lost["PIA"] += 60
		minute()
		// This server starts again: for some minutes it knows nothing of the exit, which is no news.
		h.lost["PIA"], h.silent = 0, true
		minute()
		minute()
		h.silent = false // and then every link seems alive for a moment
		minute()
		h.lost["PIA"] = 80
		minute()
		minute()
		h.lost["PIA"] = 0
		minute()
		minute()
		// The mail server is away: everything waits, and comes in one mail.
		*broken = errors.New("no answer")
		op.CallerIP = "203.0.113.9"
		SignedIn(op, "Mozilla/5.0 (Windows NT 10.0) Firefox/140.0")
		minute()
		if x := op.Mail.load(); x.Problem != "no answer" || len(x.Waiting) != 2 {
			t.Fatalf("%+v", x)
		}
		*broken = nil
		minute() // it does not ask again at once
		time.Sleep(mailAgain)
		minute("tower: 2 things happened", "PIA answers again", "from the address 203.0.113.9")
		if x := op.Mail.load(); x.Problem != "" || len(x.Waiting) != 0 || len(x.Gone) != 0 {
			t.Fatalf("%+v", x)
		}
		h.broken = true // no news of the exits, but all the rest
		released("5.0.1")
		minute("Version 5.0.1 is out", "this server has 4.9.0")
		minute()
		// The certificate should have been renewed long ago. That is told once, and again when another one ends.
		op.Domain = domain.Sandbox("vpn.example.com", time.Now().AddDate(0, 0, -30), time.Now().AddDate(0, 0, 60))
		minute()
		op.Domain = domain.Sandbox("vpn.example.com", time.Now().AddDate(0, 0, -80), time.Now().AddDate(0, 0, 10))
		minute("The certificate of vpn.example.com ends soon", "The VPN goes on")
		minute()
		op.Domain = domain.Sandbox("vpn.example.com", time.Now().AddDate(0, 0, -80), time.Now().AddDate(0, 0, 9))
		minute("ends soon")
		op.Domain = nil
		choose("device")
		if err := op.Meta.Set("phone", func(e map[string]any) { e["person"], e["display_name"] = "anna", "Pixel" }); err != nil {
			t.Fatal(err)
		}
		added, over = []history.Event{{Type: "client_added", Client: "phone"}}, []string{"tv"}
		minute("Pixel of anna was added", "The time that you gave tv is up")

		// Less and less often, and not for ever. A sign-in does not drown in other news.
		choose("device", "signin")
		tries := 0
		op.Mail.Send = func(context.Context, mail.Account, string, string, string) error { tries++; return errors.New("no") }
		SignedIn(op, "")
		synctest.Wait()
		for range mailMost + 5 {
			added = append(added, history.Event{Type: "client_added", Client: "phone"})
		}
		if err := op.mailNews(ctx, added, nil); err != nil {
			t.Fatal(err)
		}
		if x := op.Mail.load(); len(x.Waiting) != mailMost || x.Waiting[0].Kind != "signin" {
			t.Errorf("%d wait, the first is %+v", len(x.Waiting), x.Waiting[0])
		}
		for range 5 * 24 * 60 {
			_ = op.Mail.flush(ctx, "tower")
			time.Sleep(time.Minute)
		}
		if n := len(op.Mail.load().Waiting); tries > 12 || n != 0 {
			t.Errorf("%d tries, %d still wait", tries, n)
		}
	})
}

// What went out does not go out again when the file can not be saved, and an account that came meanwhile keeps its own state.
func TestAMailGoesOutOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		op, sent, _ := postOffice(t, &exitsHelper{})
		tell := func() {
			t.Helper()
			if err := op.Mail.change(func(x *savedMail) bool { return x.add("signin", "s", "t") }); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := saveMail(ctx, op, account); err != nil {
			t.Fatal(err)
		}
		if _, err := chooseNews(ctx, op, chooseNewsInput{On: []string{"signin"}}); err != nil {
			t.Fatal(err)
		}
		tell()
		full, _ := os.ReadFile(op.Mail.path)
		waits := op.Mail.load().Waiting[0]
		for range 3 {
			_ = op.Mail.flush(ctx, "tower")
			op.Mail.sent[waits] = true
			if err := os.WriteFile(op.Mail.path, full, 0o600); err != nil { // as if it had not been saved
				t.Fatal(err)
			}
		}
		if len(*sent) != 2 {
			t.Errorf("%d mails", len(*sent))
		}

		clear(op.Mail.sent)
		op.Mail.Send = func(context.Context, mail.Account, string, string, string) error {
			time.Sleep(20 * time.Second)
			return errors.New("too late")
		}
		go func() { _ = op.Mail.flush(ctx, "tower") }()
		time.Sleep(time.Second)
		if err := op.Mail.change(func(x *savedMail) bool { x.Host = "smtp.example.net"; return true }); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		if x := op.Mail.load(); x.Problem != "" || !op.Mail.next.IsZero() || len(x.Waiting) != 1 {
			t.Errorf("the new account has the fault of the old one: %+v", x)
		}
		go func() { _ = op.Mail.flush(ctx, "tower") }()
		time.Sleep(time.Second)
		if err := os.Remove(op.Mail.path); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		if _, err := os.Stat(op.Mail.path); err == nil {
			t.Error("a removed account came back")
		}
	})
}

// The addresses are encrypted in the file: also those that an older version left there, and a key that is gone does not cost them.
func TestTheAddressesAreEncrypted(t *testing.T) {
	op, _, _ := postOffice(t, &exitsHelper{})
	path := op.Config.Path("mail.json")
	const old = `{"host":"smtp.example.com","port":587,"user":"me@example.com","password":"","from":"vpn@example.com","to":"me@example.com","on":["exit"],"waiting":null,"gone":null,"version":"","problem":"550 vpn@example.com"}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if x := op.Mail.load(); x.To != "me@example.com" || x.User != "me@example.com" {
		t.Fatalf("what an older version saved is not read: %+v", x)
	}
	for range 2 {
		if err := op.Mail.Seal(); err != nil {
			t.Fatal(err)
		}
	}
	file, _ := os.ReadFile(path)
	if strings.Contains(string(file), "@") || !strings.Contains(string(file), "smtp.example.com") {
		t.Errorf("%s", file)
	}
	if x := op.Mail.load(); x.To != "me@example.com" || x.User != "me@example.com" || x.From != "vpn@example.com" || x.Problem != "550 vpn@example.com" || !slices.Equal(x.On, []string{"exit"}) {
		t.Errorf("%+v", x)
	}

	key := op.Config.Path("master.key")
	if err := os.Rename(key, key+".away"); err != nil {
		t.Fatal(err)
	}
	if err := op.Mail.change(func(x *savedMail) bool { x.On = nil; return true }); err == nil {
		t.Error("saved without the addresses")
	}
	if now, _ := os.ReadFile(path); string(now) != string(file) {
		t.Errorf("they are lost: %s", now)
	}
	if err := os.Rename(key+".away", key); err != nil {
		t.Fatal(err)
	}
	if x := op.Mail.load(); x.To != "me@example.com" {
		t.Errorf("%+v", x)
	}
}

func TestAnInvitationByMail(t *testing.T) {
	ctx := t.Context()
	op, sent, _ := postOffice(t, &exitsHelper{})
	_, token, err := op.Invites.Create("phone", "", "24h", "admin")
	if err != nil {
		t.Fatal(err)
	}
	in := mailInviteInput{Token: token, To: "anna@example.com", Address: "https://203.0.113.5:8090/"}
	if _, err := mailInvite(ctx, op, in); err == nil {
		t.Error("sent without an account")
	}
	if _, err := saveMail(ctx, op, account); err != nil {
		t.Fatal(err)
	}
	if _, err := mailInvite(ctx, op, in); err != nil {
		t.Fatal(err)
	}
	if got := (*sent)[1]; got.to != "anna@example.com" || !strings.Contains(got.text, "\nhttps://203.0.113.5:8090/i/"+token+"\n") || !strings.Contains(got.text, "phone") {
		t.Errorf("%+v", got)
	}
	if log, _ := os.ReadFile(op.Config.ActionLog); strings.Contains(string(log), token) || strings.Contains(string(log), "anna@") {
		t.Errorf("the log has the link or the address: %s", log)
	}
	for _, change := range []func(in *mailInviteInput){
		func(in *mailInviteInput) { in.Address = "http://203.0.113.5:8090" }, func(in *mailInviteInput) { in.Address = "https://203.0.113.5/other" },
		func(in *mailInviteInput) { in.Address = "https://a@b" }, func(in *mailInviteInput) { in.To = "anna" }, func(in *mailInviteInput) { in.Token = "x" },
	} {
		bad := in
		change(&bad)
		if _, err := mailInvite(ctx, op, bad); err == nil {
			t.Errorf("%+v was sent", bad)
		}
	}
	// Nobody is sent into a browser that can not check the server, or only with a warning. With a trusted certificate it is the easy way.
	for _, c := range []struct {
		person, trusted bool
		has, not        string
	}{{true, false, "Enter it by hand", "Open this link on"}, {true, false, "where it asks for the server", "Connect this Android phone"}, {true, true, "Connect this Android phone", "Wi-Fi"},
		{false, false, "never on a public Wi-Fi", "Enter it by hand"}, {false, true, "Open the link on that device", "Wi-Fi"}} {
		rec, o := &invites.Record{Client: "phone"}, op
		if c.person {
			rec = &invites.Record{Person: "anna"}
		}
		if c.trusted {
			o.Config.CanonicalURL = "https://vpn.example.com"
		}
		if text := o.invitation(rec, "https://vpn.example.com/i/x"); !strings.Contains(text, c.has) || strings.Contains(text, c.not) || !strings.Contains(text, "\nhttps://vpn.example.com/i/x\n") {
			t.Errorf("%+v: %s", c, text)
		}
	}
	if ok, _ := op.Invites.Open(token, "", ""); !ok {
		t.Fatal("it does not open")
	}
	if _, err := mailInvite(ctx, op, in); err == nil || len(*sent) != 2 {
		t.Error("a used link was sent")
	}
}

package auth

import (
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mrzta/opsdesk/internal/secretbox"
)

const password = "correct horse battery"

func TestAccount(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		s := NewAccountStore(filepath.Join(dir, "admin.json"))
		a := NewAuthService(s, NewSessionStore(filepath.Join(dir, "sessions.json")), true)
		must := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
		}
		saved := func() string { text, _ := os.ReadFile(s.path); return string(text) }
		must(s.CreateAccount("admin", password))
		if s.CreateAccount("other", password) == nil {
			t.Error("a second account")
		}
		admin, _ := s.Load()
		right := func(admin map[string]any, user, password string) bool {
			ok, _ := a.CheckCredentials(admin, user, password)
			return ok
		}
		if !strings.Contains(saved(), "$argon2id$v=19$m=65536,t=3,p=4$") || !right(admin, "admin", password) ||
			right(admin, "admin", "wrong") || right(admin, "root", password) || right(nil, "", "") {
			t.Error("the password is not checked right")
		}
		sid, err := a.Sessions.Create("Browser", "10.0.0.1")
		must(err)
		here := SessionData{User: "admin", FP: Fingerprint(admin), SID: sid}
		if !a.IsLoggedIn(here, "10.0.0.1") {
			t.Error("signed in, and not let in")
		}

		secret, err := s.BeginTOTP()
		must(err)
		if strings.Contains(saved(), secret) || !strings.Contains(saved(), secretbox.Prefix) {
			t.Error("the secret is not sealed")
		}
		code := func(steps int64) string {
			c, err := TOTPCode(secret, time.Now().Unix()/TOTPStep+steps)
			must(err)
			return c
		}
		time.Sleep((setupFor - 1) * time.Second)
		codes, err := s.ConfirmTOTP(code(-1)[:3] + " " + code(-1)[3:])
		must(err)
		if len(codes) != RecoveryCount || !s.TOTPEnabled() {
			t.Fatal("two-factor sign-in is not on")
		}
		for _, step := range []struct{ code, how string }{
			{code(-1), ""}, {code(0), "totp"}, {code(0), ""}, {code(2), ""}, {codes[0], "recovery"}, {codes[0], ""}, {strings.ToUpper(codes[1]), "recovery"}, {"", ""},
		} {
			if how := s.useSecondFactor(step.code); how != step.how {
				t.Errorf("%s: %q instead of %q", step.code, how, step.how)
			}
		}
		if n := s.RecoveryLeft(); n != RecoveryCount-2 {
			t.Errorf("%d recovery codes left", n)
		}
		must(os.WriteFile(filepath.Join(dir, "master.key"), make([]byte, secretbox.KeyLen), 0o600)) // of another server
		empty, _ := TOTPCode("AAAAAAAA", 1)
		if s.useSecondFactor(empty) != "" || s.useSecondFactor(code(1)) != "" {
			t.Error("a code is good although the secret is not readable")
		}

		must(s.SetPassword("admin", "another password"))
		if !s.TOTPEnabled() || a.IsLoggedIn(here, "10.0.0.1") {
			t.Error("a new password signs everybody out, and leaves the rest")
		}
		must(s.SetPassword("root", password))
		if s.TOTPEnabled() {
			t.Error("another name keeps the second factor of the old one")
		}
		if _, err := s.BeginTOTP(); err != nil || !s.PendingTOTP() {
			t.Error("no set-up")
		}
		time.Sleep(setupFor * time.Second)
		if s.PendingTOTP() {
			t.Error("a set-up lasts forever")
		}
		if s.SetPassword("admin", "short") == nil || s.SetPassword("a b", password) == nil {
			t.Error("a bad name or password is taken")
		}
	})
}

// Many codes at the same moment are no more tries than one after the other, and nobody waits behind a crowd.
func TestManyAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		s := NewAccountStore(filepath.Join(dir, "admin.json"))
		a := NewAuthService(s, NewSessionStore(filepath.Join(dir, "sessions.json")), true)
		if err := os.WriteFile(s.path, []byte(`{"user":"admin","totp":{"secret":"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ","last_step":-1}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		var all sync.WaitGroup
		var checked atomic.Int32
		for range 200 {
			all.Go(func() {
				if _, wait, _ := a.SecondFactor("192.0.2.1", "000000"); wait == 0 {
					checked.Add(1)
				}
			})
		}
		all.Wait()
		if checked.Load() != 5 {
			t.Errorf("%d codes were checked", checked.Load())
		}
		a.waiting.Add(mostWaiting)
		if _, busy := a.CheckCredentials(nil, "admin", password); !busy || a.waiting.Load() != mostWaiting {
			t.Error("one more waits")
		}
		a.waiting.Add(-1)
		if _, busy := a.CheckCredentials(nil, "admin", password); busy {
			t.Error("there was room")
		}
	})
}

// What the standards and version 4.2 make of the same.
func TestOtherImplementations(t *testing.T) {
	if code, _ := TOTPCode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 1); code != "287082" {
		t.Error(code)
	}
	const saved = "$argon2id$v=19$m=65536,t=3,p=4$MIIRqgvgQbgj220jfp0MPA$YfwJSVjtjSU0zzV/P3S9nnQ/USre2wvJMjfCIjrTQbg"
	if !rightPassword(saved, "correct horse battery staple") || rightPassword("not a hash", "") || rightPassword("$argon2id$v=19$m=8,t=1,p=1$$", "") {
		t.Error("a saved password is read wrong")
	}
}

// A secret in plain text comes from a restored backup.
func TestSeal(t *testing.T) {
	s := NewAccountStore(filepath.Join(t.TempDir(), "admin.json"))
	if err := os.WriteFile(s.path, []byte(`{"totp":{"secret":"PLAIN","last_step":7},"more":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Seal(); err != nil {
		t.Fatal(err)
	}
	admin, _ := s.Load()
	if text, _ := os.ReadFile(s.path); strings.Contains(string(text), "PLAIN") || s.unseal(part(admin, "totp")) != "PLAIN" || admin["more"] != 1.0 {
		t.Errorf("%s", text)
	}
}

func TestSessions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewSessionStore(filepath.Join(t.TempDir(), "sessions.json"))
		first, _ := s.Create("First", "192.0.2.1")
		if text, _ := os.ReadFile(s.path); strings.Contains(string(text), first) {
			t.Error("the id itself is saved")
		}
		time.Sleep(confirmedFor * time.Second)
		if s.Confirmed(first) {
			t.Error("confirmed for ever")
		}
		s.Confirm(first)
		if !s.Confirmed(first) || s.Confirmed("") || !s.CheckAndTouch(first, "192.0.2.9") || s.CheckAndTouch("", "192.0.2.9") {
			t.Error("the wrong session goes on")
		}
		for range maxSessions {
			time.Sleep(time.Second)
			if _, err := s.Create("More", "192.0.2.2"); err != nil {
				t.Fatal(err)
			}
		}
		last, _ := s.Create("Last", "192.0.2.3")
		if rows, current := s.Listing(last); len(rows) != maxSessions || rows[0] != current && rows[1] != current || s.CheckAndTouch(first, "") {
			t.Errorf("%d sessions", len(rows))
		}
		if err := s.EndOthers(last); err != nil || !s.CheckAndTouch(last, "192.0.2.3") {
			t.Error("this browser was signed out too")
		}
		// Who goes on working stays signed in, but not for ever.
		for range 13 {
			if time.Sleep(time.Hour); !s.CheckAndTouch(last, "192.0.2.3") {
				t.Fatal("signed out in the middle of the work")
			}
		}
		used, _ := s.Create("Used", "192.0.2.4")
		for at := time.Duration(0); at < signedInAtMost-time.Hour; at += time.Hour {
			if time.Sleep(time.Hour); !s.CheckAndTouch(used, "192.0.2.4") {
				t.Fatalf("signed out after %v", at)
			}
		}
		if time.Sleep(time.Hour); s.CheckAndTouch(used, "192.0.2.4") {
			t.Error("a session that is used has no end")
		}
		idle, _ := s.Create("Idle", "192.0.2.5")
		time.Sleep(signedInFor)
		if s.CheckAndTouch(idle, "192.0.2.5") {
			t.Error("a session has no end")
		}
	})
}

// A key of which the power left a part is replaced as a whole: what was there is not written over.
func TestHalfAKeyForTheCookies(t *testing.T) {
	dir := t.TempDir()
	path, same := filepath.Join(dir, "secret_key"), filepath.Join(dir, "same")
	if err := os.WriteFile(path, []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, same); err != nil {
		t.Skip("no links here:", err)
	}
	value := NewCookieCodec(dir).encode(SessionData{SID: "abc"})
	if got := NewCookieCodec(dir).Decode(value); got.SID != "abc" {
		t.Errorf("after a restart: %+v", got)
	}
	if left, _ := os.ReadFile(same); string(left) != "half" {
		t.Errorf("written in place: %q", left)
	}
}

func TestCookie(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		c := NewCookieCodec(dir)
		value := c.encode(SessionData{SID: "abc"})
		if got := NewCookieCodec(dir).Decode(value); got.SID != "abc" { // after a restart
			t.Errorf("%+v", got)
		}
		_, payload, _ := strings.Cut(value, ".")
		for _, bad := range []string{value + "x", "v2." + payload, "eyJ1c2VyIjoiYWRtaW4ifQ.Z12345.fake-hmac-sig", "", NewCookieCodec(t.TempDir()).encode(SessionData{SID: "abc"})} {
			if c.Decode(bad).SID != "" {
				t.Errorf("%s is taken", bad)
			}
		}
		for _, signedIn := range []bool{false, true} {
			w := httptest.NewRecorder()
			c.WriteCookie(w, SessionData{SID: "abc"})
			c.WriteCookie(w, SessionData{SID: "abc", Permanent: signedIn})
			ck := w.Result().Cookies()
			if len(ck) != 1 || !ck[0].HttpOnly || !ck[0].Secure || ck[0].Expires.IsZero() == signedIn {
				t.Errorf("signed in %v: %+v", signedIn, ck)
			}
		}
		time.Sleep(signedInFor + time.Second)
		if c.Decode(value).SID != "" {
			t.Error("a cookie has no end")
		}
	})
}

func TestLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := NewRateLimiter(5)
		for _, want := range []int{300, 600, 1200} {
			for range 4 {
				r.Try("a")
			}
			if r.RetryAfter("a") != 0 {
				t.Error("locked too early")
			}
			if r.Try("a"); r.RetryAfter("a") != want || r.RetryAfter("b") != 0 {
				t.Errorf("%d seconds instead of %d", r.RetryAfter("a"), want)
			}
			time.Sleep(time.Duration(want) * time.Second)
		}
		for range 5 { // too slowly to count
			r.Try("c")
			time.Sleep(failWindow / 4)
		}
		if r.RetryAfter("c") != 0 {
			t.Error("tries count for ever")
		}
		for i := range 4 {
			for range 3 { // right ones do not count, whatever was before
				r.Try("d")
				r.Undo("d")
			}
			if r.Try("d"); r.RetryAfter("d") != 0 {
				t.Error("locked after", i+1)
			}
		}
		if r.Try("d"); r.RetryAfter("d") != 300 {
			t.Error("the four before it are forgotten too")
		}
		if _, first := r.Try("d"); !first {
			t.Error("the first refusal is not told apart")
		}
		if _, first := r.Try("d"); first {
			t.Error("the second one is taken for the first")
		}
		r.Reset("d")
		time.Sleep(300 * time.Second)
		for i := range mostKeys + 50 {
			key := strconv.Itoa(i)
			for range 5 {
				r.Try(key)
			}
		}
		if len(r.tries) > mostKeys || len(r.locked) > mostKeys || r.RetryAfter(strconv.Itoa(mostKeys)) == 0 {
			t.Error(len(r.tries), "keys and", len(r.locked), "locks are kept")
		}
		l := NewRequestLimiter(2, time.Minute)
		for i := range mostKeys + 50 {
			l.Allow(strconv.Itoa(i))
		}
		if len(l.hits) > mostKeys {
			t.Error(len(l.hits), "keys are kept")
		}
		if !l.Allow("a") || !l.Allow("a") || l.Allow("a") || !l.Allow("b") {
			t.Error("two in a minute")
		}
		time.Sleep(time.Minute)
		if !l.Allow("a") {
			t.Error("the next minute")
		}
	})
	for seconds, want := range map[int]string{30: "1 minute", 300: "5 minutes", 3600: "1 hour", 7200: "2 hours"} {
		if got := WaitText(seconds); got != want {
			t.Error(got)
		}
	}
}

func TestTheOwnerHearsOfGuessing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		x := Tally{Most: 20}
		told := func(n int, every time.Duration) string {
			var all []int
			for range n {
				time.Sleep(every)
				if news := x.Add(); news > 0 {
					all = append(all, news)
				}
			}
			return fmt.Sprint(all)
		}
		for _, c := range []struct {
			n     int
			every time.Duration
			want  string
		}{
			{100, 80 * time.Minute, "[]"}, // somebody who mistypes now and then
			{1, 25 * time.Hour, "[]"},
			{18, time.Second, "[]"},
			{1, time.Second, "[20]"},
			{5000, time.Second, "[200 2000]"}, // no mail for every wrong password
			{1, 25 * time.Hour, "[]"},
			{19, time.Second, "[20]"}, // the next day
		} {
			if got := told(c.n, c.every); got != c.want || len(x.at) >= 20 {
				t.Errorf("%d, one in %v: %s, not %s; %d are kept", c.n, c.every, got, c.want, len(x.at))
			}
		}
	})
}

func TestWhatALimitCounts(t *testing.T) {
	for key, want := range map[string]string{
		"totp:2001:db8:1:2::9": "totp:2001:db8:1:2::", "2001:db8:1:2:3::9": "2001:db8:1:2::", "passkey:::ffff:192.0.2.7": "passkey:::ffff:192.0.2.7",
		"totp:192.0.2.7": "totp:192.0.2.7", "fd00::7": "fd00::7", "anna": "anna",
	} {
		if got := counted(key); got != want && got != want+"/64" {
			t.Errorf("%s counts as %s", key, got)
		}
	}
}

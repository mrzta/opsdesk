package auth

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrzta/opsdesk/internal/secretbox"
)

type fastHasher struct{}

func (fastHasher) Hash(pw string) (string, error) { return "fast:" + pw, nil }
func (fastHasher) Verify(encoded, pw string) bool { return encoded == "fast:"+pw }

func TestArgon2idRoundTrip(t *testing.T) {
	h := DefaultArgon2Hasher()
	enc, err := h.Hash("correct horse battery staple")
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if !strings.HasPrefix(enc, "$argon2id$v=19$m=65536,t=3,p=4$") {
		t.Fatalf("unexpected PHC header: %s", enc)
	}
	if !h.Verify(enc, "correct horse battery staple") {
		t.Fatal("Verify failed on right password")
	}
	if h.Verify(enc, "wrong password") {
		t.Fatal("Verify accepted wrong password")
	}
	if VerifyArgon2id("not-a-hash", "pw") {
		t.Fatal("Verify accepted malformed hash")
	}
}

func TestAccountStoreLifecycleAndUnknownKeys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "admin.json")
	store := NewAccountStore(path)
	store.Hasher = fastHasher{}

	if err := store.CreateAccount("admin", "secret-pass-1"); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	if err := store.CreateAccount("admin2", "secret-pass-2"); err == nil {
		t.Fatal("expected error creating second account")
	}

	// Inject unknown keys including passkeys and passkey_user.
	raw, _ := store.Load(false)
	raw["passkeys"] = []any{map[string]any{"id": "pk1", "rp": "vpn.example"}}
	raw["passkey_user"] = "00112233445566778899aabbccddeeff"
	raw["scheme"] = "custom"
	if err := store.writeLocked(raw); err != nil {
		t.Fatalf("writeLocked: %v", err)
	}

	// Password reset keeps 2FA/passkeys/scheme for same user.
	now := float64(1700000000)
	secret, err := store.BeginTOTP(now)
	if err != nil {
		t.Fatalf("BeginTOTP: %v", err)
	}
	if store.PendingTOTP(now+10) != secret {
		t.Fatal("PendingTOTP did not return secret")
	}
	if store.PendingTOTP(now+901) != "" {
		t.Fatal("PendingTOTP did not expire after 15m")
	}
	code, err := TOTPCode(secret, int64(now)/TOTPStep)
	if err != nil {
		t.Fatalf("TOTPCode: %v", err)
	}
	recCodes, err := store.ConfirmTOTP(code, now)
	if err != nil || len(recCodes) != RecoveryCount {
		t.Fatalf("ConfirmTOTP: codes=%d err=%v", len(recCodes), err)
	}
	// Secret must be sealed on disk.
	onDisk, _ := store.Load(false)
	totpDisk := onDisk["totp"].(map[string]any)
	if !secretbox.IsSealed(totpDisk["secret"].(string)) {
		t.Fatalf("TOTP secret not sealed on disk: %v", totpDisk["secret"])
	}
	// Replay of the same TOTP step must fail.
	if kind, _ := store.CheckSecondFactor(code, now); kind != "" {
		t.Fatalf("replayed TOTP accepted: %q", kind)
	}
	// Next step succeeds and burns it.
	nextCode, _ := TOTPCode(secret, int64(now)/TOTPStep+1)
	if kind, _ := store.CheckSecondFactor(nextCode, now+30); kind != "totp" {
		t.Fatalf("next TOTP failed: %q", kind)
	}
	if kind, _ := store.CheckSecondFactor(nextCode, now+30); kind != "" {
		t.Fatalf("replayed next TOTP accepted: %q", kind)
	}
	// Recovery code works once.
	if kind, _ := store.CheckSecondFactor(recCodes[0], now+60); kind != "recovery" {
		t.Fatalf("recovery code failed: %q", kind)
	}
	if kind, _ := store.CheckSecondFactor(recCodes[0], now+60); kind != "" {
		t.Fatalf("replayed recovery code accepted: %q", kind)
	}
	if store.RecoveryLeft() != RecoveryCount-1 {
		t.Fatalf("RecoveryLeft=%d want %d", store.RecoveryLeft(), RecoveryCount-1)
	}

	if err := store.SetPassword("admin", "new-secret-pass-2"); err != nil {
		t.Fatalf("SetPassword: %v", err)
	}
	after, _ := store.Load(false)
	for _, k := range []string{"totp", "passkeys", "passkey_user", "scheme"} {
		if _, ok := after[k]; !ok {
			t.Fatalf("SetPassword dropped key %q", k)
		}
	}

	if n, err := store.RemoveAllPasskeys(); err != nil || n != 1 {
		t.Fatalf("RemoveAllPasskeys: n=%d err=%v", n, err)
	}
	had, err := store.DisableTOTP()
	if err != nil || !had {
		t.Fatalf("DisableTOTP: had=%v err=%v", had, err)
	}
	if store.TOTPEnabled() {
		t.Fatal("TOTPEnabled still true after disable")
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatalf("Stat admin.json: %v", err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("admin.json mode = %o, want 0600", st.Mode().Perm())
		}
	}
}

func TestSessionStoreAndPasswordFingerprint(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1700000000, 0)
	ss := NewSessionStore(func() string { return filepath.Join(dir, "sessions.json") })
	ss.Now = func() time.Time { return now }

	sid, err := ss.Create("TestBrowser/1.0", "192.0.2.1")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	// Raw sid must not appear in sessions.json.
	rawBytes, _ := os.ReadFile(filepath.Join(dir, "sessions.json"))
	if strings.Contains(string(rawBytes), sid) {
		t.Fatal("raw session id stored in sessions.json")
	}
	if !ss.CheckAndTouch(sid, "192.0.2.1") {
		t.Fatal("CheckAndTouch returned false")
	}
	if !ss.Confirmed(sid) {
		t.Fatal("new session should start confirmed")
	}
	// Advance past confirm window.
	now = now.Add(ConfirmSecs * time.Second)
	if ss.Confirmed(sid) {
		t.Fatal("confirmation should have expired")
	}
	ss.Confirm(sid)
	if !ss.RenewConfirmed(sid) {
		t.Fatal("RenewConfirmed failed")
	}
	sid2, _ := ss.Create("Other/1.0", "192.0.2.2")
	if err := ss.EndOthers(sid2); err != nil {
		t.Fatalf("EndOthers: %v", err)
	}
	if ss.Valid(sid) || !ss.Valid(sid2) {
		t.Fatal("EndOthers did not keep only sid2")
	}
	if n, err := ss.EndAll(); err != nil || n != 1 {
		t.Fatalf("EndAll: n=%d err=%v", n, err)
	}

	// Password change invalidates session via fingerprint.
	accounts := NewAccountStore(filepath.Join(dir, "admin.json"))
	accounts.Hasher = fastHasher{}
	_ = accounts.CreateAccount("admin", "password-one-1")
	a1, _ := accounts.Load(false)
	sid3, _ := ss.Create("Browser", "10.0.0.1")
	svc := NewAuthService(accounts, NewRateLimiter(5, 300), true, ss)
	if !svc.IsLoggedIn("admin", Fingerprint(a1), sid3, "10.0.0.1") {
		t.Fatal("expected logged in")
	}
	_ = accounts.SetPassword("admin", "password-two-2")
	if svc.IsLoggedIn("admin", Fingerprint(a1), sid3, "10.0.0.1") {
		t.Fatal("password change should invalidate old session")
	}
}

func TestCookieCodecAndLegacyFlaskCookie(t *testing.T) {
	now := time.Unix(1700000000, 0)
	codec := NewCookieCodec([]byte("0123456789abcdef0123456789abcdef"))
	codec.Now = func() time.Time { return now }

	sd := SessionData{SID: "abc", User: "admin", FP: "1234", CSRF: "tok"}
	val, err := codec.Encode(sd)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	got := codec.Decode(val)
	if got.SID != "abc" || got.User != "admin" || got.CSRF != "tok" {
		t.Fatalf("Decode mismatch: %+v", got)
	}
	// Old Flask/itsdangerous cookie must decode as empty (no error).
	if !codec.Decode("eyJ1c2VyIjoiYWRtaW4ifQ.Z12345.fake-hmac-sig").IsEmpty() {
		t.Fatal("legacy Flask cookie should decode as empty")
	}
	// Tampered signature must decode as empty.
	if !codec.Decode(val + "x").IsEmpty() {
		t.Fatal("tampered cookie should decode as empty")
	}
	// Expired cookie must decode as empty.
	now = now.Add((DefaultLifeSec + 10) * time.Second)
	if !codec.Decode(val).IsEmpty() {
		t.Fatal("expired cookie should decode as empty")
	}

	rr := httptest.NewRecorder()
	codec.WriteCookie(rr, sd)
	ck := rr.Result().Cookies()
	if len(ck) != 1 || ck[0].Name != SessionCookieName || !ck[0].HttpOnly || !ck[0].Secure || !ck[0].Expires.IsZero() {
		t.Fatalf("not signed in yet: until the browser closes: %+v", ck)
	}
	sd.Permanent = true
	rr = httptest.NewRecorder()
	codec.WriteCookie(rr, sd)
	codec.WriteCookie(rr, sd)
	ck = rr.Result().Cookies()
	if len(ck) != 1 || ck[0].Expires.Unix() != now.Unix()+DefaultLifeSec {
		t.Fatalf("signed in: one cookie, for twelve hours: %+v", ck)
	}
}

type countingHasher struct {
	cur atomic.Int32
	max atomic.Int32
}

func (c *countingHasher) Hash(pw string) (string, error) { return "h:" + pw, nil }
func (c *countingHasher) Verify(enc, pw string) bool {
	n := c.cur.Add(1)
	for {
		prev := c.max.Load()
		if n <= prev || c.max.CompareAndSwap(prev, n) {
			break
		}
	}
	time.Sleep(15 * time.Millisecond)
	c.cur.Add(-1)
	return enc == "h:"+pw
}

func TestAuthServiceConcurrencyCapTwo(t *testing.T) {
	dir := t.TempDir()
	ch := &countingHasher{}
	accounts := NewAccountStore(filepath.Join(dir, "admin.json"))
	accounts.Hasher = ch
	_ = accounts.CreateAccount("admin", "secret-pass-1")
	admin, _ := accounts.Load(false)
	svc := NewAuthService(accounts, NewRateLimiter(5, 300), true, nil)

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			svc.CheckCredentials(admin, "admin", "secret-pass-1")
		}()
	}
	wg.Wait()
	if ch.max.Load() > 2 {
		t.Fatalf("concurrent password checks = %d, want <= 2", ch.max.Load())
	}
}

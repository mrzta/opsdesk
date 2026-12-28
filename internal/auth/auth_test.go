package auth

import (
	"testing"
	"time"
)

func TestRateLimiterBackoffAndReset(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	rl := NewRateLimiter(3, 60)
	rl.Now = func() time.Time { return now }

	rl.RecordFail("ip1")
	rl.RecordFail("ip1")
	if rl.TooMany("ip1") {
		t.Fatal("should not lock before maxFails")
	}
	rl.RecordFail("ip1")
	if got := rl.RetryAfter("ip1"); got != 60 {
		t.Fatalf("first lockout RetryAfter = %d, want 60", got)
	}

	now = now.Add(61 * time.Second)
	if rl.TooMany("ip1") {
		t.Fatal("should unlock after window")
	}

	rl.RecordFail("ip1")
	rl.RecordFail("ip1")
	rl.RecordFail("ip1")
	if got := rl.RetryAfter("ip1"); got != 120 {
		t.Fatalf("second lockout RetryAfter = %d, want 120", got)
	}

	rl.Reset("ip1")
	if rl.TooMany("ip1") {
		t.Fatal("should clear after Reset")
	}
}

func TestWaitText(t *testing.T) {
	if got := WaitText(30); got != "1 minute" {
		t.Fatalf("got %q", got)
	}
	if got := WaitText(300); got != "5 minutes" {
		t.Fatalf("got %q", got)
	}
	if got := WaitText(3600); got != "1 hour" {
		t.Fatalf("got %q", got)
	}
	if got := WaitText(7200); got != "2 hours" {
		t.Fatalf("got %q", got)
	}
}

func TestTOTPRoundTripAndReplay(t *testing.T) {
	secret, err := NewTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	now := int64(1_700_000_000)
	step := now / TOTPStep
	code, err := TOTPCode(secret, step)
	if err != nil {
		t.Fatal(err)
	}
	matched, ok := TOTPMatch(secret, code[:3]+" "+code[3:], now, -1)
	if !ok || matched != step {
		t.Fatalf("TOTPMatch failed: ok=%v matched=%d want=%d", ok, matched, step)
	}
	if _, ok := TOTPMatch(secret, code, now, step); ok {
		t.Fatal("replayed TOTP step must be rejected")
	}
}

func TestVerifyCSRF(t *testing.T) {
	tok, err := NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyCSRF(tok, tok) {
		t.Fatal("matching tokens should verify")
	}
	if VerifyCSRF(tok, "wrong") || VerifyCSRF("", "") {
		t.Fatal("invalid tokens must not verify")
	}
}

package core

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mrzta/opsdesk/internal/actionlog"
	"github.com/mrzta/opsdesk/internal/apptokens"
	"github.com/mrzta/opsdesk/internal/auth"
	"github.com/mrzta/opsdesk/internal/config"
)

type coreFastHasher struct{}

func (coreFastHasher) Hash(pw string) (string, error) { return "fast:" + pw, nil }
func (coreFastHasher) Verify(enc, pw string) bool     { return enc == "fast:"+pw }

func newSecOpCtx(t *testing.T) (OpContext, *Registry, *time.Time) {
	t.Helper()
	dir := t.TempDir()
	now := time.Unix(1700000000, 0)
	cfg := config.Config{
		State:      dir,
		Auth:       "password",
		ServerName: "vpn.test",
		ActionLog:  filepath.Join(dir, "actions.log"),
	}
	accounts := auth.NewAccountStore(cfg.AdminFile())
	accounts.Hasher = coreFastHasher{}
	if err := accounts.CreateAccount("admin", "admin-password-1"); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	limiter := auth.NewRateLimiter(5, 300)
	limiter.Now = func() time.Time { return now }
	sessions := auth.NewSessionStore(cfg.SessionsFile)
	sessions.Now = func() time.Time { return now }
	authSvc := auth.NewAuthService(accounts, limiter, true, sessions)
	authSvc.Limiter2FA.Now = func() time.Time { return now }
	toks := apptokens.NewStore(cfg.AppTokensFile())
	toks.Now = func() time.Time { return now }

	reg := NewRegistry()
	RegisterWebInterface(reg)
	RegisterSecurity(reg)

	op := OpContext{
		Config:    cfg,
		Accounts:  accounts,
		Auth:      authSvc,
		Sessions:  sessions,
		AppTokens: toks,
		ActionLog: &actionlog.Logger{Path: cfg.ActionLog},
		CallerIP:  "10.0.0.2",
		Now:       func() float64 { return float64(now.UnixNano()) / 1e9 },
		FindClient: func(_ context.Context, name string) (map[string]any, error) {
			if name == "laptop" {
				return map[string]any{"name": "laptop", "ip": "10.0.0.2"}, nil
			}
			return nil, nil
		},
	}
	return op, reg, &now
}

func callOp(t *testing.T, reg *Registry, op OpContext, id string, body string) (any, *OpError) {
	t.Helper()
	spec, ok := reg.Get(id)
	if !ok {
		t.Fatalf("op %s not registered", id)
	}
	res, err := spec.Handler(context.Background(), op, json.RawMessage(body))
	if err != nil {
		oe, ok := err.(*OpError)
		if !ok {
			t.Fatalf("op %s returned non-OpError: %v", id, err)
		}
		return nil, oe
	}
	return res, nil
}

func TestAll14SecurityAndAppTokenAndWebInterfaceOps(t *testing.T) {
	op, reg, now := newSecOpCtx(t)

	// web_interface.get / set
	if _, err := callOp(t, reg, op, "web_interface.get", `{}`); err != nil {
		t.Fatalf("web_interface.get: %v", err)
	}
	if _, err := callOp(t, reg, op, "web_interface.set", `{"on":false,"password":"wrong"}`); err == nil || err.Code != "invalid_password" {
		t.Fatalf("expected invalid_password, got %+v", err)
	}
	if _, err := callOp(t, reg, op, "web_interface.set", `{"on":false,"password":"admin-password-1"}`); err != nil {
		t.Fatalf("web_interface.set off: %v", err)
	}
	if op.Config.WebInterfaceOn() {
		t.Fatal("expected web interface off")
	}
	if _, err := os.Stat(op.Config.WebInterfaceOffFile()); err != nil {
		t.Fatal("expected web-interface-off marker")
	}
	if _, err := callOp(t, reg, op, "web_interface.set", `{"on":true}`); err != nil {
		t.Fatalf("web_interface.set on: %v", err)
	}
	if !op.Config.WebInterfaceOn() {
		t.Fatal("expected web interface on")
	}

	// security.view / start_2fa / cancel_2fa / confirm_2fa / new_recovery_codes / disable_2fa
	if _, err := callOp(t, reg, op, "security.view", `{}`); err != nil {
		t.Fatalf("security.view: %v", err)
	}
	if _, err := callOp(t, reg, op, "security.start_2fa", `{"password":"admin-password-1"}`); err != nil {
		t.Fatalf("security.start_2fa: %v", err)
	}
	if _, err := callOp(t, reg, op, "security.cancel_2fa", `{}`); err != nil {
		t.Fatalf("security.cancel_2fa: %v", err)
	}
	if _, err := callOp(t, reg, op, "security.start_2fa", `{"password":"admin-password-1"}`); err != nil {
		t.Fatalf("security.start_2fa 2: %v", err)
	}
	sec := op.Accounts.PendingTOTP(op.nowSecs())
	c0, _ := auth.TOTPCode(sec, now.Unix()/auth.TOTPStep)
	confRes, err := callOp(t, reg, op, "security.confirm_2fa", `{"code":"`+c0+`"}`)
	if err != nil {
		t.Fatalf("security.confirm_2fa: %v", err)
	}
	codes := confRes.(map[string]any)["codes"].([]string)
	if len(codes) != auth.RecoveryCount {
		t.Fatalf("recovery codes len = %d", len(codes))
	}

	// new_recovery_codes using first recovery code
	recRes, err := callOp(t, reg, op, "security.new_recovery_codes", `{"password":"admin-password-1","code":"`+codes[0]+`"}`)
	if err != nil {
		t.Fatalf("security.new_recovery_codes: %v", err)
	}
	newCodes := recRes.(map[string]any)["codes"].([]string)

	// app_tokens.create / list / revoke / revoke_all
	createRes, err := callOp(t, reg, op, "app_tokens.create", `{"name":"My Laptop","password":"admin-password-1","expires_days":90,"scope":"manage","device":"laptop","code":"`+newCodes[0]+`"}`)
	if err != nil {
		t.Fatalf("app_tokens.create: %v", err)
	}
	appRow := createRes.(map[string]any)["app"].(map[string]any)
	appID := appRow["id"].(string)
	if _, err := callOp(t, reg, op, "app_tokens.list", `{}`); err != nil {
		t.Fatalf("app_tokens.list: %v", err)
	}
	if _, err := callOp(t, reg, op, "app_tokens.revoke", `{"id":"`+appID+`"}`); err != nil {
		t.Fatalf("app_tokens.revoke: %v", err)
	}
	if _, err := callOp(t, reg, op, "app_tokens.revoke_all", `{}`); err != nil {
		t.Fatalf("app_tokens.revoke_all: %v", err)
	}

	// security.disable_2fa
	if _, err := callOp(t, reg, op, "security.disable_2fa", `{"password":"admin-password-1","code":"`+newCodes[1]+`"}`); err != nil {
		t.Fatalf("security.disable_2fa: %v", err)
	}
	if op.Accounts.TOTPEnabled() {
		t.Fatal("expected 2FA disabled")
	}

	// security.change_password & end_all_sessions
	_, _ = op.Sessions.Create("Chrome/120 Windows", "10.0.0.2")
	if _, err := callOp(t, reg, op, "security.change_password", `{"current_password":"admin-password-1","new_password":"new-admin-pass-2","confirm_password":"new-admin-pass-2"}`); err != nil {
		t.Fatalf("security.change_password: %v", err)
	}
	if _, err := callOp(t, reg, op, "security.end_all_sessions", `{}`); err != nil {
		t.Fatalf("security.end_all_sessions: %v", err)
	}
}

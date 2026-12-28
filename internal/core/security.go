package core

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"strings"

	"github.com/mrzta/opsdesk/internal/actionlog"
	"github.com/mrzta/opsdesk/internal/apptokens"
	"github.com/mrzta/opsdesk/internal/auth"
)

var (
	browserPatterns = []struct {
		re   *regexp.Regexp
		name string
	}{
		{regexp.MustCompile(`Edg/`), "Edge"},
		{regexp.MustCompile(`OPR/|Opera`), "Opera"},
		{regexp.MustCompile(`Firefox/|FxiOS/`), "Firefox"},
		{regexp.MustCompile(`Chrome/|CriOS/`), "Chrome"},
		{regexp.MustCompile(`Safari/`), "Safari"},
		{regexp.MustCompile(`curl/`), "curl"},
	}
	osPatterns = []struct {
		re   *regexp.Regexp
		name string
	}{
		{regexp.MustCompile(`Android`), "Android"},
		{regexp.MustCompile(`iPhone|iPad|iOS`), "iOS"},
		{regexp.MustCompile(`Windows`), "Windows"},
		{regexp.MustCompile(`Mac OS X|Macintosh`), "macOS"},
		{regexp.MustCompile(`CrOS`), "ChromeOS"},
		{regexp.MustCompile(`Linux`), "Linux"},
	}
)

// DescribeAgent matches opsdesk/core/security.py:describe_agent.
func DescribeAgent(ua string) string {
	browser := "Unknown browser"
	for _, p := range browserPatterns {
		if p.re.MatchString(ua) {
			browser = p.name
			break
		}
	}
	system := ""
	for _, p := range osPatterns {
		if p.re.MatchString(ua) {
			system = p.name
			break
		}
	}
	if system != "" {
		return browser + " on " + system
	}
	return browser
}

func qrDataURI(text string) string {
	cmd := exec.Command("qrencode", "-t", "SVG", "-l", "L", "-m", "2", "-o", "-")
	cmd.Stdin = strings.NewReader(text)
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil || out.Len() == 0 {
		return ""
	}
	return "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString(out.Bytes())
}

func parseEmptyInput(raw json.RawMessage) (map[string]any, error) {
	return parseStrictMap(raw, map[string]string{})
}

func parseStrictMap(raw json.RawMessage, allowed map[string]string) (map[string]any, error) {
	m := map[string]any{}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return m, nil
	}
	if err := json.Unmarshal(trimmed, &m); err != nil {
		return nil, &OpError{Code: "invalid_input", Message: "Expected a JSON object.", Status: 400}
	}
	for k, v := range m {
		want, ok := allowed[k]
		if !ok {
			return nil, &OpError{Code: "invalid_input", Message: "unknown input: " + k, Status: 400}
		}
		if v == nil {
			continue
		}
		switch want {
		case "str":
			if _, ok := v.(string); !ok {
				return nil, &OpError{Code: "invalid_input", Message: k + " must be text", Status: 400}
			}
		case "bool":
			if _, ok := v.(bool); !ok {
				return nil, &OpError{Code: "invalid_input", Message: k + " must be true or false", Status: 400}
			}
		case "int":
			f, ok := v.(float64)
			if !ok || f != float64(int64(f)) {
				return nil, &OpError{Code: "invalid_input", Message: k + " must be a whole number", Status: 400}
			}
		}
	}
	return m, nil
}

func decodeStrictObject(raw json.RawMessage, allowed map[string]string, dst any) error {
	if _, err := parseStrictMap(raw, allowed); err != nil {
		return err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	return json.Unmarshal(trimmed, dst)
}

func checkPassword(op OpContext, password string) error {
	if op.Auth == nil || op.Accounts == nil {
		return &OpError{Code: "invalid_password", Message: "That password is not right.", Status: 403}
	}
	ip := op.CallerIP
	if ip == "" {
		ip = "-"
	}
	key := "pw:" + ip
	if op.Auth.Limiter != nil {
		if wait := op.Auth.Limiter.RetryAfter(key); wait > 0 {
			return &OpError{Code: "rate_limited", Message: "Too many attempts. Try again in " + auth.WaitText(wait) + ".", Status: 429}
		}
	}
	admin, _ := op.Accounts.Load(true)
	adminUser, _ := admin["user"].(string)
	if admin == nil || !op.Auth.CheckCredentials(admin, adminUser, password) {
		if op.Auth.Limiter != nil {
			op.Auth.Limiter.RecordFail(key)
		}
		op.logAction("password_check", "failed")
		return &OpError{Code: "invalid_password", Message: "That password is not right.", Status: 403}
	}
	if op.Auth.Limiter != nil {
		op.Auth.Limiter.Reset(key)
	}
	return nil
}

func checkSecondFactorIfOn(op OpContext, code string) error {
	if op.Accounts == nil || !op.Accounts.TOTPEnabled() {
		return nil
	}
	ip := op.CallerIP
	if ip == "" {
		ip = "-"
	}
	key := "2fa:" + ip
	wait := 0
	if op.Auth != nil && op.Auth.Limiter != nil {
		wait = op.Auth.Limiter.RetryAfter(key)
	}
	if op.Auth != nil && op.Auth.Limiter2FA != nil {
		if w2 := op.Auth.Limiter2FA.RetryAfter("account"); w2 > wait {
			wait = w2
		}
	}
	if wait > 0 {
		return &OpError{Code: "rate_limited", Message: "Too many attempts. Try again in " + auth.WaitText(wait) + ".", Status: 429}
	}
	how, _ := op.Accounts.CheckSecondFactor(code, op.nowSecs())
	if how == "" {
		if op.Auth != nil && op.Auth.Limiter != nil {
			op.Auth.Limiter.RecordFail(key)
		}
		if op.Auth != nil && op.Auth.Limiter2FA != nil {
			op.Auth.Limiter2FA.RecordFail("account")
		}
		op.logAction("2fa_check", "failed")
		return &OpError{Code: "invalid_code", Message: "That two-factor code is not right.", Status: 403}
	}
	if op.Auth != nil && op.Auth.Limiter != nil {
		op.Auth.Limiter.Reset(key)
	}
	if op.Auth != nil && op.Auth.Limiter2FA != nil {
		op.Auth.Limiter2FA.Reset("account")
	}
	return nil
}

// RegisterSecurity registers the 8 security.* and 4 app_tokens.* operations.
func RegisterSecurity(r *Registry) {
	r.Register(Spec{
		ID:      "security.view",
		Area:    "security",
		Mode:    ModeRead,
		Summary: "Read two-factor state and signed-in browsers (never secrets).",
		Inputs:  []FieldDesc{},
		Outputs: []OutputDesc{
			{Name: "totp_enabled", Type: "bool"},
			{Name: "recovery_left", Type: "int"},
			{Name: "setup_pending", Type: "bool"},
			{Name: "sessions", Type: "list[object]"},
			{Name: "passkeys", Type: "list[object]"},
			{Name: "passkeys_why", Type: "str"},
			{Name: "passkeys_at", Type: "str"},
		},
		Errors:  []string{},
		Handler: handleSecurityView,
	})
	r.Register(Spec{
		ID:      "security.start_2fa",
		Area:    "security",
		Mode:    ModeWrite,
		Summary: "Start two-factor enrolment and return the setup key and QR code once.",
		Inputs:  []FieldDesc{{Name: "password", Type: "str", Required: true}},
		Outputs: []OutputDesc{{Name: "key", Type: "str"}, {Name: "qr", Type: "str"}},
		Errors:  []string{"rate_limited", "invalid_password", "already_enabled"},
		Handler: handleStart2FA,
	})
	r.Register(Spec{
		ID:      "security.confirm_2fa",
		Area:    "security",
		Mode:    ModeWrite,
		Summary: "Confirm two-factor enrolment with a code and return the recovery codes once.",
		Inputs:  []FieldDesc{{Name: "code", Type: "str", Required: true}},
		Outputs: []OutputDesc{{Name: "codes", Type: "list[str]"}},
		Errors:  []string{"rate_limited", "invalid_code"},
		Handler: handleConfirm2FA,
	})
	r.Register(Spec{
		ID:      "security.cancel_2fa",
		Area:    "security",
		Mode:    ModeWrite,
		Summary: "Cancel an unconfirmed two-factor setup and drop its setup key.",
		Inputs:  []FieldDesc{},
		Outputs: []OutputDesc{{Name: "cancelled", Type: "bool"}},
		Errors:  []string{"already_enabled"},
		Handler: handleCancel2FA,
	})
	r.Register(Spec{
		ID:      "security.disable_2fa",
		Area:    "security",
		Mode:    ModeWrite,
		Summary: "Turn off two-factor sign-in after checking the password and a two-factor code.",
		Inputs: []FieldDesc{
			{Name: "password", Type: "str", Required: true},
			{Name: "code", Type: "str", Required: false, Default: ""},
		},
		Outputs: []OutputDesc{{Name: "was_enabled", Type: "bool"}},
		Errors:  []string{"rate_limited", "invalid_password", "invalid_code"},
		Handler: handleDisable2FA,
	})
	r.Register(Spec{
		ID:      "security.new_recovery_codes",
		Area:    "security",
		Mode:    ModeWrite,
		Summary: "Replace the recovery codes after password and two-factor code, returning them once.",
		Inputs: []FieldDesc{
			{Name: "password", Type: "str", Required: true},
			{Name: "code", Type: "str", Required: false, Default: ""},
		},
		Outputs: []OutputDesc{{Name: "codes", Type: "list[str]"}},
		Errors:  []string{"not_enabled", "rate_limited", "invalid_password", "invalid_code"},
		Handler: handleNewRecoveryCodes,
	})
	r.Register(Spec{
		ID:      "security.change_password",
		Area:    "security",
		Mode:    ModeWrite,
		Summary: "Change the admin password and optionally revoke all connected app tokens.",
		Inputs: []FieldDesc{
			{Name: "current_password", Type: "str", Required: true},
			{Name: "new_password", Type: "str", Required: true},
			{Name: "confirm_password", Type: "str", Required: true},
			{Name: "code", Type: "str", Required: false, Default: ""},
			{Name: "revoke_apps", Type: "bool", Required: false, Default: true},
		},
		Outputs: []OutputDesc{{Name: "revoked_apps", Type: "int"}},
		Errors:  []string{"invalid_input", "rate_limited", "invalid_password", "invalid_code"},
		Handler: handleChangePassword,
	})
	r.Register(Spec{
		ID:      "security.end_all_sessions",
		Area:    "security",
		Mode:    ModeWrite,
		Summary: "Sign out every browser, including this one.",
		Inputs:  []FieldDesc{},
		Outputs: []OutputDesc{{Name: "count", Type: "int"}},
		Errors:  []string{"sessions_unavailable"},
		Handler: handleEndAllSessions,
	})
	r.Register(Spec{
		ID:      "app_tokens.list",
		Area:    "app_tokens",
		Mode:    ModeRead,
		Summary: "List connected app tokens (metadata only, never hashes or tokens).",
		Inputs:  []FieldDesc{},
		Outputs: []OutputDesc{
			{Name: "tokens", Type: "list[object]"},
			{Name: "totp_enabled", Type: "bool"},
			{Name: "max_tokens", Type: "int"},
		},
		Errors:  []string{},
		Handler: handleAppTokensList,
	})
	r.Register(Spec{
		ID:      "app_tokens.create",
		Area:    "app_tokens",
		Mode:    ModeWrite,
		Summary: "Create a read-only connected app token after password (and 2FA) check, returning it once.",
		Inputs: []FieldDesc{
			{Name: "name", Type: "str", Required: true},
			{Name: "password", Type: "str", Required: true},
			{Name: "expires_days", Type: "int", Required: false, Default: 90},
			{Name: "code", Type: "str", Required: false, Default: ""},
			{Name: "scope", Type: "str", Required: false, Default: "look"},
			{Name: "device", Type: "str", Required: false, Default: ""},
		},
		Outputs: []OutputDesc{{Name: "token", Type: "str"}, {Name: "app", Type: "object"}},
		Errors:  []string{"invalid_input", "rate_limited", "invalid_password", "invalid_code", "limit_reached"},
		Handler: handleAppTokensCreate,
	})
	r.Register(Spec{
		ID:      "app_tokens.revoke",
		Area:    "app_tokens",
		Mode:    ModeWrite,
		Summary: "Revoke one connected app token by id.",
		Inputs:  []FieldDesc{{Name: "id", Type: "str", Required: true}},
		Outputs: []OutputDesc{{Name: "revoked", Type: "bool"}},
		Errors:  []string{"not_found"},
		Handler: handleAppTokensRevoke,
	})
	r.Register(Spec{
		ID:      "app_tokens.revoke_all",
		Area:    "app_tokens",
		Mode:    ModeWrite,
		Summary: "Revoke every connected app token.",
		Inputs:  []FieldDesc{},
		Outputs: []OutputDesc{{Name: "count", Type: "int"}},
		Errors:  []string{"not_found"},
		Handler: handleAppTokensRevokeAll,
	})
}

func handleSecurityView(_ context.Context, op OpContext, raw json.RawMessage) (any, error) {
	if _, err := parseEmptyInput(raw); err != nil {
		return nil, err
	}
	enabled := op.Accounts != nil && op.Accounts.TOTPEnabled()
	recLeft := 0
	pending := false
	passkeys := []map[string]any{}
	if op.Accounts != nil {
		recLeft = op.Accounts.RecoveryLeft()
		pending = op.Accounts.PendingTOTP(op.nowSecs()) != ""
		if admin, err := op.Accounts.Load(false); err == nil && admin != nil {
			if rows, ok := admin["passkeys"].([]any); ok {
				for _, item := range rows {
					if m, ok := item.(map[string]any); ok {
						id, _ := m["id"].(string)
						name, _ := m["name"].(string)
						created, _ := m["created"].(float64)
						lastUsed, _ := m["last_used"].(float64)
						passkeys = append(passkeys, map[string]any{
							"id":        id,
							"name":      name,
							"created":   int64(created),
							"last_used": int64(lastUsed),
						})
					}
				}
			}
		}
	}
	sessRows := []map[string]any{}
	if op.Sessions != nil {
		for _, s := range op.Sessions.Listing(op.SessionID) {
			ip := s.IP
			if ip == "" {
				ip = "-"
			}
			sessRows = append(sessRows, map[string]any{
				"browser": DescribeAgent(s.Agent),
				"agent":   s.Agent,
				"ip":      ip,
				"created": int64(s.Created),
				"seen":    int64(s.Seen),
				"current": s.Current,
			})
		}
	}
	why := ""
	if op.Auth != nil && !op.Auth.Enabled {
		why = "Passkeys need password sign-in, which is off on this server."
	} else {
		why = "Passkeys need this server to have an https address with a name, not just an IP."
	}
	return map[string]any{
		"totp_enabled":  enabled,
		"recovery_left": recLeft,
		"setup_pending": pending,
		"sessions":      sessRows,
		"passkeys":      passkeys,
		"passkeys_why":  why,
		"passkeys_at":   "",
	}, nil
}

func handleStart2FA(_ context.Context, op OpContext, raw json.RawMessage) (any, error) {
	var inp struct {
		Password *string `json:"password"`
	}
	if err := decodeStrictObject(raw, map[string]string{"password": "str"}, &inp); err != nil {
		return nil, err
	}
	if inp.Password == nil {
		return nil, &OpError{Code: "invalid_input", Message: "missing input: password", Status: 400}
	}
	if op.Accounts != nil && op.Accounts.TOTPEnabled() {
		return nil, &OpError{Code: "already_enabled", Message: "Two-factor sign-in is already on.", Status: 400}
	}
	if err := checkPassword(op, *inp.Password); err != nil {
		return nil, err
	}
	secret, err := op.Accounts.BeginTOTP(op.nowSecs())
	if err != nil {
		return nil, &OpError{Code: "already_enabled", Message: "Two-factor sign-in is already on.", Status: 400}
	}
	admin, _ := op.Accounts.Load(false)
	user, _ := admin["user"].(string)
	if user == "" {
		user = "admin"
	}
	srvName := op.Config.ServerName
	if srvName == "" {
		srvName = "server"
	}
	uri := auth.TOTPUri(secret, user, "OpsDesk VPN ("+srvName+")")
	var groups []string
	for i := 0; i < len(secret); i += 4 {
		end := min(i+4, len(secret))
		groups = append(groups, secret[i:end])
	}
	op.logAction("2fa_setup_started", "")
	return map[string]any{
		"key": strings.Join(groups, " "),
		"qr":  qrDataURI(uri),
	}, nil
}

func handleConfirm2FA(_ context.Context, op OpContext, raw json.RawMessage) (any, error) {
	var inp struct {
		Code *string `json:"code"`
	}
	if err := decodeStrictObject(raw, map[string]string{"code": "str"}, &inp); err != nil {
		return nil, err
	}
	if inp.Code == nil {
		return nil, &OpError{Code: "invalid_input", Message: "missing input: code", Status: 400}
	}
	ip := op.CallerIP
	if ip == "" {
		ip = "-"
	}
	key := "2fa-setup:" + ip
	if op.Auth != nil && op.Auth.Limiter != nil {
		if wait := op.Auth.Limiter.RetryAfter(key); wait > 0 {
			return nil, &OpError{Code: "rate_limited", Message: "Too many attempts. Try again in " + auth.WaitText(wait) + ".", Status: 429}
		}
	}
	codes, _ := op.Accounts.ConfirmTOTP(*inp.Code, op.nowSecs())
	if codes == nil {
		if op.Auth != nil && op.Auth.Limiter != nil {
			op.Auth.Limiter.RecordFail(key)
		}
		op.logAction("2fa_enable", "failed")
		return nil, &OpError{Code: "invalid_code", Message: "That code is not right. Check the clock on your phone and try the next one.", Status: 400}
	}
	if op.Auth != nil && op.Auth.Limiter != nil {
		op.Auth.Limiter.Reset(key)
	}
	op.logAction("2fa_enable", "")
	return map[string]any{"codes": codes}, nil
}

func handleCancel2FA(_ context.Context, op OpContext, raw json.RawMessage) (any, error) {
	if _, err := parseEmptyInput(raw); err != nil {
		return nil, err
	}
	had, already, _ := op.Accounts.CancelPendingTOTP()
	if already {
		return nil, &OpError{Code: "already_enabled", Message: "Two-factor sign-in is already on.", Status: 400}
	}
	return map[string]any{"cancelled": had}, nil
}

func handleDisable2FA(_ context.Context, op OpContext, raw json.RawMessage) (any, error) {
	var inp struct {
		Password *string `json:"password"`
		Code     string  `json:"code"`
	}
	if err := decodeStrictObject(raw, map[string]string{"password": "str", "code": "str"}, &inp); err != nil {
		return nil, err
	}
	if inp.Password == nil {
		return nil, &OpError{Code: "invalid_input", Message: "missing input: password", Status: 400}
	}
	if err := checkPassword(op, *inp.Password); err != nil {
		return nil, err
	}
	if err := checkSecondFactorIfOn(op, inp.Code); err != nil {
		return nil, err
	}
	had, _ := op.Accounts.DisableTOTP()
	op.logAction("2fa_disable", "")
	return map[string]any{"was_enabled": had}, nil
}

func handleNewRecoveryCodes(_ context.Context, op OpContext, raw json.RawMessage) (any, error) {
	var inp struct {
		Password *string `json:"password"`
		Code     string  `json:"code"`
	}
	if err := decodeStrictObject(raw, map[string]string{"password": "str", "code": "str"}, &inp); err != nil {
		return nil, err
	}
	if inp.Password == nil {
		return nil, &OpError{Code: "invalid_input", Message: "missing input: password", Status: 400}
	}
	if op.Accounts == nil || !op.Accounts.TOTPEnabled() {
		return nil, &OpError{Code: "not_enabled", Message: "Two-factor sign-in is off.", Status: 400}
	}
	if err := checkPassword(op, *inp.Password); err != nil {
		return nil, err
	}
	if err := checkSecondFactorIfOn(op, inp.Code); err != nil {
		return nil, err
	}
	codes, _ := op.Accounts.RegenerateRecovery()
	if codes == nil {
		return nil, &OpError{Code: "not_enabled", Message: "Two-factor sign-in is off.", Status: 400}
	}
	op.logAction("2fa_recovery_codes", "")
	return map[string]any{"codes": codes}, nil
}

func handleChangePassword(_ context.Context, op OpContext, raw json.RawMessage) (any, error) {
	var inp struct {
		CurrentPassword *string `json:"current_password"`
		NewPassword     *string `json:"new_password"`
		ConfirmPassword *string `json:"confirm_password"`
		Code            string  `json:"code"`
		RevokeApps      *bool   `json:"revoke_apps"`
	}
	if err := decodeStrictObject(raw, map[string]string{
		"current_password": "str",
		"new_password":     "str",
		"confirm_password": "str",
		"code":             "str",
		"revoke_apps":      "bool",
	}, &inp); err != nil {
		return nil, err
	}
	if inp.CurrentPassword == nil {
		return nil, &OpError{Code: "invalid_input", Message: "missing input: current_password", Status: 400}
	}
	if inp.NewPassword == nil {
		return nil, &OpError{Code: "invalid_input", Message: "missing input: new_password", Status: 400}
	}
	if inp.ConfirmPassword == nil {
		return nil, &OpError{Code: "invalid_input", Message: "missing input: confirm_password", Status: 400}
	}
	if *inp.NewPassword != *inp.ConfirmPassword {
		return nil, &OpError{Code: "invalid_input", Message: "The new passwords do not match.", Status: 400}
	}
	if len(*inp.NewPassword) < auth.MinPassword {
		return nil, &OpError{Code: "invalid_input", Message: fmt.Sprintf("Use at least %d characters.", auth.MinPassword), Status: 400}
	}
	if err := checkPassword(op, *inp.CurrentPassword); err != nil {
		return nil, err
	}
	if err := checkSecondFactorIfOn(op, inp.Code); err != nil {
		return nil, err
	}
	admin, _ := op.Accounts.Load(false)
	if admin == nil {
		return nil, &OpError{Code: "invalid_input", Message: "No admin account found.", Status: 400}
	}
	user, _ := admin["user"].(string)
	if err := op.Accounts.SetPassword(user, *inp.NewPassword); err != nil {
		msg := err.Error()
		if len(msg) > 0 {
			msg = strings.ToUpper(msg[:1]) + msg[1:]
		}
		return nil, &OpError{Code: "invalid_input", Message: msg + ".", Status: 400}
	}
	if op.Sessions != nil {
		_, _ = op.Sessions.EndAll()
	}
	revokeApps := true
	if inp.RevokeApps != nil {
		revokeApps = *inp.RevokeApps
	}
	revoked := 0
	if revokeApps && op.AppTokens != nil {
		revoked = op.AppTokens.RevokeAll()
	}
	op.logAction("password_change", "", actionlog.Field{Key: "revoked_apps", Value: fmt.Sprintf("%d", revoked)})
	return map[string]any{"revoked_apps": revoked}, nil
}

func handleEndAllSessions(_ context.Context, op OpContext, raw json.RawMessage) (any, error) {
	if _, err := parseEmptyInput(raw); err != nil {
		return nil, err
	}
	if op.Sessions == nil {
		return nil, &OpError{Code: "sessions_unavailable", Message: "Session management is not available.", Status: 400}
	}
	n, _ := op.Sessions.EndAll()
	op.logAction("sessions_end_all", "", actionlog.Field{Key: "count", Value: fmt.Sprintf("%d", n)})
	return map[string]any{"count": n}, nil
}

func handleAppTokensList(_ context.Context, op OpContext, raw json.RawMessage) (any, error) {
	if _, err := parseEmptyInput(raw); err != nil {
		return nil, err
	}
	tokens := []map[string]any{}
	if op.AppTokens != nil {
		tokens = op.AppTokens.List()
	}
	return map[string]any{
		"tokens":       tokens,
		"totp_enabled": op.Accounts != nil && op.Accounts.TOTPEnabled(),
		"max_tokens":   apptokens.MaxTokens,
	}, nil
}

func handleAppTokensCreate(ctx context.Context, op OpContext, raw json.RawMessage) (any, error) {
	var inp struct {
		Name        *string `json:"name"`
		Password    *string `json:"password"`
		ExpiresDays *int    `json:"expires_days"`
		Code        string  `json:"code"`
		Scope       string  `json:"scope"`
		Device      string  `json:"device"`
	}
	if err := decodeStrictObject(raw, map[string]string{
		"name":         "str",
		"password":     "str",
		"expires_days": "int",
		"code":         "str",
		"scope":        "str",
		"device":       "str",
	}, &inp); err != nil {
		return nil, err
	}
	if inp.Name == nil {
		return nil, &OpError{Code: "invalid_input", Message: "missing input: name", Status: 400}
	}
	if inp.Password == nil {
		return nil, &OpError{Code: "invalid_input", Message: "missing input: password", Status: 400}
	}
	days := apptokens.DefaultExpiryDays
	if inp.ExpiresDays != nil {
		days = *inp.ExpiresDays
	}
	scope := strings.ToLower(strings.TrimSpace(inp.Scope))
	if scope == "" {
		scope = "look"
	}
	device := strings.TrimSpace(inp.Device)
	if err := op.AppTokens.Check(*inp.Name, days, scope, device); err != nil {
		return nil, &OpError{Code: "invalid_input", Message: err.Error(), Status: 400}
	}
	if scope != "look" {
		if op.FindClient == nil {
			return nil, &OpError{Code: "invalid_input", Message: "Could not verify that device.", Status: 400}
		}
		found, err := op.FindClient(ctx, device)
		if err != nil {
			return nil, &OpError{Code: "invalid_input", Message: "Could not verify that device.", Status: 400}
		}
		if found == nil {
			return nil, &OpError{Code: "invalid_input", Message: "That device does not exist.", Status: 400}
		}
	}
	if scope == "manage" && (op.Accounts == nil || !op.Accounts.TOTPEnabled()) {
		return nil, &OpError{Code: "invalid_input", Message: "Turn on two-factor sign-in before creating a manage token.", Status: 400}
	}
	if err := op.AppTokens.EnsureRoom(); err != nil {
		return nil, &OpError{Code: "limit_reached", Message: err.Error(), Status: 400}
	}
	if err := checkPassword(op, *inp.Password); err != nil {
		return nil, err
	}
	if err := checkSecondFactorIfOn(op, inp.Code); err != nil {
		return nil, err
	}
	tok, row, err := op.AppTokens.Create(*inp.Name, days, scope, device)
	if err != nil {
		code := "invalid_input"
		if strings.Contains(err.Error(), "At most") {
			code = "limit_reached"
		}
		return nil, &OpError{Code: code, Message: err.Error(), Status: 400}
	}
	op.logAction("app_token_create", "", actionlog.Field{Key: "name", Value: row.Name})
	return map[string]any{
		"token": tok,
		"app":   row.Public(),
	}, nil
}

func handleAppTokensRevoke(_ context.Context, op OpContext, raw json.RawMessage) (any, error) {
	var inp struct {
		ID *string `json:"id"`
	}
	if err := decodeStrictObject(raw, map[string]string{"id": "str"}, &inp); err != nil {
		return nil, err
	}
	if inp.ID == nil {
		return nil, &OpError{Code: "invalid_input", Message: "missing input: id", Status: 400}
	}
	name, ok := op.AppTokens.RevokeNamed(*inp.ID)
	if !ok {
		return nil, &OpError{Code: "not_found", Message: "That connected app was not found.", Status: 404}
	}
	op.logAction("app_token_revoke", "", actionlog.Field{Key: "name", Value: name})
	return map[string]any{"revoked": true}, nil
}

func handleAppTokensRevokeAll(_ context.Context, op OpContext, raw json.RawMessage) (any, error) {
	if _, err := parseEmptyInput(raw); err != nil {
		return nil, err
	}
	n := 0
	if op.AppTokens != nil {
		n = op.AppTokens.RevokeAll()
	}
	op.logAction("app_token_revoke_all", "", actionlog.Field{Key: "count", Value: fmt.Sprintf("%d", n)})
	return map[string]any{"count": n}, nil
}

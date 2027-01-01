package core

import (
	"context"
	"encoding/base64"
	"fmt"
	"log"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/mrzta/opsdesk/internal/apptokens"
	"github.com/mrzta/opsdesk/internal/auth"
)

// The admin's own sign-in, and the apps that are let in.

// RegisterSecurity registers them.
func RegisterSecurity(r *Registry) {
	tried := "rate_limited invalid_password invalid_code"
	define(r, "security.view", ModeRead, "Read two-factor state and signed-in browsers (never secrets).", "",
		"totp_enabled:bool, recovery_left:int, setup_pending:bool, sessions:list[dict[str, Any]], passkeys:list[dict[str, Any]], "+
			"passkeys_why:str, passkeys_at:str", securityView)
	define(r, "security.start_2fa", ModeWrite, "Start two-factor enrolment and return the setup key and QR code once.",
		"rate_limited invalid_password already_enabled", "key:str, qr:str", start2FA)
	define(r, "security.confirm_2fa", ModeWrite, "Confirm two-factor enrolment with a code and return the recovery codes once.",
		"rate_limited invalid_code not_saved", "codes:list[str]", confirm2FA)
	define(r, "security.cancel_2fa", ModeWrite, "Cancel an unconfirmed two-factor setup and drop its setup key.",
		"already_enabled", "cancelled:bool", cancel2FA)
	define(r, "security.disable_2fa", ModeWrite, "Turn off two-factor sign-in after checking the password and a two-factor code.",
		"not_saved "+tried, "was_enabled:bool", disable2FA)
	define(r, "security.new_recovery_codes", ModeWrite, "Replace the recovery codes after password and two-factor code, returning them once.",
		"not_enabled "+tried, "codes:list[str]", newRecoveryCodes)
	define(r, "security.change_password", ModeWrite, "Change the admin password and optionally revoke all connected app tokens.",
		"invalid_input "+tried, "revoked_apps:int", changePassword)
	define(r, "security.end_all_sessions", ModeWrite, "Sign out every browser, including this one.", "sessions_unavailable", "count:int", endAllSessions)
	define(r, "app_tokens.list", ModeRead, "List connected app tokens (metadata only, never hashes or tokens).", "",
		"tokens:list[dict[str, Any]], totp_enabled:bool, max_tokens:int", appTokensList)
	define(r, "app_tokens.revoke", ModeWrite, "Revoke one connected app token by id.", "not_found", "revoked:bool", appTokensRevoke)
}

type agentPart struct {
	re   *regexp.Regexp
	name string
}

var (
	browsers = []agentPart{
		{regexp.MustCompile(`Edg/`), "Edge"}, {regexp.MustCompile(`OPR/|Opera`), "Opera"}, {regexp.MustCompile(`Firefox/|FxiOS/`), "Firefox"},
		{regexp.MustCompile(`Chrome/|CriOS/`), "Chrome"}, {regexp.MustCompile(`Safari/`), "Safari"}, {regexp.MustCompile(`curl/`), "curl"},
	}
	systems = []agentPart{
		{regexp.MustCompile(`Android`), " on Android"}, {regexp.MustCompile(`iPhone|iPad|iOS`), " on iOS"}, {regexp.MustCompile(`Windows`), " on Windows"},
		{regexp.MustCompile(`Mac OS X|Macintosh`), " on macOS"}, {regexp.MustCompile(`CrOS`), " on ChromeOS"}, {regexp.MustCompile(`Linux`), " on Linux"},
	}
)

// describeAgent is a browser's own long description in a few words.
func describeAgent(agent string) string {
	first := func(parts []agentPart, otherwise string) string {
		for _, p := range parts {
			if p.re.MatchString(agent) {
				return p.name
			}
		}
		return otherwise
	}
	return first(browsers, "Unknown browser") + first(systems, "")
}

// QRCode is the text as an SVG picture, or nil when qrencode is missing or refuses.
func QRCode(text string) []byte {
	ctx, stop := context.WithTimeout(context.Background(), 20*time.Second)
	defer stop()
	cmd := exec.CommandContext(ctx, "qrencode", "-t", "SVG", "-l", "L", "-m", "2", "-o", "-")
	cmd.Stdin = strings.NewReader(text)
	out, err := cmd.Output()
	if err != nil || len(out) == 0 {
		log.Printf("cannot make a QR code: %v", err)
		return nil
	}
	return out
}

func rateLimited(wait int) error {
	return fail("rate_limited", "Too many attempts. Try again in "+auth.WaitText(wait)+".", 429)
}

// checkPassword asks again for the password of the account, and is that account; five wrong ones lock the address out
// for a while.
func (o OpContext) checkPassword(password string) (admin map[string]any, err error) {
	key := "pw:" + o.CallerIP
	if wait, _ := o.Auth.Limiter.Try(key); wait > 0 {
		return nil, rateLimited(wait)
	}
	admin, _ = o.Accounts.Load()
	right, busy := o.Auth.CheckCredentials(admin, str(admin["user"]), password)
	if busy {
		o.Auth.Limiter.Undo(key)
		return nil, fail("busy", auth.Busy, 503)
	}
	if !right {
		o.Log("password_check", "failed")
		return nil, fail("invalid_password", "That password is not right.", 403)
	}
	o.Auth.Limiter.Reset(key)
	return admin, nil
}

// checkBoth asks for the password, and for a second factor when that is on.
func (o OpContext) checkBoth(password, code string) error {
	admin, err := o.checkPassword(password)
	if err != nil || !auth.HasTOTP(admin) {
		return err
	}
	how, wait, _ := o.Auth.SecondFactor(o.CallerIP, code)
	if wait > 0 {
		return rateLimited(wait)
	}
	if how == "" {
		o.Log("2fa_check", "failed")
		return fail("invalid_code", "That two-factor code is not right.", 403)
	}
	return nil
}

func securityView(ctx context.Context, op OpContext, _ none) (any, error) {
	party, at := op.PasskeyParty(), ""
	id := "" // with no address to use them at, what is saved is still listed, so it can be removed
	if party != nil {
		id, at = party.ID, party.Origin
	}
	passkeys, sessions := []map[string]any{}, []map[string]any{}
	for _, p := range op.Accounts.Passkeys(id) {
		passkeys = append(passkeys, map[string]any{
			"id": str(p["id"]), "name": str(p["name"]), "created": asInt64(p["created"]), "last_used": asInt64(p["last_used"]),
		})
	}
	list, current := op.Sessions.Listing(op.SessionID)
	for _, s := range list {
		sessions = append(sessions, map[string]any{
			"browser": describeAgent(s.Agent), "agent": s.Agent, "ip": shown(s.IP, "-"), "created": int64(s.Created), "seen": int64(s.Seen),
			"current": s == current,
		})
	}
	return map[string]any{
		"totp_enabled": op.Accounts.TOTPEnabled(), "recovery_left": op.Accounts.RecoveryLeft(), "setup_pending": op.Accounts.PendingTOTP(),
		"sessions": sessions, "passkeys": passkeys, "passkeys_why": op.passkeysWhy(), "passkeys_at": at,
	}, nil
}

var errAlreadyOn = fail("already_enabled", "Two-factor sign-in is already on.", 400)

type onlyPasswordInput struct {
	Password string `json:"password"`
}

func start2FA(_ context.Context, op OpContext, in onlyPasswordInput) (any, error) {
	if op.Accounts.TOTPEnabled() {
		return nil, errAlreadyOn
	}
	if _, err := op.checkPassword(in.Password); err != nil {
		return nil, err
	}
	secret, err := op.Accounts.BeginTOTP()
	if err != nil {
		return nil, errAlreadyOn
	}
	admin, _ := op.Accounts.Load()
	qr := ""
	if svg := QRCode(auth.TOTPUri(secret, str(admin["user"]), "OpsDesk VPN ("+op.Config.ServerName+")")); svg != nil {
		qr = "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString(svg)
	}
	var groups []string
	for i := 0; i < len(secret); i += 4 {
		groups = append(groups, secret[i:i+4])
	}
	op.Log("2fa_setup_started", "")
	return map[string]any{"key": strings.Join(groups, " "), "qr": qr}, nil
}

// The change did not reach the disk, so it is not said to be done.
var (
	notSaved     = fail("not_saved", "That could not be saved on the server, so nothing was changed. Try again.", 503)
	notSignedOut = fail("sessions_unavailable", "The browsers could not be signed out: that could not be saved on the server. Try again.", 503)
)

type codeInput struct {
	Code string `json:"code"`
}

func confirm2FA(_ context.Context, op OpContext, in codeInput) (any, error) {
	key := "2fa-setup:" + op.CallerIP
	if wait, _ := op.Auth.Limiter.Try(key); wait > 0 {
		return nil, rateLimited(wait)
	}
	codes, err := op.Accounts.ConfirmTOTP(in.Code)
	if err != nil {
		return nil, notSaved
	}
	if codes == nil {
		op.Log("2fa_enable", "failed")
		return nil, fail("invalid_code", "That code is not right. Check the clock on your phone and try the next one.", 400)
	}
	op.Auth.Limiter.Reset(key)
	// Who signed in before gave the password alone. Somebody who stole it would be in from now on.
	if err := op.Sessions.EndOthers(op.SessionID); err != nil {
		log.Printf("ERROR the other browsers are still signed in: %v", err)
	}
	op.Log("2fa_enable", "")
	return map[string]any{"codes": codes}, nil
}

func cancel2FA(_ context.Context, op OpContext, _ none) (any, error) {
	had, on, _ := op.Accounts.CancelPendingTOTP()
	if on {
		return nil, errAlreadyOn
	}
	return map[string]any{"cancelled": had}, nil
}

type passwordInput struct {
	Password string `json:"password"`
	Code     string `json:"code" def:""`
}

func disable2FA(_ context.Context, op OpContext, in passwordInput) (any, error) {
	if err := op.checkBoth(in.Password, in.Code); err != nil {
		return nil, err
	}
	had, err := op.Accounts.DisableTOTP()
	if err != nil {
		return nil, notSaved
	}
	op.Log("2fa_disable", "")
	return map[string]any{"was_enabled": had}, nil
}

func newRecoveryCodes(_ context.Context, op OpContext, in passwordInput) (any, error) {
	if !op.Accounts.TOTPEnabled() {
		return nil, fail("not_enabled", "Two-factor sign-in is off.", 400)
	}
	if err := op.checkBoth(in.Password, in.Code); err != nil {
		return nil, err
	}
	codes, err := op.Accounts.RegenerateRecovery()
	if err != nil {
		return nil, err
	}
	op.Log("2fa_recovery_codes", "")
	return map[string]any{"codes": codes}, nil
}

type changePasswordInput struct {
	Current    string `json:"current_password"`
	New        string `json:"new_password"`
	Again      string `json:"confirm_password"`
	Code       string `json:"code" def:""`
	RevokeApps bool   `json:"revoke_apps" def:"true"`
}

func changePassword(_ context.Context, op OpContext, in changePasswordInput) (any, error) {
	if in.New != in.Again {
		return nil, inputError("The new passwords do not match.")
	}
	if len(in.New) < auth.MinPassword {
		return nil, inputError(fmt.Sprintf("Use at least %d characters.", auth.MinPassword))
	}
	if err := op.checkBoth(in.Current, in.Code); err != nil {
		return nil, err
	}
	admin, _ := op.Accounts.Load()
	if err := op.Accounts.SetPassword(str(admin["user"]), in.New); err != nil {
		return nil, err
	}
	_, _ = op.Sessions.EndAll()
	revoked := 0
	if in.RevokeApps {
		revoked = op.revokeApps()
	}
	op.Log("password_change", "", field{Key: "revoked_apps", Value: revoked})
	return map[string]any{"revoked_apps": revoked}, nil
}

func endAllSessions(_ context.Context, op OpContext, _ none) (any, error) {
	n, err := op.Sessions.EndAll()
	if err != nil {
		return nil, notSignedOut
	}
	op.Log("sessions_end_all", "", field{Key: "count", Value: n})
	return map[string]any{"count": n}, nil
}

func appTokensList(_ context.Context, op OpContext, _ none) (any, error) {
	tokens := []map[string]any{}
	for _, t := range op.AppTokens.List() {
		tokens = append(tokens, t.Public())
	}
	return map[string]any{"tokens": tokens, "totp_enabled": op.Accounts.TOTPEnabled(), "max_tokens": apptokens.MaxTokens}, nil
}

type idInput struct {
	ID string `json:"id"`
}

func appTokensRevoke(_ context.Context, op OpContext, in idInput) (any, error) {
	gone, err := op.AppTokens.Revoke(func(t apptokens.Token) bool { return t.ID == in.ID })
	if err != nil {
		return nil, err
	}
	if len(gone) == 0 {
		return nil, fail("not_found", "That connected app was not found.", 404)
	}
	op.logFor("app_token_revoke", gone[0].Name, "")
	return map[string]any{"revoked": true}, nil
}

// revokeApps ends every app token, and is how many there were.
func (o OpContext) revokeApps() int {
	gone, err := o.AppTokens.Revoke(func(apptokens.Token) bool { return true })
	if err != nil {
		log.Printf("ERROR cannot revoke the app tokens: %v", err)
	}
	return len(gone)
}

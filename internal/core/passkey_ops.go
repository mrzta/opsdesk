package core

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/mrzta/opsdesk/internal/auth"
	"github.com/mrzta/opsdesk/internal/passkey"
)

const (
	maxPasskeyName = 40
	passkeyFailed  = "That passkey did not work. Try again or use your password."
)

// RegisterPasskeys registers adding, removing and using passkeys. The password always stays as a way in.
func RegisterPasskeys(r *Registry) {
	options := "publicKey:dict[str, Any] | None"
	define(r, "security.passkey_begin", ModeWrite, "Start adding a passkey after checking the password (and two-factor code).",
		"unavailable limit_reached rate_limited invalid_password invalid_code", options, passkeyBegin)
	define(r, "security.passkey_add", ModeWrite, "Save the passkey this browser made after security.passkey_begin.",
		"unavailable invalid_input passkey_failed", "id:str", passkeyAdd)
	define(r, "security.passkey_remove", ModeWrite, "Remove a passkey after checking the password, and sign out every other browser.",
		"rate_limited invalid_password invalid_code not_found", "", passkeyRemove)
	define(r, "security.confirm_begin", ModeWrite, "Start confirming it is you with a passkey; no options when there is none here.",
		"unavailable", options, confirmBegin)
	define(r, "security.confirm", ModeWrite, "Confirm it is you (passkey or password), for this browser and the next 10 minutes.",
		"unavailable rate_limited invalid_password passkey_failed", "", confirm)
}

func (o OpContext) passwordSignIn() bool { return o.Auth != nil && o.Auth.Enabled }

// PasskeyParty is where passkeys work, or nil: that takes password sign-in and an https address with a name.
func (o OpContext) PasskeyParty(ctx context.Context) *passkey.Party {
	if !o.passwordSignIn() || o.Canonical == nil {
		return nil
	}
	return passkey.PartyOf(o.Canonical(ctx))
}

func (o OpContext) passkeysWhy(ctx context.Context) string {
	switch {
	case !o.passwordSignIn():
		return "Passkeys need password sign-in, which is off on this server."
	case o.PasskeyParty(ctx) == nil:
		return "Passkeys need this server to have an https address with a name, not just an IP."
	}
	return ""
}

func (o OpContext) needParty(ctx context.Context) (*passkey.Party, error) {
	party := o.PasskeyParty(ctx)
	if admin, _ := o.Accounts.Load(false); party == nil || o.SessionID == "" || admin == nil {
		why := o.passkeysWhy(ctx)
		if why == "" {
			why = "Sign in again first."
		}
		return nil, fail("unavailable", why, 400)
	}
	return party, nil
}

func descriptors(rows []map[string]any) []map[string]any {
	out := []map[string]any{}
	for _, p := range rows {
		transports, ok := p["transports"].([]any)
		if !ok {
			transports = []any{}
		}
		out = append(out, map[string]any{"type": "public-key", "id": p["id"], "transports": transports})
	}
	return out
}

func requestOptions(challenge []byte, party string, allow []map[string]any) map[string]any {
	return map[string]any{
		"challenge": passkey.Encode(challenge), "rpId": party, "timeout": passkey.TimeoutMS,
		"userVerification": "required", "allowCredentials": allow,
	}
}

// PasskeySignInAt is the address the sign-in page offers a passkey at; empty when there is none to use.
func PasskeySignInAt(ctx context.Context, op OpContext) string {
	if party := op.PasskeyParty(ctx); party != nil && len(op.Accounts.Passkeys(party.ID)) > 0 {
		return party.Origin
	}
	return ""
}

// PasskeyLoginOptions is what a browser needs to sign in with a passkey, and the key of its challenge.
func PasskeyLoginOptions(ctx context.Context, op OpContext) (key string, options map[string]any) {
	party := op.PasskeyParty(ctx)
	if party == nil || len(op.Accounts.Passkeys(party.ID)) == 0 {
		return "", nil
	}
	key, challenge := op.Challenges.New(passkey.Login, "", party.ID)
	return key, requestOptions(challenge, party.ID, []map[string]any{})
}

// UsePasskey accepts one signature for one challenge.
func UsePasskey(ctx context.Context, op OpContext, purpose, key string, answer map[string]any) error {
	challenge := op.Challenges.Take(purpose, key) // first, so that it is spent whatever is wrong with the answer
	party := op.PasskeyParty(ctx)
	if challenge == nil || party == nil {
		return passkey.ErrStale
	}
	id, err := passkey.ID(answer)
	if err != nil {
		return err
	}
	found, err := op.Accounts.UsePasskey(id, party.ID, op.now(), func(p map[string]any) (int64, error) {
		return party.VerifyUse(answer, challenge.Value, p)
	})
	if err == nil && !found {
		err = errors.New("That passkey is not known here.")
	}
	return err
}

// needConfirmed asks again who is at this browser, once there is a passkey and ten minutes went by.
func (o OpContext) needConfirmed(renew bool) error {
	if !o.passwordSignIn() || o.Sessions == nil || len(o.Accounts.Passkeys("")) == 0 {
		return nil
	}
	ok := o.Sessions.Confirmed(o.SessionID)
	if renew {
		ok = o.Sessions.RenewConfirmed(o.SessionID)
	}
	if !ok {
		return fail("confirm_needed", "Confirm it is you first.", 403)
	}
	return nil
}

type passwordInput struct {
	Password string `json:"password"`
	Code     string `json:"code" def:""`
}

func passkeyBegin(ctx context.Context, op OpContext, in passwordInput) (any, error) {
	party, err := op.needParty(ctx)
	if err != nil {
		return nil, err
	}
	rows := op.Accounts.Passkeys(party.ID)
	if len(rows) >= auth.MaxPasskeys { // before the code: a recovery code works once
		return nil, fail("limit_reached", fmt.Sprintf("At most %d passkeys. Remove one first.", auth.MaxPasskeys), 400)
	}
	if err := checkPassword(op, in.Password); err != nil {
		return nil, err
	}
	if err := checkSecondFactorIfOn(op, in.Code); err != nil {
		return nil, err
	}
	id, err := op.Accounts.PasskeyUser()
	if err != nil {
		return nil, err
	}
	admin, _ := op.Accounts.Load(false)
	user, server := str(admin["user"]), op.Config.ServerName
	if server == "" {
		server = "server"
	}
	_, challenge := op.Challenges.New("add", op.SessionID, party.ID)
	kinds := []map[string]any{}
	for _, a := range passkey.Algorithms {
		kinds = append(kinds, map[string]any{"type": "public-key", "alg": a})
	}
	return map[string]any{"publicKey": map[string]any{
		"rp":               map[string]any{"id": party.ID, "name": "OpsDesk VPN (" + server + ")"},
		"user":             map[string]any{"id": passkey.Encode(id), "name": user, "displayName": user},
		"challenge":        passkey.Encode(challenge),
		"pubKeyCredParams": kinds,
		"timeout":          passkey.TimeoutMS,
		"attestation":      "none",
		"authenticatorSelection": map[string]any{
			"residentKey": "required", "requireResidentKey": true, "userVerification": "required",
		},
		"excludeCredentials": descriptors(rows),
	}}, nil
}

type passkeyAddInput struct {
	Name       string         `json:"name"`
	Credential map[string]any `json:"credential" type:"dict[str, Any]"`
}

func passkeyAdd(ctx context.Context, op OpContext, in passkeyAddInput) (any, error) {
	party, err := op.needParty(ctx)
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(in.Name)
	if n := len([]rune(name)); n == 0 || n > maxPasskeyName || strings.ContainsFunc(name, func(r rune) bool { return unicode.Is(unicode.C, r) }) {
		return nil, fail("invalid_input", fmt.Sprintf("Give it a name of 1 to %d characters.", maxPasskeyName), 400)
	}
	challenge := op.Challenges.Take("add", op.SessionID)
	var entry map[string]any
	if challenge == nil || challenge.Party != party.ID {
		err = passkey.ErrStale
	} else if entry, err = party.VerifyNew(in.Credential, challenge.Value); err == nil {
		entry["rp"], entry["name"], entry["created"], entry["last_used"] = party.ID, name, op.now(), 0
		err = op.Accounts.AddPasskey(entry)
	}
	if err != nil {
		op.logFor("passkey_add", "", "failed", field{Key: "why", Value: err.Error()})
		return nil, fail("passkey_failed", err.Error(), 400)
	}
	op.logFor("passkey_add", name, "")
	return map[string]any{"id": entry["id"]}, nil
}

type passkeyRemoveInput struct {
	ID       string `json:"id"`
	Password string `json:"password"`
	Code     string `json:"code" def:""`
}

func passkeyRemove(_ context.Context, op OpContext, in passkeyRemoveInput) (any, error) {
	if err := checkPassword(op, in.Password); err != nil {
		return nil, err
	}
	if err := checkSecondFactorIfOn(op, in.Code); err != nil {
		return nil, err
	}
	gone, err := op.Accounts.RemovePasskey(in.ID)
	if err != nil {
		return nil, err
	}
	if gone == nil {
		return nil, fail("not_found", "That passkey was not found.", 404)
	}
	if op.Sessions != nil {
		if err := op.Sessions.EndOthers(op.SessionID); err != nil {
			return nil, err
		}
	}
	op.logFor("passkey_remove", str(gone["name"]), "")
	return map[string]any{}, nil
}

func confirmBegin(ctx context.Context, op OpContext, _ struct{}) (any, error) {
	if op.SessionID == "" {
		return nil, fail("unavailable", "Sign in again first.", 400)
	}
	party := op.PasskeyParty(ctx)
	if party == nil {
		return map[string]any{"publicKey": nil}, nil
	}
	rows := op.Accounts.Passkeys(party.ID)
	if len(rows) == 0 {
		return map[string]any{"publicKey": nil}, nil
	}
	_, challenge := op.Challenges.New("confirm", op.SessionID, party.ID)
	return map[string]any{"publicKey": requestOptions(challenge, party.ID, descriptors(rows))}, nil
}

type confirmInput struct {
	Credential map[string]any `json:"credential" type:"dict[str, Any] | None" def:"null"`
	Password   string         `json:"password" def:""`
}

func confirm(ctx context.Context, op OpContext, in confirmInput) (any, error) {
	if op.Sessions == nil || op.SessionID == "" {
		return nil, fail("unavailable", "Sign in again first.", 400)
	}
	if in.Credential == nil {
		if err := checkPassword(op, in.Password); err != nil {
			return nil, err
		}
	} else {
		ip := op.CallerIP
		if ip == "" {
			ip = "-"
		}
		key, limiter := "passkey:"+ip, op.Auth.Limiter
		if wait := limiter.RetryAfter(key); wait > 0 {
			return nil, fail("rate_limited", "Too many attempts. Try again in "+auth.WaitText(wait)+".", 429)
		}
		if err := UsePasskey(ctx, op, "confirm", op.SessionID, in.Credential); err != nil {
			limiter.RecordFail(key)
			op.logFor("passkey_confirm", "", "failed", field{Key: "why", Value: err.Error()})
			return nil, fail("passkey_failed", passkeyFailed, 403)
		}
		limiter.Reset(key)
	}
	op.Sessions.Confirm(op.SessionID)
	return map[string]any{}, nil
}

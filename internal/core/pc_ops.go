package core

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"log"
	"os"
	"regexp"
	"strings"

	"github.com/mrzta/opsdesk/internal/apptokens"
	"github.com/mrzta/opsdesk/internal/helper"
)

// A PC with the app makes its key itself and hands in the public half. That key works next to the old one
// until the PC confirms it through the new tunnel (client-key-prepare and client-key-confirm in the helper).

var (
	keyRe  = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)
	portRe = regexp.MustCompile(`^[0-9]+$`)
)

var errBadKey = fail("invalid_input", "That is not a WireGuard public key.", 400)

// RegisterPCs registers connecting a PC with the app.
func RegisterPCs(r *Registry) {
	refused := "invalid_input rate_limited invalid_password invalid_code"
	define(r, "clients.pc_code", ModeWrite, "Make a one-time code that connects a Windows PC with the app, after password and 2FA.",
		refused, "pc_code:str, expires:int, address:str", pcCode)
}

func (o OpContext) pcHelper(ctx context.Context, argv ...string) (map[string]any, error) {
	found, err := o.helperJSON(ctx, argv...)
	var refused *helper.HelperError
	if errors.As(err, &refused) {
		return nil, fail("refused", refused.Error(), 409)
	}
	return found, err
}

// complete adds what the app needs besides the profile: where to test, and where the server moves to.
func (o OpContext) complete(ctx context.Context, found map[string]any) map[string]any {
	_, found["check"], _ = strings.Cut(o.vpnBase(ctx), "://")
	if place := o.PCs.Next(); place != nil {
		key := any(place.PublicKey)
		if place.PublicKey == "" {
			server, _ := found["server"].(map[string]any)
			key = server["public_key"]
		}
		found["next"] = map[string]any{"endpoint": place.Endpoint, "public_key": key}
	}
	return found
}

// PCSettings are the VPN settings of a PC.
func PCSettings(ctx context.Context, op OpContext, device string) (map[string]any, error) {
	found, err := op.pcHelper(ctx, "client-settings", device)
	if err != nil {
		return nil, err
	}
	return op.complete(ctx, found), nil
}

// PCPrepare lets a PC's new key in next to its old one.
func PCPrepare(ctx context.Context, op OpContext, device, key string) (map[string]any, error) {
	found, err := op.pcHelper(ctx, "client-key-prepare", device, key)
	if err != nil {
		op.logFor("pc_key_prepare", device, "refused: "+err.Error())
		return nil, err
	}
	op.logFor("pc_key_prepare", device, "")
	return op.complete(ctx, found), nil
}

// PCConfirm makes the new key the PC's only one, once it answered through the new tunnel.
func PCConfirm(ctx context.Context, op OpContext, device, key, tokenID string) error {
	// Said before it happens: whoever looks at the devices in between must not take this PC for another one, without its person and its rule.
	op.PCs.keys.Lock()
	defer op.PCs.keys.Unlock()
	if err := op.Meta.Set(device, func(e map[string]any) { expect(e, key) }); err != nil {
		return err
	}
	if _, err := op.pcHelper(ctx, "client-key-confirm", device, key, op.CallerIP); err != nil {
		op.logFor("pc_key_confirm", device, "refused: "+err.Error())
		return err
	}
	if err := op.AppTokens.Keep(tokenID); err != nil {
		return err
	}
	// This PC has the device's key now: the tokens of earlier connections have no use left.
	_, err := op.AppTokens.Revoke(func(t apptokens.Token) bool { return t.Device == device && t.Name == "PC "+device && t.ID != tokenID })
	if err != nil {
		log.Printf("cannot revoke the earlier app tokens of %s: %v", device, err)
	}
	if err := op.Meta.Set(device, func(e map[string]any) { follow(e, key); e["pubkey"] = key }); err != nil {
		return err
	}
	op.dropState()
	op.logFor("pc_key_confirm", device, "")
	return nil
}

// nextKey lets the key that an app made in beside the one that its device has, and is the settings that go with it. It takes over when it has connected; until
// then the old one works (internal/root/devices_next.go). For an app that just proved who it is for.
func (o OpContext) nextKey(ctx context.Context, device, key string) (string, error) {
	o.PCs.keys.Lock() // two at once must not take what the other said
	defer o.PCs.keys.Unlock()
	o.dropState()
	c, err := o.findClient(ctx, device)
	if err != nil || c == nil {
		return "", helperFailed(cmp.Or(err, errors.New("no such client")))
	}
	// Said before it happens, as in PCConfirm.
	if err := o.Meta.Set(device, func(e map[string]any) { follow(e, str(c["pubkey"])); expect(e, key) }); err != nil {
		return "", err
	}
	conf, err := o.helperText(ctx, "client-key", device, key)
	if err != nil {
		o.logFor("device_key", device, "refused: "+err.Error())
		return "", helperFailed(err)
	}
	o.logFor("device_key", device, "")
	return conf, nil
}

// PCJoin lets in a PC with a one-time code: its key is prepared and it gets its token, which ends in ten
// minutes unless the key is confirmed.
func PCJoin(ctx context.Context, op OpContext, code, key string) (map[string]any, error) {
	if !op.PCs.limit.Allow(op.CallerIP) {
		return nil, fail("rate_limited", "Too many attempts. Try again in ten minutes.", 429)
	}
	if !keyRe.MatchString(key) {
		return nil, errBadKey
	}
	if op.AppTokens.EnsureRoom() != nil { // said before the code is used up
		op.logFor("pc_join", "", "refused: too many connected apps")
		return nil, fail("limit_reached", "Too many connected apps. Revoke one in OpsDesk first.", 409)
	}
	device, err := op.PCs.UseCode(code)
	if err != nil {
		return nil, err
	}
	if device == "" || !op.Accounts.TOTPEnabled() {
		op.logFor("pc_join", "", "refused")
		return nil, fail("invalid_code", "That code is wrong, used or older than 15 minutes.", 403)
	}
	found, err := PCPrepare(ctx, op, device, key)
	if err != nil {
		return nil, err
	}
	token, _, err := op.AppTokens.Create("PC "+device, "manage", device, 600)
	if err != nil {
		return nil, fail("limit_reached", err.Error(), 409)
	}
	op.logFor("pc_join", device, "")
	base := op.vpnBase(ctx)
	return map[string]any{"settings": found, "token": token, "base": base, "cert_sha256": op.CertHash()}, nil
}

// CertHash is the SHA-256 of the server's own certificate, which the PC then trusts and no other.
func (o OpContext) CertHash() string {
	data, err := os.ReadFile(o.Config.TLSCertFile())
	if err != nil {
		return ""
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return ""
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:])
}

type pcCodeInput struct {
	Name     string `json:"name"`
	Password string `json:"password"`
	Code     string `json:"code" def:""`
}

func pcCode(ctx context.Context, op OpContext, in pcCodeInput) (any, error) {
	found, err := op.findClient(ctx, in.Name)
	if err != nil {
		return nil, helperFailed(err)
	}
	if found == nil {
		return nil, fail("invalid_input", "That device does not exist.", 400)
	}
	if !op.Accounts.TOTPEnabled() {
		return nil, fail("invalid_input", "Turn on two-factor sign-in first.", 400)
	}
	if err := op.checkBoth(in.Password, in.Code); err != nil {
		return nil, err
	}
	code, until, err := op.PCs.NewCode(in.Name)
	if err != nil {
		return nil, err
	}
	op.logFor("pc_code", in.Name, "")
	return map[string]any{"pc_code": code, "expires": until, "address": op.vpnBase(ctx)}, nil
}

package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"log"
	"maps"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/mrzta/opsdesk/internal/helper"
)

// A PC with the app makes its key itself and hands in the public half. That key works next to the old one
// until the PC confirms it through the new tunnel (client-key-prepare and client-key-confirm in the helper).

var (
	hostRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	keyRe  = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)
	portRe = regexp.MustCompile(`^[0-9]+$`)
)

// RegisterPCs registers connecting a PC with the app, and telling PCs that the server moves.
func RegisterPCs(r *Registry) {
	refused := "invalid_input rate_limited invalid_password invalid_code"
	define(r, "clients.pc_code", ModeWrite, "Make a one-time code that connects a Windows PC with the app, after password and 2FA.",
		refused, "pc_code:str, expires:int, address:str", pcCode)
	define(r, "server.announce_move", ModeWrite, "Tell PCs with the app where the VPN server moves to; an empty address takes it back.",
		refused, "endpoint:str", announceMove)
}

func (o OpContext) pcHelper(ctx context.Context, argv ...string) (map[string]any, error) {
	found, err := o.helperJSON(ctx, argv...)
	var refused *helper.HelperError
	if errors.As(err, &refused) {
		why := refused.Error()
		if why == "" {
			why = "The server refused it."
		}
		return nil, fail("refused", why, 409)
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
	ip := op.CallerIP
	if ip == "" {
		ip = "-"
	}
	if _, err := op.pcHelper(ctx, "client-key-confirm", device, key, ip); err != nil {
		op.logFor("pc_key_confirm", device, "refused: "+err.Error())
		return err
	}
	if err := op.AppTokens.Keep(tokenID); err != nil {
		return err
	}
	// This PC has the device's key now: the tokens of earlier connections have no use left.
	if err := op.AppTokens.RevokeDevice(device, "PC "+device, tokenID); err != nil {
		log.Printf("cannot revoke the earlier app tokens of %s: %v", device, err)
	}
	err := op.Meta.Update(func(clients map[string]map[string]any) {
		if entry, ok := clients[device]; ok { // its name, type and tunnel stay
			entry = maps.Clone(entry)
			entry["pubkey"] = key
			clients[device] = entry
		}
	})
	if err != nil {
		return err
	}
	op.dropState()
	op.logFor("pc_key_confirm", device, "")
	return nil
}

// PCJoin lets in a PC with a one-time code: its key is prepared and it gets its token, which ends in ten
// minutes unless the key is confirmed.
func PCJoin(ctx context.Context, op OpContext, code, key string) (map[string]any, error) {
	ip := op.CallerIP
	if ip == "" {
		ip = "-"
	}
	if !op.PCs.limit.Allow(ip) {
		return nil, fail("rate_limited", "Too many attempts. Try again in ten minutes.", 429)
	}
	if !keyRe.MatchString(key) {
		return nil, fail("invalid_input", "That is not a WireGuard public key.", 400)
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
	token, _, err := op.AppTokens.CreateOnTrial("PC "+device, 365, "manage", device, 600)
	if err != nil {
		return nil, fail("limit_reached", err.Error(), 409)
	}
	op.logFor("pc_join", device, "")
	base := op.vpnBase(ctx)
	return map[string]any{"settings": found, "token": token, "base": base, "cert_sha256": op.certHash(base)}, nil
}

// certHash is the SHA-256 of the server's own certificate, which the PC then trusts and no other.
func (o OpContext) certHash(base string) string {
	if !strings.HasPrefix(base, "https:") {
		return ""
	}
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
	if err := checkPassword(op, in.Password); err != nil {
		return nil, err
	}
	if err := checkSecondFactorIfOn(op, in.Code); err != nil {
		return nil, err
	}
	code, until, err := op.PCs.NewCode(in.Name)
	if err != nil {
		return nil, err
	}
	op.logFor("pc_code", in.Name, "")
	return map[string]any{"pc_code": code, "expires": until, "address": op.vpnBase(ctx)}, nil
}

type moveInput struct {
	Endpoint  string `json:"endpoint" def:""`
	PublicKey string `json:"public_key" def:""`
	Password  string `json:"password" def:""`
	Code      string `json:"code" def:""`
}

func announceMove(_ context.Context, op OpContext, in moveInput) (any, error) {
	place := &Place{Endpoint: strings.TrimSpace(in.Endpoint), PublicKey: strings.TrimSpace(in.PublicKey)}
	if place.Endpoint != "" {
		i := max(0, strings.LastIndex(place.Endpoint, ":"))
		host, port := place.Endpoint[:i], strings.TrimPrefix(place.Endpoint[i:], ":")
		n, err := strconv.Atoi(port)
		if !hostRe.MatchString(host) || !portRe.MatchString(port) || err != nil || n < 1 || n > 65535 {
			return nil, fail("invalid_input", "Enter the new address with its port, like vpn.example.com:51820.", 400)
		}
	}
	if place.PublicKey != "" && !keyRe.MatchString(place.PublicKey) {
		return nil, fail("invalid_input", "That is not a WireGuard public key.", 400)
	}
	said := place.Endpoint
	if said != "" { // every PC with the app may follow it, so a signed-in browser alone is not enough
		if err := checkPassword(op, in.Password); err != nil {
			return nil, err
		}
		if err := checkSecondFactorIfOn(op, in.Code); err != nil {
			return nil, err
		}
	} else {
		place, said = nil, "taken back"
	}
	if err := op.PCs.SetNext(place); err != nil {
		return nil, err
	}
	op.logFor("server_move", said, "")
	return map[string]any{"endpoint": strings.TrimSpace(in.Endpoint)}, nil
}

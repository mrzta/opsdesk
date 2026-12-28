package core

import (
	"context"
	"strings"

	"github.com/mrzta/opsdesk/internal/invites"
)

// RegisterInvites registers the one-time links that let a device fetch its own profile.
func RegisterInvites(r *Registry) {
	define(r, "invites.create", ModeWrite, "Create a one-time invite link for an existing VPN client.",
		"invalid_name not_found helper_failed",
		"name:str, invite_id:str, token:str, ttl:str, ttl_label:str, created:int, expires:int", createInvite)
	define(r, "invites.revoke", ModeWrite, "Revoke a VPN client's active invite link if one exists.",
		"invalid_name", "name:str, revoked:bool, invite_id:str", revokeInvite)
	define(r, "invites.lookup", ModeRead, "Look up a public invite link's metadata and state without consuming it.",
		"not_found", "invite_id:str, client:str, state:str, created:int, expires:int", lookupInvite)
	define(r, "invites.open", ModeWrite, "Redeem an active one-time invite link, marking it used.",
		"not_found", "invite_id:str, client:str, state:str, granted:bool, granted_at:int", openInvite)
	define(r, "invites.get_config", ModeRead, "Fetch a client's WireGuard config for a granted invite session.",
		"not_found forbidden helper_failed", "invite_id:str, client:str, config:str", inviteConfig)
}

func newInvite(op OpContext, name, ttl string) (*invites.Record, string, error) {
	by := op.actor()
	if by == "-" {
		by = "internal"
	}
	rec, token, err := op.Invites.Create(name, ttl, by)
	if err == nil {
		op.logFor("invite_create", name, "", field{Key: "invite", Value: rec.ID}, field{Key: "ttl", Value: ttl})
	}
	return rec, token, err
}

type createInviteInput struct {
	Name string `json:"name"`
	TTL  string `json:"ttl" def:"24h"`
}

func createInvite(ctx context.Context, op OpContext, in createInviteInput) (any, error) {
	if _, err := known(ctx, op, in.Name); err != nil {
		return nil, err
	}
	ttl := in.TTL
	if invites.TTLs[ttl] == 0 {
		ttl = invites.DefaultTTL
	}
	rec, token, err := newInvite(op, in.Name, ttl)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"name": in.Name, "invite_id": rec.ID, "token": token, "ttl": ttl, "ttl_label": invites.TTLLabels[ttl],
		"created": rec.Created, "expires": rec.Expires,
	}, nil
}

func revokeInvite(_ context.Context, op OpContext, in nameInput) (any, error) {
	if err := checkName(in.Name); err != nil {
		return nil, err
	}
	out := map[string]any{"name": in.Name, "revoked": false, "invite_id": ""}
	if rec := op.Invites.ForClient(in.Name); rec != nil {
		ended, err := op.Invites.Revoke(rec.ID)
		if err != nil {
			return nil, err
		}
		if ended {
			op.logFor("invite_revoke", in.Name, "", field{Key: "invite", Value: rec.ID})
			out["revoked"], out["invite_id"] = true, rec.ID
		}
	}
	return out, nil
}

func inviteOf(op OpContext, token string) (*invites.Record, error) {
	rec := op.Invites.Lookup(token)
	if rec == nil {
		return nil, fail("not_found", "Invite link not found.", 404)
	}
	return rec, nil
}

type tokenInput struct {
	Token string `json:"token"`
}

func lookupInvite(_ context.Context, op OpContext, in tokenInput) (any, error) {
	rec, err := inviteOf(op, in.Token)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"invite_id": rec.ID, "client": rec.Client, "state": invites.State(rec, op.now()), "created": rec.Created, "expires": rec.Expires,
	}, nil
}

type openInput struct {
	Token     string `json:"token"`
	UserAgent string `json:"user_agent" def:""`
}

func openInvite(_ context.Context, op OpContext, in openInput) (any, error) {
	rec, err := inviteOf(op, in.Token)
	if err != nil {
		return nil, err
	}
	now := op.now()
	out := map[string]any{
		"invite_id": rec.ID, "client": rec.Client, "state": invites.State(rec, now), "granted": false, "granted_at": 0,
	}
	if out["state"] != "active" {
		return out, nil
	}
	ip := op.CallerIP
	if ip == "-" {
		ip = ""
	}
	used, err := op.Invites.MarkUsed(rec.ID, ip, in.UserAgent)
	if err != nil {
		return nil, err
	}
	out["state"] = "used"
	if used != nil {
		op.logFor("invite_open", rec.Client, "", field{Key: "invite", Value: rec.ID})
		out["granted"], out["granted_at"] = true, now
	}
	return out, nil
}

type inviteConfigInput struct {
	Token     string `json:"token"`
	GrantedAt int64  `json:"granted_at" def:"0"`
	LogAs     string `json:"log_as" def:""`
}

func inviteConfig(ctx context.Context, op OpContext, in inviteConfigInput) (any, error) {
	rec, err := inviteOf(op, in.Token)
	if err != nil {
		return nil, err
	}
	now := op.now()
	if age := now - in.GrantedAt; in.GrantedAt == 0 || age < 0 || age > invites.GrantSecs || invites.State(rec, now) != "used" {
		return nil, fail("forbidden", "Invite access has expired.", 403)
	}
	conf, err := op.helperText(ctx, "conf", rec.Client)
	if err != nil {
		return nil, err
	}
	if !strings.Contains(conf, "PrivateKey") { // the device made its own key: there is nothing to hand out
		return nil, fail("forbidden", "This invite no longer works.", 403)
	}
	if in.LogAs != "" {
		op.logFor(in.LogAs, rec.Client, "", field{Key: "invite", Value: rec.ID})
	}
	return map[string]any{"invite_id": rec.ID, "client": rec.Client, "config": conf}, nil
}

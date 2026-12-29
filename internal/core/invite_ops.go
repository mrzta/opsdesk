package core

import (
	"cmp"
	"context"
	"strings"

	"github.com/mrzta/opsdesk/internal/invites"
	"github.com/mrzta/opsdesk/internal/people"
)

// RegisterInvites registers the one-time links that let a device fetch its own profile, or a person a login for the apps. The password of
// a person is only made when the link is opened: until then there is none that somebody could read.
func RegisterInvites(r *Registry) {
	define(r, "invites.create", ModeWrite, "Create a one-time invite link for an existing VPN client.",
		"invalid_name not_found helper_failed",
		"name:str, invite_id:str, token:str, ttl:str, ttl_label:str, created:int, expires:int", createInvite)
	define(r, "people.invite", ModeWrite, "Create a one-time link that gives a person a new password for the apps. Their old one works until it is opened.",
		"invalid_name not_found", "name:str, invite_id:str, token:str, ttl:str, ttl_label:str, created:int, expires:int", invitePerson)
	define(r, "invites.lookup", ModeRead, "Look up a public invite link's metadata and state without consuming it.",
		"not_found", "invite_id:str, client:str, person:str, state:str, created:int, expires:int", lookupInvite)
	define(r, "invites.open", ModeWrite, "Redeem an active one-time invite link, marking it used.",
		"not_found", "invite_id:str, client:str, person:str, password:str, state:str, granted:bool, granted_at:int", openInvite)
	define(r, "invites.get_config", ModeRead, "Fetch a client's WireGuard config for a granted invite session.",
		"not_found forbidden helper_failed", "invite_id:str, client:str, config:str", inviteConfig)
}

func newInvite(op OpContext, name, person, ttl string) (*invites.Record, string, error) {
	by := op.actor()
	if by == "-" {
		by = "internal"
	}
	rec, token, err := op.Invites.Create(name, person, ttl, by)
	if err == nil {
		op.logFor("invite_create", cmp.Or(name, person), "", field{Key: "invite", Value: rec.ID}, field{Key: "ttl", Value: ttl})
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
	return madeInvite(op, in.Name, in.Name, "", in.TTL)
}

func invitePerson(_ context.Context, op OpContext, in createInviteInput) (any, error) {
	name := people.Name(in.Name)
	if p, err := op.People.Find(name); err != nil {
		return nil, personFailed(err)
	} else if p.Off {
		return nil, fail("invalid_name", name+" is switched off. Switch them on first.", 400)
	}
	return madeInvite(op, name, "", name, in.TTL)
}

func madeInvite(op OpContext, name, client, person, ttl string) (any, error) {
	if invites.TTLs[ttl].Secs == 0 {
		ttl = invites.DefaultTTL
	}
	rec, token, err := newInvite(op, client, person, ttl)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"name": name, "invite_id": rec.ID, "token": token, "ttl": ttl, "ttl_label": invites.TTLs[ttl].Label,
		"created": rec.Created, "expires": rec.Expires,
	}, nil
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
		"invite_id": rec.ID, "client": rec.Client, "person": rec.Person, "state": rec.State(), "created": rec.Created, "expires": rec.Expires,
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
	out := map[string]any{"invite_id": rec.ID, "client": rec.Client, "person": rec.Person, "password": "", "state": rec.State(), "granted": false, "granted_at": 0}
	if out["state"] != "active" {
		return out, nil
	}
	if rec.Person != "" {
		if p, err := op.People.Find(rec.Person); err != nil || p.Off {
			out["state"] = "revoked"
			return out, nil //nolint:nilerr // they are gone, and so is what the link was for
		}
	}
	opened, err := op.Invites.Open(in.Token, op.CallerIP, in.UserAgent)
	if err != nil {
		return nil, err
	}
	out["state"] = "used"
	if opened {
		if rec.Person != "" {
			if out["password"], err = op.People.NewPassword(rec.Person); err != nil {
				return nil, personFailed(err)
			}
		}
		op.logFor("invite_open", cmp.Or(rec.Client, rec.Person), "", field{Key: "invite", Value: rec.ID})
		out["granted"], out["granted_at"] = true, op.now()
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
	if age := op.now() - in.GrantedAt; age < 0 || age > invites.GrantSecs || rec.State() != "used" || rec.Client == "" {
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

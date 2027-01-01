package core

import (
	"cmp"
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/mrzta/opsdesk/internal/invites"
	"github.com/mrzta/opsdesk/internal/people"
	"github.com/mrzta/opsdesk/internal/proxy"
)

// RegisterInvites registers the one-time links that let a device fetch its own profile, or a person a login for the apps. The password of
// a person is only made when the link is opened: until then there is none that somebody could read.
func RegisterInvites(r *Registry) {
	define(r, "invites.create", ModeWrite, "Create a one-time invite link for an existing VPN client.",
		"invalid_name not_found own_key helper_failed confirm_needed",
		"name:str, invite_id:str, token:str, ttl:str, ttl_label:str, created:int, expires:int", createInvite)
	define(r, "people.invite", ModeWrite, "Create a one-time link that gives a person a new password for the apps. Their old one works until it is opened.",
		"invalid_name not_found", "name:str, invite_id:str, token:str, ttl:str, ttl_label:str, created:int, expires:int", invitePerson)
	define(r, "invites.link", ModeWrite, "The whole link of a token, and the same as a QR code. address is where whoever gets it opens this server's page.",
		"invalid_input not_found", "link:str, svg:str", inviteLink)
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

// createInvite makes a link that opens the device's profile with its key, so it asks for the same as showConfig.
func createInvite(ctx context.Context, op OpContext, in createInviteInput) (any, error) {
	if _, err := known(ctx, op, in.Name); err != nil {
		return nil, err
	}
	if err := op.needConfirmed(); err != nil {
		return nil, err
	}
	if conf, err := op.helperText(ctx, "conf", in.Name); err == nil && !strings.Contains(conf, "PrivateKey") { // the link would open nothing
		return nil, fail("own_key", ownKey, 409)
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

// AppsPage is where people get the apps.
const AppsPage = "https://github.com/mrzta/opsdesk-vpn/releases/latest"

// LinkOf is the link of a token, to open, to paste and to scan. What stands after # is sent to no server: it tells the app which certificate is this
// server's own, so that nobody has to compare it (Invitation.kt).
func (o OpContext) LinkOf(address, token string) (string, error) {
	at, err := url.Parse(strings.TrimRight(strings.TrimSpace(address), "/"))
	if err != nil || at.Scheme != "https" || at.Host == "" || at.User != nil || at.Path != "" || at.RawQuery != "" || at.Fragment != "" || strings.ContainsAny(at.Host, " \r\n\t") {
		return "", errors.New("The address of the page is like https://203.0.113.5:8090.")
	}
	link := at.String() + "/i/" + token
	if cert := o.CertHash(); cert != "" && !o.trustedAt(at.String()) { // there another certificate answers, which browsers trust
		link += "#cert=" + cert
	}
	return link, nil
}

// PageAt is where this server's page is, for a link: where the visitor asked, when that is an address of this server, or else the one that it is known by.
// A request can name any host, so what it says goes into no link unchecked. It is "" when the server knows no address of its own.
func (o OpContext) PageAt(ctx context.Context, asked string) string {
	host, port, err := net.SplitHostPort(asked)
	if _, bad := strconv.ParseUint(port, 10, 16); err != nil || bad != nil {
		host, port = strings.Trim(asked, "[]"), "443" // it stands in no address
	}
	info, _ := o.helperJSON(ctx, "info")
	public := proxy.StripPort(str(info["full_endpoint"]))
	own := slices.Concat([]string{public, proxy.StripPort(str(info["split_endpoint"])), o.Config.Domain, hostOf(o.Config.CanonicalURL), hostOf(o.vpnBase(ctx))},
		strings.Fields(os.Getenv("OPSDESK_VPN_ADDRESSES")), o.Config.BindAddresses, machineAddresses())
	if !slices.ContainsFunc(own, func(a string) bool { return sameHost(a, host) }) {
		if at := o.PublicURL(); at != "" || public == "" {
			return at
		}
		if host = public; port == "443" {
			port = strconv.Itoa(o.Config.AppPort)
		}
	}
	return "https://" + strings.TrimSuffix(net.JoinHostPort(strings.ToLower(host), port), ":443")
}

func hostOf(address string) string {
	if u, err := url.Parse(address); err == nil {
		return u.Hostname()
	}
	return ""
}

func sameHost(a, b string) bool {
	x, err1 := netip.ParseAddr(a)
	y, err2 := netip.ParseAddr(b)
	return a != "" && strings.EqualFold(a, b) || err1 == nil && err2 == nil && x.Unmap() == y.Unmap()
}

// machineAddresses are those of the network cards here: the page answers at them too.
func machineAddresses() (all []string) {
	cards, _ := net.InterfaceAddrs()
	for _, c := range cards {
		if n, ok := c.(*net.IPNet); ok && !n.IP.IsLoopback() {
			all = append(all, n.IP.String())
		}
	}
	return all
}

// activeInvite is the link of a token that still works.
func activeInvite(op OpContext, token string) (*invites.Record, error) {
	rec, err := inviteOf(op, token)
	if err == nil && rec.State() != "active" {
		return nil, fail("not_found", "This link does not work any more. Make a new one.", 404)
	}
	return rec, err
}

type linkInput struct {
	Token   string `json:"token"`
	Address string `json:"address"`
}

func inviteLink(_ context.Context, op OpContext, in linkInput) (any, error) {
	if _, err := activeInvite(op, in.Token); err != nil {
		return nil, err
	}
	link, err := op.LinkOf(in.Address, in.Token)
	if err != nil {
		return nil, fail("invalid_input", err.Error(), 400)
	}
	return map[string]any{"link": link, "svg": string(QRCode(link))}, nil
}

// Join uses a link up for the phone or PC that an app runs on, and is the settings of its device. It needs nothing else, and the password of a person stays
// as it is: that is new only when the link is opened in a browser.
//
// key is the public half of the key that the app made. Then the private one never was here, or is deleted now. An app from before that has none.
func Join(ctx context.Context, op OpContext, token, wanted, machine, key, agent string) (map[string]any, error) {
	if key != "" && !ownKeyRe.MatchString(key) {
		return nil, errBadKey
	}
	rec, err := inviteOf(op, token)
	if err != nil {
		return nil, err
	}
	ended := func(state string) error {
		why := map[string]string{"used": "already been used", "expired": "expired"}[state]
		return fail("ended", "This invitation has "+cmp.Or(why, "been revoked")+". Ask for a new one.", 410)
	}
	if state := rec.State(); state != "active" {
		return nil, ended(state)
	}
	var p people.Person
	if rec.Person != "" {
		if p, err = op.People.Find(rec.Person); err != nil || p.Off {
			return nil, ended("revoked") // they are gone, and so is what the link was for
		}
	}
	if opened, err := op.Invites.Open(token, op.CallerIP, agent); err != nil {
		return nil, err
	} else if !opened {
		return nil, ended("used")
	}
	var out map[string]any
	if rec.Person != "" {
		out, err = PersonDevice(ctx, op, &p, wanted, machine, key)
	} else {
		if out, err = op.inviteDevice(ctx, rec); err == nil && key != "" {
			out["config"], err = op.nextKey(ctx, rec.Client, key)
		}
	}
	if err != nil { // the link is not used up for nothing
		return nil, errors.Join(err, op.Invites.GiveBack(rec.ID))
	}
	op.logFor("invite_open", cmp.Or(rec.Client, rec.Person), "", field{Key: "invite", Value: rec.ID})
	out["person"] = rec.Person
	return out, nil
}

// inviteDevice is the settings of the device that a link is for.
func (o OpContext) inviteDevice(ctx context.Context, rec *invites.Record) (map[string]any, error) {
	conf, err := o.helperText(ctx, "conf", rec.Client)
	if err != nil {
		return nil, err
	}
	if !strings.Contains(conf, "PrivateKey") { // the device made its own key: there is nothing to hand out
		return nil, fail("forbidden", "This invite no longer works.", 403)
	}
	return map[string]any{"device": rec.Client, "config": conf}, nil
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
			if out["password"], err = op.People.NewPassword(rec.Person); err != nil { // the link is not used up for nothing
				return nil, errors.Join(personFailed(err), op.Invites.GiveBack(rec.ID))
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
	found, err := op.inviteDevice(ctx, rec)
	if err != nil {
		return nil, err
	}
	if in.LogAs != "" {
		op.logFor(in.LogAs, rec.Client, "", field{Key: "invite", Value: rec.ID})
	}
	return map[string]any{"invite_id": rec.ID, "client": rec.Client, "config": found["config"]}, nil
}

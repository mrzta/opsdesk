package core

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/mrzta/opsdesk/internal/mail"
	"github.com/mrzta/opsdesk/internal/people"
)

// People sign in to the apps with a name and a password that the server made up. That gives their phone or PC a device of its
// own and nothing else: the pages of the admin know nothing of them.

// RegisterPeople registers what the admin does with them.
func RegisterPeople(r *Registry) {
	refused := "invalid_name not_found"
	define(r, "people.list", ModeRead, "List the people who may connect with the apps, with their devices.", "", "people:list[dict[str, Any]]", listPeople)
	define(r, "people.add", ModeWrite, "Let somebody connect with the apps. The password is made here and shown once.",
		refused+" invalid_mail", "name:str, password:str", addPerson)
	define(r, "people.password", ModeWrite, "Make a new password for somebody. Their connected devices stay.", refused, "name:str, password:str", personPassword)
	define(r, "people.switch", ModeWrite, "Switch somebody and all their devices off, or on again.", refused+" helper_failed", "name:str, on:bool, warnings:list[str]", switchPerson)
	define(r, "people.remove", ModeWrite, "Remove somebody and all their devices.", refused+" helper_failed", "name:str, warnings:list[str]", removePerson)
}

func personFailed(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, people.ErrNobody):
		return fail("not_found", err.Error(), 404)
	case errors.Is(err, people.ErrName), errors.Is(err, people.ErrTaken), errors.Is(err, people.ErrFull):
		return fail("invalid_name", err.Error(), 400)
	}
	return err
}

type noInput struct{}

// devicesOf are the devices of somebody, with what is kept about each. That goes with a device: another one that is called the
// same later is nobody's.
func (o OpContext) devicesOf(ctx context.Context, name string) (map[string]map[string]any, error) {
	snap, err := o.Snapshot(ctx)
	if err != nil {
		return nil, helperFailed(err)
	}
	known, _ := o.Meta.Devices(ctx, snap, false)
	maps.DeleteFunc(known, func(_ string, e map[string]any) bool { return str(e["person"]) != name })
	return known, nil
}

func listPeople(ctx context.Context, op OpContext, _ noInput) (any, error) {
	all, err := op.People.List()
	if err != nil {
		return nil, err
	}
	devices, err := clientRows(ctx, op, false, op.nowSecs())
	if err != nil {
		return nil, err
	}
	known, links, out := op.Meta.Load(), op.Invites.Last(), []map[string]any{}
	for _, p := range all {
		theirs := []map[string]any{}
		for _, d := range devices {
			if str(known[str(d["name"])]["person"]) == p.Name {
				theirs = append(theirs, map[string]any{"name": d["name"], "display": d["display"], "state": d["state"], "state_text": d["state_text"]})
			}
		}
		rule, link := asMap(cmp.Or(p.Reach, &people.Reach{})), map[string]any(nil)
		if l, ok := links[p.Name]; ok { // where a link was used tells the owner that somebody else had it
			link = map[string]any{"state": l.State(), "expires": l.Expires, "used": l.UsedAt, "used_from": l.UsedIP}
		}
		out = append(out, map[string]any{
			"name": p.Name, "email": op.People.Email(p), "on": !p.Off, "created": p.Created, "seen": p.Seen, "devices": theirs, "reach": rule, "invite": link,
		})
	}
	return map[string]any{"people": out}, nil
}

type personInput struct {
	Name  string `json:"name"`
	Email string `json:"email" def:""`
}

func addPerson(_ context.Context, op OpContext, in personInput) (any, error) {
	email := ""
	if strings.TrimSpace(in.Email) != "" {
		var err error
		if email, err = mail.Address(in.Email); err != nil {
			return nil, badMail(err.Error())
		}
	}
	password, err := op.People.Add(in.Name)
	if err != nil {
		return nil, personFailed(err)
	}
	if err := op.mailsTo(in.Name, email); err != nil { // nobody would ever see the password
		return nil, errors.Join(err, op.People.Remove(people.Name(in.Name)))
	}
	op.logFor("person_add", people.Name(in.Name), "ok")
	return map[string]any{"name": people.Name(in.Name), "password": password}, nil
}

// mailsTo remembers the mail address of a person.
func (o OpContext) mailsTo(person, email string) error {
	if email == "" {
		return nil
	}
	return o.People.SetEmail(person, email)
}

func personPassword(_ context.Context, op OpContext, in nameInput) (any, error) {
	if err := op.Invites.RevokePerson(people.Name(in.Name)); err != nil { // first: it would replace this password again
		return nil, err
	}
	password, err := op.People.NewPassword(in.Name)
	if err != nil {
		return nil, personFailed(err)
	}
	op.logFor("person_password", people.Name(in.Name), "ok")
	return map[string]any{"name": people.Name(in.Name), "password": password}, nil
}

type switchInput struct {
	Name string `json:"name"`
	On   bool   `json:"on"`
}

// switchPerson keeps to this order: whoever is switched off can not sign in any more before the first device ends. Switched on
// again are the devices that ended with it, and not one that was off already.
func switchPerson(ctx context.Context, op OpContext, in switchInput) (any, error) {
	name := people.Name(in.Name)
	err := op.People.Change(name, func(p *people.Person) error { p.Off = !in.On; return nil })
	if err == nil && !in.On {
		err = op.Invites.RevokePerson(name)
	}
	if err != nil {
		return nil, personFailed(err)
	}
	warnings, err := op.eachDevice(ctx, name, func(device string, e map[string]any) error {
		c, err := op.findClient(ctx, device)
		if err != nil {
			return err
		}
		switch on := truthy(c["enabled"]); {
		case in.On && !on && truthy(e["off_with_person"]):
			_, err = enableClient(ctx, op, enableInput{Name: device, Expiry: "never"})
		case !in.On && on:
			_, err = disableClient(ctx, op, nameInput{Name: device})
		default:
			return nil
		}
		if err != nil {
			return err
		}
		return op.Meta.Set(device, func(e map[string]any) { e["off_with_person"] = !in.On })
	})
	op.logFor("person_switch", name, onOff(in.On))
	return map[string]any{"name": name, "on": in.On, "warnings": warnings}, err
}

func removePerson(ctx context.Context, op OpContext, in nameInput) (any, error) {
	name := people.Name(in.Name)
	err := op.People.Change(name, func(p *people.Person) error { p.Off = true; return nil })
	if err == nil {
		err = op.Invites.RevokePerson(name)
	}
	if err != nil {
		return nil, personFailed(err)
	}
	warnings, err := op.eachDevice(ctx, name, func(device string, _ map[string]any) error {
		_, err := removeClient(ctx, op, removeInput{Name: device, Confirm: device})
		return err
	})
	if err == nil && len(warnings) == 0 { // else they stay in the list, switched off, to try again
		if err = op.People.Remove(name); err == nil {
			op.followNames(ctx) // a later one with this name is somebody else, in every rule
		}
	}
	if err != nil {
		return nil, personFailed(err)
	}
	op.logFor("person_remove", name, "ok")
	return map[string]any{"name": name, "warnings": warnings}, nil
}

// eachDevice does something with every device of somebody, and says for which it did not work.
func (o OpContext) eachDevice(ctx context.Context, person string, do func(device string, e map[string]any) error) ([]string, error) {
	devices, err := o.devicesOf(ctx, person)
	warnings := []string{}
	for _, name := range slices.Sorted(maps.Keys(devices)) {
		if err := do(name, devices[name]); err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %s", name, err))
		}
	}
	return warnings, err
}

var notInName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

const devicesEach = 10

// PersonDevice gives somebody who has just signed in the settings of a device for the phone or PC they sit at. It is called
// wanted there, and machine is always the same for it: so the same phone or PC gets the device back that it had.
func PersonDevice(ctx context.Context, op OpContext, p *people.Person, wanted, machine, key string) (map[string]any, error) {
	if key != "" && !ownKeyRe.MatchString(key) {
		return nil, errBadKey
	}
	op.CallerUser = p.Name
	theirs, err := op.devicesOf(ctx, p.Name)
	if err != nil {
		return nil, err
	}
	for name, e := range theirs {
		if machine == "" || str(e["machine"]) != machine {
			continue
		}
		if c, err := op.findClient(ctx, name); err != nil || !truthy(c["enabled"]) {
			return nil, cmp.Or(helperFailed(err), fail("forbidden", "This device is switched off on the server. Ask whoever runs it.", 403))
		}
		if key != "" {
			conf, err := op.nextKey(ctx, name, key)
			if err != nil {
				return nil, err
			}
			op.seen(p.Name)
			return map[string]any{"device": name, "config": conf}, nil
		}
		return op.personIn(ctx, p, name)
	}
	if len(theirs) >= devicesEach {
		return nil, fail("limit_reached", fmt.Sprintf("You have %d devices already. Ask whoever runs the server to remove one.", len(theirs)), 409)
	}
	snap, err := op.Snapshot(ctx)
	if err != nil {
		return nil, helperFailed(err)
	}
	taken := map[string]bool{}
	for _, c := range rows(snap["clients"]) {
		taken[strings.ToLower(str(c["name"]))] = true
	}
	wanted = cleanText(wanted)
	base := strings.Trim(notInName.ReplaceAllString(wanted, "-"), "-._")
	if base = strings.TrimRight(base[:min(len(base), 15)], "-._"); !validName(base) {
		base = "device"
	}
	name := base
	for i := 2; taken[strings.ToLower(name)]; i++ {
		end := fmt.Sprintf("-%d", i)
		name = strings.TrimRight(base[:min(len(base), 15-len(end))], "-._") + end
	}
	note := map[string]any{"person": p.Name, "machine": machine, "display_name": cmp.Or(wanted, name) + " (" + p.Name + ")"}
	if _, err := addDevice(ctx, op, addInput{Name: name, Profile: "full", Expiry: "never"}, key, note); err != nil {
		return nil, err
	}
	undo := func(err error) error { // also when whoever asked is gone
		if _, failed := removeClient(context.WithoutCancel(ctx), op, removeInput{Name: name, Confirm: name}); failed != nil {
			log.Printf("the device %s stays, although it was not handed out: %v", name, failed)
		}
		return err
	}
	// Whoever was switched off just now lost the devices that were known to be theirs, and this one was not yet.
	if now, err := op.People.Find(p.Name); err != nil || now.Off {
		return nil, undo(fail("forbidden", "You are switched off on the server. Ask whoever runs it.", 403))
	}
	op.shareAgain(ctx, p.Name)
	if err := op.tellNames(ctx, newNames{}); err != nil {
		if log.Printf("the names of the devices did not follow: %v", err); p.Reach != nil { // it would reach more than it may
			return nil, undo(helperFailed(err))
		}
	}
	if key == "" {
		out, err := op.personIn(ctx, p, name)
		if err != nil {
			return nil, undo(err)
		}
		return out, nil
	}
	conf, err := op.helperText(ctx, "conf", name)
	if err != nil {
		return nil, undo(helperFailed(err))
	}
	op.logFor("person_device", name, "")
	op.seen(p.Name)
	return map[string]any{"device": name, "config": conf}, nil
}

func (o OpContext) seen(person string) {
	_ = o.People.Change(person, func(q *people.Person) error { q.Seen = time.Now().Unix(); return nil })
}

func (o OpContext) personIn(ctx context.Context, p *people.Person, name string) (map[string]any, error) {
	found, err := getConfig(ctx, o, configInput{Name: name, LogAs: "person_device"})
	no, ok := errors.AsType[*OpError](err)
	if ok && no.Code == "own_key" { // it was a newer app that made it
		return nil, fail("own_key", "The app on this device is older than the one that was here before. Update the app, then sign in again.", 409)
	}
	if ok && no.Status == 404 { // for an app that would mean a server from before this
		return nil, fail("helper_failed", "The server could not do it now. Try again in a minute.", 502)
	}
	if err != nil {
		return nil, err
	}
	o.seen(p.Name)
	conf, _ := found.(map[string]any)
	return map[string]any{"device": name, "config": conf["config"]}, nil
}

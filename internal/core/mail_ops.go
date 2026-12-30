package core

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mrzta/opsdesk/internal/history"
	"github.com/mrzta/opsdesk/internal/invites"
	"github.com/mrzta/opsdesk/internal/jsonstate"
	"github.com/mrzta/opsdesk/internal/mail"
	"github.com/mrzta/opsdesk/internal/secretbox"
)

// The owner's own mail account sends news about this server to the owner, and invitations to others. What there is news about is the
// owner's choice: at first about nothing. The account counts only once a mail was really sent with it.

const (
	mailPurpose = "mail.password"
	mailAgain   = 15 * time.Minute // after a failure, and twice as long after each one more
	mailKept    = 48 * time.Hour   // news that could not be sent
	mailMost    = 20               // that wait
	exitGone    = 5 * 60           // seconds before there is news: a short break is none
	exitBack    = 2 * 60           // that it answers. Just after a start every link seems to
)

// errMail is for the log. Why is on the page: that can hold a mail address.
var errMail = errors.New("a mail could not be sent, the page says why")

// newsKinds are what there can be news about.
var newsKinds = []string{"exit", "device", "signin", "update"}

type news struct {
	Kind    string `json:"kind"`
	Subject string `json:"subject"`
	Text    string `json:"text"`
	At      int64  `json:"at"`
}

type savedMail struct {
	mail.Account                  // its password encrypted
	To           string           `json:"to"`
	On           []string         `json:"on"`
	Waiting      []news           `json:"waiting"`
	Gone         map[string]int64 `json:"gone"`    // exit nodes that the owner knows are gone, and since when they answer again
	Version      string           `json:"version"` // the newest one that the owner knows of
	Ending       int64            `json:"ending"`  // the end of the certificate that the owner knows is not renewed
	Problem      string           `json:"problem"`
}

// add lets news wait, if the owner wants to hear about it. When there is too much, a sign-in is the last to go.
func (x *savedMail) add(kind, subject, text string) bool {
	if x.Host == "" || !slices.Contains(x.On, kind) {
		return false
	}
	x.Waiting = append(x.Waiting, news{kind, subject, text, time.Now().Unix()})
	if len(x.Waiting) > mailMost {
		at := max(0, slices.IndexFunc(x.Waiting, func(w news) bool { return w.Kind != "signin" }))
		x.Waiting = slices.Delete(x.Waiting, at, at+1)
	}
	return true
}

// Mailbox keeps the account and the news that waits in mail.json.
type Mailbox struct {
	path, state string
	sending     sync.Mutex                                                                // one mail after the other
	Send        func(ctx context.Context, a mail.Account, to, subject, text string) error // a test stands in for it

	mu sync.Mutex // of the file, and of what follows. That is not in the file: on a full disk the same mail would go out every minute
	// sent is what went out but could still be in the file.
	sent  map[news]bool
	next  time.Time // no try before this time
	tries int
}

// NewMailbox keeps them in path.
func NewMailbox(path, state string) *Mailbox {
	return &Mailbox{path: path, state: state, Send: mail.Send, sent: map[news]bool{}}
}

func (m *Mailbox) load() savedMail {
	var x savedMail
	_, _ = jsonstate.ReadJSON(m.path, &x) // it logs what is wrong
	_ = m.open(&x)                        // then it has none, and is refused where it is used
	return x
}

// addresses are what says whose mail this is: in the file each is encrypted, as the password is. What went wrong can have one in it too.
func (x *savedMail) addresses() []*string { return []*string{&x.User, &x.From, &x.To, &x.Problem} }

const addressPurpose = "mail.address"

func (m *Mailbox) open(x *savedMail) (err error) {
	for _, a := range x.addresses() {
		plain, wrong := secretbox.Unseal(*a, addressPurpose, m.state)
		*a, err = plain, errors.Join(err, wrong)
	}
	return err
}

// Seal encrypts what an older version left in plain text.
func (m *Mailbox) Seal() error {
	var x savedMail
	if there, err := jsonstate.ReadJSON(m.path, &x); err != nil || !there || !slices.ContainsFunc(x.addresses(), func(a *string) bool { return *a != "" && !secretbox.IsSealed(*a) }) {
		return nil //nolint:nilerr // load says that a file is damaged
	}
	return m.change(func(*savedMail) bool { return true })
}

func (m *Mailbox) change(do func(x *savedMail) (save bool)) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var x savedMail
	if there, err := jsonstate.ReadJSON(m.path, &x); err != nil && !there { // of a damaged one there is a copy
		return err
	}
	unread := m.open(&x)
	if !do(&x) {
		return nil
	}
	if unread != nil && x.To == "" { // nothing new was typed: what can not be read now is not lost for it
		return unread
	}
	for _, a := range x.addresses() {
		var err error
		if *a, err = secretbox.Seal(*a, addressPurpose, m.state); err != nil {
			return err
		}
	}
	return jsonstate.WriteJSON(m.path, x)
}

func (m *Mailbox) unsealed(a mail.Account) (mail.Account, error) {
	var err error
	a.Password, err = secretbox.Unseal(a.Password, mailPurpose, m.state)
	return a, err
}

// letter is a mail about all of this.
func letter(server, subject string, all []news, last string) (string, string) {
	parts := []string{}
	for _, w := range all {
		parts = append(parts, time.Unix(w.At, 0).Format("2 January 15:04 MST")+"\n"+w.Text)
	}
	if last != "" {
		parts = append(parts, last)
	}
	return server + ": " + subject, strings.Join(parts, "\n\n") + "\n\n-- \nOpsDesk VPN on " + server + ". You choose what it tells you about on its page, under Settings.\n"
}

// flush sends what waits, in one mail.
func (m *Mailbox) flush(ctx context.Context, server string) error {
	m.sending.Lock()
	defer m.sending.Unlock()
	m.mu.Lock()
	x, early := m.load(), time.Now().Before(m.next)
	waiting := slices.DeleteFunc(slices.Clone(x.Waiting), func(w news) bool { return m.sent[w] })
	m.mu.Unlock()
	if x.Host == "" || len(waiting) == 0 || early {
		return nil
	}
	subject := waiting[0].Subject
	if n := len(waiting); n > 1 {
		subject = fmt.Sprintf("%d things happened", n)
	}
	a, err := m.unsealed(x.Account)
	if err == nil {
		subject, text := letter(server, subject, waiting, "")
		err = m.Send(ctx, a, x.To, subject, text)
	}
	saved := m.change(func(y *savedMail) bool {
		same := y.Account == x.Account && y.To == x.To // it can be another one by now, or none
		if err != nil {
			if !same {
				return false
			}
			m.next, m.tries = time.Now().Add(mailAgain<<min(m.tries, 6)), m.tries+1
			y.Problem = err.Error()
			y.Waiting = slices.DeleteFunc(y.Waiting, func(w news) bool { return time.Since(time.Unix(w.At, 0)) > mailKept })
			return true
		}
		for _, w := range waiting {
			m.sent[w] = true
		}
		y.Waiting = slices.DeleteFunc(y.Waiting, func(w news) bool { return m.sent[w] })
		if same {
			m.next, m.tries, y.Problem = time.Time{}, 0, ""
		}
		return y.Host != ""
	})
	if err != nil {
		return errMail
	}
	if saved == nil {
		m.mu.Lock()
		clear(m.sent)
		m.mu.Unlock()
	}
	return saved
}

// farewell is the last mail to an address that gets none any more: whoever took it away can be an intruder.
func (m *Mailbox) farewell(ctx context.Context, server string, was savedMail, what string) {
	a, err := m.unsealed(was.Account)
	if err != nil || was.Host == "" {
		return
	}
	subject, text := letter(server, "No more mail to this address", was.Waiting, what+" Was that not you? Sign in to the page and change your password, under Settings.")
	go func() {
		if m.Send(context.WithoutCancel(ctx), a, was.To, subject, text) != nil {
			log.Print("mail: the last mail to an address could not be sent")
		}
	}()
}

// mailNews is the part of every minute: what is new goes into the queue, and the queue goes out.
func (o OpContext) mailNews(ctx context.Context, events []history.Event, expired []string) error {
	m := o.Mail
	x := m.load()
	if x.Host == "" {
		return nil
	}
	var gone error
	var nodes []map[string]any
	if slices.Contains(x.On, "exit") {
		var st map[string]any
		st, gone = o.helperJSON(ctx, "links-status")
		nodes = rows(st["nodes"])
	}
	called := func(device string) string {
		e := o.Meta.Load()[device]
		name := cmp.Or(str(e["display_name"]), device)
		if person := str(e["person"]); person != "" && !strings.Contains(name, person) {
			name += " of " + person
		}
		return name
	}
	err := m.change(func(x *savedMail) (fresh bool) {
		for _, e := range events {
			if device, _ := e.Client.(string); e.Type == "client_added" && device != "" {
				fresh = x.add("device", "New device: "+called(device), called(device)+" was added and can use the VPN now. Do you not know it? Remove it on the page.") || fresh
			}
		}
		for _, device := range expired {
			fresh = x.add("device", called(device)+" was switched off", "The time that you gave "+called(device)+" is up, so it can not connect any more.") || fresh
		}
		if nodes != nil && x.exits(nodes, o.now()) {
			fresh = true
		}
		last := o.Updates.Load().Last
		newer, _ := last["newer"].([]any)
		if version := str(jsonstate.Map(last["latest"])["version"]); len(newer) > 0 && version != "" && version != x.Version {
			if x.add("update", "Version "+version+" is out", "OpsDesk VPN "+version+" is out, and this server has "+o.Config.Version+". To update, sign in to the server and run the line "+
				"again that installed it. What is new: https://github.com/mrzta/opsdesk-vpn/blob/main/CHANGELOG.md") {
				x.Version, fresh = version, true
			}
		}
		if end := o.Domain.Ending(); end > 0 && end != x.Ending {
			name := o.Domain.State()
			if x.add("update", "The certificate of "+name.Name+" ends soon", "The certificate for "+name.Name+" can not be renewed, and ends on "+time.Unix(end, 0).UTC().Format("2 January 2006")+
				". Browsers then no longer open this server's page by that name, and new invitations do not work. The VPN goes on.\n\n"+name.Problem) {
				x.Ending, fresh = end, true
			}
		}
		return fresh
	})
	return errors.Join(gone, err, m.flush(ctx, o.Config.ServerName)) // what failed does not hold the rest back
}

// exits adds news about exit nodes, and is whether something changed.
func (x *savedMail) exits(nodes []map[string]any, now int64) bool {
	after := map[string]int64{}
	for _, n := range nodes {
		name, lost := str(n["name"]), asInt64(n["lost"])
		back, known := x.Gone[name]
		switch {
		case !truthy(n["exit"]) || !known && lost < exitGone:
		case !known:
			after[name] = 0
			x.add("exit", "Exit node "+name+" is gone", fmt.Sprintf("Exit node %s has not answered for %d minutes. A device that uses it has no internet meanwhile, "+
				"unless you allowed it to use this server instead. In the app it can choose another exit node.", name, lost/60))
		case !truthy(n["alive"]) || lost > 0:
			after[name] = 0
		case back == 0:
			after[name] = now
		case now-back < exitBack:
			after[name] = back
		default:
			x.add("exit", "Exit node "+name+" is back", "Exit node "+name+" answers again.")
		}
	}
	changed := !maps.Equal(after, x.Gone)
	x.Gone = after
	return changed
}

// SignedIn is news about somebody at the page of the admin. It goes out at once: an intruder could take the account away.
func SignedIn(op OpContext, agent string) {
	op.atOnce("signin", "Somebody signed in", fmt.Sprintf("Somebody signed in to the admin page, from the address %s, with %s. Was that not you? Change your password on the page, "+
		"under Settings: that signs everybody else out.", op.CallerIP, describeAgent(agent)))
}

// Guessed is news about somebody who tries passwords, from one address or from many.
func Guessed(op OpContext, wrong int) {
	op.atOnce("signin", "Somebody guesses your password", fmt.Sprintf("Within a day there were %d wrong passwords at the admin page, the last one from the address %s. Nobody got in with those. "+
		"Was that not you? A long password that you use nowhere else is safe. To close the page for the internet, switch on \"Only from inside the VPN\" under Settings, Web interface.", wrong, op.CallerIP))
}

// Knows is news about somebody who has the password already, and stands before the second factor.
func Knows(op OpContext, wrong int) {
	op.atOnce("signin", "Somebody knows your password", fmt.Sprintf("Within a day somebody typed the right password at the admin page and then %d wrong two-factor codes, the last one from the address %s. "+
		"Nobody got in with those. Was that not you? Change your password now, on the page under Settings.", wrong, op.CallerIP))
}

func (op OpContext) atOnce(kind, subject, text string) {
	told := false
	err := op.Mail.change(func(x *savedMail) bool {
		told = x.add(kind, subject, text)
		return told
	})
	if err != nil {
		log.Printf("mail: %v", err)
	} else if told {
		go func() {
			if err := op.Mail.flush(context.Background(), op.Config.ServerName); err != nil { // it goes out later
				log.Printf("mail: %v", err)
			}
		}()
	}
}

// RegisterMail registers the mail account of the owner, what there is news about, and sending an invitation.
func RegisterMail(r *Registry) {
	define(r, "mail.view", ModeRead, "The mail account that sends news and invitations, without its password.", "",
		"host:str, port:int, user:str, has_password:bool, from:str, to:str, on:list[str], waiting:int, problem:str", viewMail)
	define(r, "mail.save", ModeWrite, "Send a test mail with this account, and keep the account when that worked.", "invalid_mail mail_failed", "to:str", saveMail)
	define(r, "mail.choose", ModeWrite, "Choose what there is news about: exit, device, signin, update.", "invalid_mail not_found", "on:list[str]", chooseNews)
	define(r, "mail.remove", ModeWrite, "Forget the mail account and what waits to be sent.", "", "removed:bool", removeMail)
	define(r, "mail.invite", ModeWrite, "Send the link of an invite to somebody.", "invalid_mail not_found mail_failed", "to:str", mailInvite)
}

func viewMail(_ context.Context, op OpContext, _ noInput) (any, error) {
	x := op.Mail.load()
	return map[string]any{
		"host": x.Host, "port": x.Port, "user": x.User, "has_password": x.Password != "", "from": x.From, "to": x.To,
		"on": append([]string{}, x.On...), "waiting": len(x.Waiting), "problem": x.Problem,
	}, nil
}

type saveMailInput struct {
	Host     string `json:"host"`
	Port     int    `json:"port" def:"587"`
	User     string `json:"user" def:""`
	Password string `json:"password" def:"" secret:"1"`
	From     string `json:"from"`
	To       string `json:"to"`
}

func badMail(text string) error {
	return &OpError{Code: "invalid_mail", Message: text, Status: 400, private: true}
}

func mailFailed(err error) error {
	return &OpError{Code: "mail_failed", Message: err.Error(), Status: 502, private: true}
}

func saveMail(ctx context.Context, op OpContext, in saveMailInput) (any, error) {
	was := op.Mail.load()
	a := mail.Account{Host: strings.ToLower(strings.TrimSpace(in.Host)), Port: in.Port, User: strings.TrimSpace(in.User), Password: in.Password}
	if a.Host == "" || len(a.Host) > 253 || strings.ContainsAny(a.Host, " /@:\r\n\t") {
		return nil, badMail("The mail server is a name like smtp.example.com, without https:// or a port.")
	}
	if a.Port < 1 || a.Port > 65535 {
		return nil, badMail("The port is a number, mostly 587 or 465.")
	}
	var err error
	if a.From, err = mail.Address(in.From); err != nil {
		return nil, badMail(err.Error())
	}
	to, err := mail.Address(in.To)
	if err != nil {
		return nil, badMail(err.Error())
	}
	if a.User != "" && a.Password == "" {
		// The saved one goes only where it was typed for: else whoever is at this page could have it sent to a server of their own.
		if was.Password == "" || was.Host != a.Host || was.Port != a.Port || was.User != a.User {
			return nil, badMail("Type the password too. The saved one only goes to the mail server that it was typed for.")
		}
		if a, err = op.Mail.unsealed(mail.Account{Host: a.Host, Port: a.Port, User: a.User, Password: was.Password, From: a.From}); err != nil {
			return nil, badMail("The saved password can not be read any more. Type it again.")
		}
	}
	name := op.Config.ServerName
	if err := op.Mail.Send(ctx, a, to, name+" can send you mail", "This is the test mail of your VPN server "+name+". You choose what it tells you about on its page, under Settings.\n"); err != nil {
		op.logFor("mail_save", "", "error")
		return nil, mailFailed(err)
	}
	if a.Password, err = secretbox.Seal(a.Password, mailPurpose, op.Mail.state); err != nil {
		return nil, err
	}
	err = op.Mail.change(func(x *savedMail) bool {
		x.Account, x.To, x.Problem = a, to, ""
		op.Mail.next, op.Mail.tries = time.Time{}, 0
		return true
	})
	if err != nil {
		return nil, err
	}
	if was.To != to {
		op.Mail.farewell(ctx, name, was, "The mail of this server goes to another address from now on.")
	}
	op.logFor("mail_save", "", "ok")
	return map[string]any{"to": to}, nil
}

type chooseNewsInput struct {
	On []string `json:"on"`
}

func chooseNews(ctx context.Context, op OpContext, in chooseNewsInput) (any, error) {
	was := op.Mail.load()
	if was.Host == "" {
		return nil, fail("not_found", "Set up the mail account first.", 404)
	}
	on := []string{}
	for _, kind := range newsKinds {
		if slices.Contains(in.On, kind) {
			on = append(on, kind)
		}
	}
	if len(on) != len(in.On) {
		return nil, badMail("There can be news about: " + strings.Join(newsKinds, ", ") + ".")
	}
	// What is so already is no news.
	version := str(jsonstate.Map(op.Updates.Load().Last["latest"])["version"])
	err := op.Mail.change(func(x *savedMail) bool {
		if !slices.Contains(x.On, "exit") {
			x.Gone = nil
		}
		if !slices.Contains(x.On, "update") {
			x.Version = version
		}
		x.On = on
		return x.Host != ""
	})
	if err != nil {
		return nil, err
	}
	op.logFor("mail_news", "", cmp.Or(strings.Join(on, ","), "nothing"))
	return map[string]any{"on": on}, nil
}

func removeMail(ctx context.Context, op OpContext, _ noInput) (any, error) {
	op.Mail.mu.Lock()
	defer op.Mail.mu.Unlock()
	was := op.Mail.load()
	err := os.Remove(op.Mail.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	op.Mail.farewell(ctx, op.Config.ServerName, was, "The mail account was removed from this server, so this is its last mail.")
	op.logFor("mail_remove", "", "ok")
	return map[string]any{"removed": err == nil}, nil
}

type mailInviteInput struct {
	Token   string `json:"token"`
	To      string `json:"to"`
	Address string `json:"address"` // of this server's page, as whoever gets the mail can open it
}

// invitation is the mail for a link. In a browser that can not check the server somebody on the same network can take the link away, and the warning looks the
// same as ever. So only a server with a certificate that browsers trust sends people there. The apps check the certificate that the link names.
func (o OpContext) invitation(rec *invites.Record, link string) string {
	at, _, _ := strings.Cut(link, "/i/")
	trusted := o.trustedAt(at)
	const warned = "The browser says that it does not know this server. Go on only in a network that you trust, like at home, and never on a public Wi-Fi: there it can mean that " +
		"somebody is in between, who then gets the access."
	text := "You are invited to a private VPN. This link sets it up for a device: " + rec.Client + ". Open the link on that device.\n\n" + link + "\n\n"
	switch {
	case rec.Person != "" && trusted:
		text = "You are invited to a private VPN, as " + rec.Person + ".\n\n1. Get the app for Android, Windows or Ubuntu:\n" + AppsPage + "\n\n2. Open this link on the phone or PC that you want to use:\n" + link +
			"\n\nOn an Android phone, press \"Connect this Android phone\" there, and it is done. On a PC the page says what to do.\n\n"
	case rec.Person != "":
		text = "You are invited to a private VPN, as " + rec.Person + ".\n\n1. Get the app for Android, Windows or Ubuntu:\n" + AppsPage + "\n\n2. Copy this whole link:\n" + link +
			"\n\n3. Paste it into the app, where it asks for the server. On an Android phone, press \"Enter it by hand\" first. Then you are connected: the app makes sure that it is the right " +
			"server, so you do not need a browser.\n\n"
	case !trusted:
		text += warned + "\n\n"
	}
	return text + "The link works once, until " + time.Unix(rec.Expires, 0).UTC().Format("2 January 2006, 15:04 MST") + ". Do not pass it on: whoever uses it first gets the access.\n\n" +
		"Not sure that this mail is real? Ask the person who invited you before you use it.\n"
}

func mailInvite(ctx context.Context, op OpContext, in mailInviteInput) (any, error) {
	x := op.Mail.load()
	if x.Host == "" {
		return nil, fail("not_found", "Set up the mail account first, under Settings.", 404)
	}
	link, err := op.LinkOf(in.Address, in.Token)
	if err != nil {
		return nil, badMail(err.Error())
	}
	to, err := mail.Address(in.To)
	if err != nil {
		return nil, badMail(err.Error())
	}
	rec, err := activeInvite(op, in.Token)
	if err != nil {
		return nil, err
	}
	text := op.invitation(rec, link)
	a, err := op.Mail.unsealed(x.Account)
	if err == nil {
		err = op.Mail.Send(ctx, a, to, "Your invitation to the VPN", text)
	}
	if err != nil {
		op.logFor("invite_mail", cmp.Or(rec.Client, rec.Person), "error")
		return nil, mailFailed(err)
	}
	if rec.Person != "" {
		if err := op.mailsTo(rec.Person, to); err != nil {
			log.Printf("the mail address of %s was not kept: %v", rec.Person, err)
		}
	}
	op.logFor("invite_mail", cmp.Or(rec.Client, rec.Person), "ok", field{Key: "invite", Value: rec.ID}) // not to whom
	return map[string]any{"to": to}, nil
}

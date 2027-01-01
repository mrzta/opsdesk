//go:build linux

package main

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"codeberg.org/puregotk/puregotk/v4/adw"
	"codeberg.org/puregotk/puregotk/v4/glib"
	"codeberg.org/puregotk/puregotk/v4/gtk"

	"wintray/internal/window"
)

const askSwitch = "ask_"

// mark is what has to change before a pressed button stops saying it is working. Bytes and times change by themselves.
func mark(v *window.View) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v.VPN.State, "\n", v.VPN.Line, "\n", v.VPN.PrimaryAction, "\n", v.VPN.SecondaryAction, "\n", v.Leaks.Checking, v.Leaks.Checked, v.Leaks.At, v.Notices)
}

func (s *shell) show(v *window.View) {
	first := s.view == nil
	s.view = v
	if first || s.busy == "" || mark(v) != s.before {
		s.done()
	}
	if first {
		s.fault = ""
	}
	s.draw()
}

func (s *shell) draw() {
	fault := adw.BannerNewFromInternalPtr(s.part("fault"))
	if s.fault != "" {
		fault.SetTitle(s.fault)
	}
	fault.SetRevealed(s.fault != "")
	if s.fault != s.told && s.fault != "" && s.nav.GetVisiblePageTag() != front { // the banner is on the front page only
		t := adw.NewToast("")
		t.SetUseMarkup(false)
		t.SetTitle(s.fault)
		give(t, func() { adw.ToastOverlayNewFromInternalPtr(s.part("toasts")).AddToast(t) })
	}
	s.told = s.fault
	v := s.view
	s.enable("escape", v != nil && v.Ask != nil && v.Ask.Second != "" && !v.Ask.SecondOff)
	if v == nil {
		s.stack("pages").SetVisibleChildName("waiting")
		s.see("pages", s.fault == "")
		return
	}
	s.see("pages", true)
	s.drawBox(v.Box)
	s.drawUpdate(v)
	adw.WindowTitleNewFromInternalPtr(s.part("bar")).SetSubtitle(v.App.Version)
	page := front
	switch {
	case v.Ask != nil:
		page = "ask"
	case v.Login != nil:
		page = "login"
	}
	// A question comes before all, and the page that connects this PC before all but the settings.
	if on := s.nav.GetVisiblePageTag(); page == "ask" && on != front || page == "login" && on != front && on != "settings" {
		s.nav.PopToTag(front)
	}
	s.stack("pages").SetVisibleChildName(page)
	s.see("gear", page != "ask")
	s.drawNotices(v.Notices)
	s.see("notices", page == front && len(v.Notices) > 0)
	news := ""
	if v.App.News && page == front {
		news = v.App.Text // what the look for a new version found
	}
	s.textOrNone("news", news)
	if v.Ask != nil {
		s.drawAsk(v.Ask)
		return
	}
	s.asked = ""
	s.drawLogin(v.Login)
	s.drawVPN(v)
	s.drawExits(v.Exits)
	s.drawProtection(v.Prot, v.Leaks)
	s.drawNames(v.Names)
	s.drawLAN(v.LAN)
	s.drawSettings(v)
}

func (s *shell) drawUpdate(v *window.View) {
	a, b := v.App, s.button("update")
	text, action := "Check for Updates", "check_app_updates"
	if a.Newer != "" {
		text, action = "Install "+a.Newer, "install_app_update"
		b.AddCssClass("suggested-action")
	} else {
		b.RemoveCssClass("suggested-action")
	}
	if a.Checking {
		text = "Checking…"
	}
	s.label("update", text, action)
	b.SetSensitive(!a.Checking)
	b.SetVisible(a.Off == "" && !a.Busy && v.Ask == nil)
}

// newRow is a row whose texts are only texts: names and messages come from a server.
func newRow(title, under string) *adw.ActionRow {
	r := adw.NewActionRow()
	r.SetUseMarkup(false)
	r.SetTitle(title)
	r.SetSubtitle(under)
	return r
}

// give puts a new widget in its place. The binding keeps a reference of its own to everything it makes, and never drops it by itself.
func give(child interface{ Unref() }, put func()) {
	put()
	child.Unref()
}

func newButton(text, action, argument string) *gtk.Button {
	b := gtk.NewButtonWithLabel(text)
	b.SetValign(gtk.AlignCenterValue)
	b.SetActionName(action)
	b.SetActionTargetValue(glib.NewVariantString(argument))
	return b
}

// Lists are only made again when they change: a button keeps the focus, and nothing is read out twice.
func (s *shell) drawNotices(all []window.NoticeView) {
	if slices.Equal(all, s.noticed) {
		return
	}
	s.noticed = all
	list := s.list("notices")
	list.RemoveAll()
	for _, n := range all {
		r := newRow(n.Title, n.Text)
		icon, class := "dialog-information-symbolic", "accent"
		switch n.Kind {
		case "bad":
			icon, class = "dialog-error-symbolic", "error"
		case "warn":
			icon, class = "dialog-warning-symbolic", "warning"
		case "ok":
			icon, class = "object-select-symbolic", "success"
		}
		i := gtk.NewImageFromIconName(icon)
		i.AddCssClass(class)
		give(i, func() { r.AddPrefix(&i.Widget) })
		if n.Button != "" {
			b := newButton(n.Button, "win.send", n.Action)
			give(b, func() { r.AddSuffix(&b.Widget) })
		}
		give(r, func() { list.Append(&r.Widget) })
	}
}

// drawBox shows a short message or question of the app over the page. The app waits for the answer.
func (s *shell) drawBox(b *window.BoxView) {
	if b == nil && s.boxed == nil || b != nil && s.boxed != nil && *b == *s.boxed {
		return
	}
	old := s.dialog
	s.boxed, s.dialog = b, nil
	if old != nil {
		old.ForceClose()
	}
	if b == nil {
		return
	}
	d := adw.NewAlertDialog(b.Title, b.Text)
	d.AddResponse("no", cmp.Or(b.No, "Close"))
	d.SetCloseResponse("no")
	d.SetDefaultResponse("no")
	if b.Yes != "" {
		d.AddResponse("yes", b.Yes)
		if b.Careful {
			d.SetResponseAppearance("yes", adw.ResponseDestructiveValue)
		} else {
			d.SetResponseAppearance("yes", adw.ResponseSuggestedValue)
			d.SetDefaultResponse("yes")
		}
	}
	d.ConnectResponse(&s.answered)
	s.dialog = d
	give(d, func() { d.Present(s.widget("window")) })
}

func (s *shell) drawAsk(a *window.AskView) {
	s.text("ask_heading", a.Heading)
	s.textOrNone("ask_text", a.Text)
	s.textOrNone("ask_problem", a.Problem)
	s.textOrNone("ask_route", a.Route)
	s.textOrNone("ask_networks", a.Networks)
	s.see("ask_fields", a.Fields)
	if !slices.Equal(a.Steps, s.steps) {
		s.steps = a.Steps
		s.list("ask_steps").RemoveAll()
		for _, step := range a.Steps {
			r := newRow(step.Text, "")
			m := gtk.NewLabel(step.Mark)
			give(m, func() { r.AddPrefix(&m.Widget) })
			r.SetTooltipText(step.State)
			give(r, func() { s.list("ask_steps").Append(&r.Widget) })
		}
	}
	s.see("ask_steps", len(a.Steps) > 0)
	s.drawAskSwitches(a.Switches)
	s.put("ask_main", a.Main, "main")
	s.put("ask_second", a.Second, "second")
	s.put("ask_details", a.Details, "details")
	s.put("ask_extra", a.Extra, "extra")
	s.widget("ask_main").SetSensitive(!a.MainOff)
	s.widget("ask_second").SetSensitive(!a.SecondOff)
	if a.Careful {
		s.widget("ask_main").RemoveCssClass("suggested-action")
	} else {
		s.widget("ask_main").AddCssClass("suggested-action")
	}
	if s.asked == a.Heading {
		return
	}
	// A new question starts at its safe button, or at the first empty box.
	s.asked = a.Heading
	s.entry("ask_address").SetText(a.Address)
	s.entry("ask_code").SetText("")
	at := "ask_main"
	switch {
	case a.Fields && a.Address == "":
		at = "ask_address"
	case a.Fields:
		at = "ask_code"
	case a.Careful:
		at = "ask_second"
	}
	s.widget(at).GrabFocus()
}

func (s *shell) drawAskSwitches(all []window.AskSwitch) {
	same := slices.EqualFunc(all, s.turns, func(a, b window.AskSwitch) bool { return a.Button == b.Button && a.Text == b.Text && a.Note == b.Note })
	s.turns = all
	if !same {
		s.list("ask_switches").RemoveAll()
	}
	for _, t := range all {
		name := askSwitch + t.Button
		if s.actions[name] == nil {
			s.state(name, nil, glib.NewVariantBoolean(t.On))
		}
		s.actions[name].SetState(glib.NewVariantBoolean(t.On))
		if same {
			continue
		}
		r := adw.NewSwitchRow()
		r.SetUseMarkup(false)
		r.SetTitle(t.Text)
		r.SetSubtitle(t.Note)
		r.SetActionName("win." + name)
		give(r, func() { s.list("ask_switches").Append(&r.Widget) })
	}
	s.see("ask_switches", len(all) > 0)
}

func (s *shell) drawLogin(l *window.LoginView) {
	if l == nil {
		if s.drawn != "" { // the next one starts empty
			s.entry("server_box").SetText("")
			s.entry("name_box").SetText("")
		}
		s.drawn, s.given = "", [2]string{}
		if s.entry("password_box").GetText() != "" {
			s.entry("password_box").SetText("") // signed in: it is not kept here either
		}
		return
	}
	s.see("server_box", !l.Who)
	s.see("name_box", l.Who)
	s.see("password_box", l.Who)
	s.widget("login_fields").SetSensitive(!l.Busy)
	help := "Paste the link of your invitation. No link? Type the address of the server; whoever runs it gives you that, with your name and password."
	if l.Who {
		help = "Server: " + l.Server
	}
	s.textOrNone("login_note", l.Note)
	// What an invitation says is filled in; what a person types here stays until the app says something else.
	for i, now := range [2]string{l.Server, l.Name} {
		box := s.entry([2]string{"server_box", "name_box"}[i])
		if now != s.given[i] && (now != "" || box.GetText() == s.given[i]) {
			box.SetText(now)
		}
		s.given[i] = now
	}
	s.text("server_help", help)
	s.textOrNone("login_problem", l.Problem)
	next, back := "Next", "Cancel"
	switch {
	case l.Busy && l.Who:
		next = "Connecting…"
	case l.Busy:
		next = "Looking for the Server…"
	case l.Who:
		next = "Connect"
	}
	if l.Who {
		back = "Another Server"
	}
	s.button("login_go").SetLabel(next)
	s.enable("login", !l.Busy)
	s.label("login_back", back, "login_back")
	s.see("login_back", l.Back && !l.Busy)
	s.see("other_ways", false) // files and codes are not taken on Ubuntu yet
	now, at := "server", "server_box"
	if l.Who {
		now, at = "who", "name_box"
		if l.Name != "" {
			at = "password_box"
		}
	}
	if now != s.drawn { // a new page starts at its first field
		s.drawn = now
		s.widget(at).GrabFocus()
	}
}

func (s *shell) drawVPN(v *window.View) {
	vpn := v.VPN
	pressed := s.busy == "connect" || s.busy == "disconnect"
	title, line := vpn.Title, vpn.Line
	if pressed {
		title, line = working[s.busy], ""
	}
	s.text("title", title)
	s.textOrNone("line", line)
	power := s.widget("power")
	s.enable("power", vpn.PrimaryAction != "")
	power.SetTooltipText(cmp.Or(vpn.Primary, vpn.Title))
	s.textOrNone("power_word", vpn.Primary)
	classes := []string{"power", "circular", vpn.Tone}
	if vpn.PrimaryAction == "disconnect" {
		classes = append(classes, "on") // in the colour of its state, not in the accent: Ubuntu's orange looks like a warning
	}
	power.SetCssClasses(classes)
	turning := "icon"
	if pressed || slices.Contains([]string{"connecting", "reconnecting", "setting_up"}, vpn.State) {
		turning = "turning"
	}
	s.stack("power_stack").SetVisibleChildName(turning)
	word := vpn.Primary
	if vpn.PrimaryAction == "connect" || vpn.PrimaryAction == "disconnect" {
		word = "" // the round button is that
	}
	s.put("primary", word, vpn.PrimaryAction)
	s.put("secondary", vpn.Secondary, vpn.SecondaryAction)

	there := !slices.Contains([]string{"noserver", "not_setup", "setting_up"}, vpn.State)
	s.see("facts", there)
	s.see("more", there && (v.Names.Short != "" || v.LAN.Short != "" || vpn.State == "connected"))
	s.text("exit_now", v.Exits.Current)
	s.text("guard", v.Prot.Short)
	s.text("seen_as", vpn.Seen)
	s.text("names_now", v.Names.Short)
	s.see("names_row", v.Names.Short != "")
	s.text("lan_now", v.LAN.Short)
	s.see("lan_row", v.LAN.Short != "")
	down, up, _ := strings.Cut(vpn.Data, " / ")
	s.text("data", down+" down, "+up+" up")
	s.see("data_row", vpn.State == "connected")

	once := v.Once
	if once == nil {
		once = &window.OnceView{}
	}
	s.textOrNone("once_text", once.Text)
	s.put("once_button", once.Button, once.Action)
}

func (s *shell) drawExits(e window.ExitListView) {
	now := noExit
	for _, o := range e.Options {
		if o.Current {
			now = o.Name
		}
	}
	same := slices.EqualFunc(e.Options, s.listed, func(a, b window.ExitView) bool { return a.Name == b.Name && a.Label == b.Label && a.Meta == b.Meta })
	s.listed = e.Options
	if !same {
		list := s.list("exit_list")
		list.RemoveAll()
		for _, o := range e.Options {
			r, mark := newRow(o.Label, o.Meta), gtk.NewCheckButton()
			mark.SetValign(gtk.AlignCenterValue)
			mark.SetActionName("win.choose_exit")
			mark.SetActionTargetValue(glib.NewVariantString(o.Name))
			give(mark, func() { r.AddPrefix(&mark.Widget) })
			r.SetActivatableWidget(&mark.Widget)
			give(r, func() { list.Append(&r.Widget) })
		}
	}
	s.actions["choose_exit"].SetState(glib.NewVariantString(now))
	s.enable("choose_exit", e.CanSet)
	s.see("exit_list", len(e.Options) > 0)
	s.textOrNone("exits_why", e.Why)
	s.see("no_exits", e.CanSet && len(e.Options) < 2)
}

func (s *shell) drawSwitch(action string, on, can bool) {
	s.actions[action].SetState(glib.NewVariantBoolean(on))
	s.enable(action, can)
}

func (s *shell) drawProtection(p window.ProtView, l window.LeaksView) {
	s.drawSwitch("set_dns", p.DNSOn, p.CanChange)
	s.row("dns_switch").SetSubtitle(p.DNSNote)
	s.drawSwitch("set_kill", p.KillOn, p.CanChange)
	s.row("kill_switch").SetTitle(p.KillName)
	s.row("kill_switch").SetSubtitle(p.KillNote)
	always := p.Always
	if !p.HasService {
		always = "The VPN is not set up in this app yet."
	}
	s.textOrNone("always", always)

	checking := l.Checking || s.busy == "check_leaks"
	title, line := l.Title, strings.TrimSpace(strings.Replace(l.Line, "No leak found.", "", 1))
	if checking {
		title, line = "Checking for leaks…", "Trying addresses that belong to nobody."
	}
	s.row("leak_row").SetTitle(title)
	s.row("leak_row").SetSubtitle(line)
	for _, id := range []string{"leak_dns", "leak_ipv6", "leak_other"} {
		s.see(id, l.Checked && !checking)
	}
	s.row("leak_dns").SetSubtitle(cmp.Or(l.DNS, "Unknown"))
	ipv6 := l.IPv6
	if l.IPv6Sub != "" {
		ipv6 += ", " + l.IPv6Sub
	}
	s.row("leak_ipv6").SetSubtitle(ipv6)
	other := "Open"
	if l.DNSBlocked {
		other = "Blocked"
	}
	if l.NameRules {
		other += ". Some software has its own name rules"
	}
	s.row("leak_other").SetSubtitle(other)
	check := "Check for Leaks" // it stays pressable: a button that is switched off loses the focus, and Escape with it
	if checking {
		check = "Checking…"
	}
	s.row("leak_check").SetTitle(check)
}

func (s *shell) drawNames(n window.NamesView) {
	s.textOrNone("names_note", n.Note)
	s.see("names_list", len(n.List) > 0)
	if slices.Equal(n.List, s.named) {
		return
	}
	s.named = n.List
	list := s.list("names_list")
	list.RemoveAll()
	for _, one := range n.List {
		under := one.Address
		if one.Device != "" && one.Name != "" {
			under = one.Device + ", " + one.Address
		}
		text := cmp.Or(one.Name, one.Address)
		r, b := newRow(cmp.Or(one.Name, one.Device, one.Address), under), newButton("", "win.copy", text)
		b.SetIconName("edit-copy-symbolic")
		b.SetTooltipText("Copy " + text)
		b.AddCssClass("flat")
		give(b, func() { r.AddSuffix(&b.Widget) })
		give(r, func() { list.Append(&r.Widget) })
	}
}

func (s *shell) drawLAN(l window.LANView) {
	s.row("lan_state").SetTitle(l.Short)
	s.drawSwitch("set_share", l.On, l.CanChange)
	s.textOrNone("lan_note", l.Note)
	s.see("lan_ask", l.Ask)
}

func (s *shell) drawSettings(v *window.View) {
	set := v.Setting
	s.drawSwitch("set_startup", set.Startup, true)
	s.see("pc_group", false) // the service connects by itself when the PC starts, and new versions come with the snap
	s.drawSwitch("set_auto_update", set.AutoUpdate, true)
	s.see("direct_group", set.CanDirect)
	s.drawSwitch("set_direct", set.Direct, true)
	s.row("direct_switch").SetSubtitle(set.DirectNote)
	s.see("update_switch", set.UpdaterOff == "")
	title, under := set.Address, v.Server.Label
	if title == "" {
		title, under = "Not connected", ""
	} else if set.ServerName != "" {
		under = set.ServerName + " " + set.ServerVersion
	}
	s.row("server_row").SetTitle(title)
	s.row("server_row").SetSubtitle(under)
	s.see("web_page", set.Address != "")
	s.see("new_token", false) // signing in again does both
	s.see("check_cert", false)
	s.row("app_row").SetTitle(v.Name + " VPN " + v.App.Version)
	text := v.App.Text
	if set.UpdaterOff != "" {
		text = "No self-update: " + set.UpdaterOff
	}
	s.row("app_row").SetSubtitle(text)
	s.see("leave", v.Login == nil)
}

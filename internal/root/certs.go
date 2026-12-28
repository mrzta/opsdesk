package root

// The domains with a Cloudflare key: their names, their keys and their certificates.

import (
	"bytes"
	"cmp"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

var certCommands = map[string]command{
	"domains-status":     {run: (*Call).cmdDomainsStatus},
	"domain-add":         {run: (*Call).cmdDomainAdd, changes: true},
	"domain-set":         {run: (*Call).cmdDomainSet, changes: true},
	"domain-key":         {run: (*Call).cmdDomainKey, changes: true},
	"domain-remove":      {run: (*Call).cmdDomainRemove, changes: true},
	"cert-files":         {run: (*Call).cmdCertFiles},
	"cert-status":        {run: (*Call).cmdCertStatus},
	"cert-renew":         {run: (*Call).cmdCertRenew, changes: true},
	"cert-settings-save": {run: (*Call).cmdCertSettingsSave, changes: true},
	"cert-token-test":    {run: (*Call).cmdCertTokenTest},
}

var (
	typedEmailRe = regexp.MustCompile(`^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})+$`)
	savedEmailRe = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)
)

func (h *Helper) certConf() string    { return filepath.Join(h.Etc, "cert.conf") }
func (h *Helper) acmeDir() string     { return filepath.Join(h.State, "acme") }
func (h *Helper) renewalFile() string { return filepath.Join(h.State, "cert-renew.json") }

// certPaths are a domain's certificate and key as the web interface serves them. The main domain's are the ones it
// has made for itself on the first start.
func (c *Call) certPaths(zone string) (cert, key string) {
	dir := filepath.Join(c.State, "tls")
	if zone == c.zone {
		return filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	}
	return filepath.Join(dir, "zones", zone+".crt"), filepath.Join(dir, "zones", zone+".key")
}

// certificate is the one of a domain, or nil.
func (c *Call) certificate(zone string) *x509.Certificate {
	path, _ := c.certPaths(zone)
	block, _ := pem.Decode([]byte(readText(path)))
	if block == nil {
		return nil
	}
	cert, _ := x509.ParseCertificate(block.Bytes)
	return cert
}

// shownName is a name in a certificate, in its own order: C=US, O=Let's Encrypt, CN=R13.
func shownName(raw []byte) string {
	var all pkix.RDNSequence
	_, _ = asn1.Unmarshal(raw, &all)
	parts := make([]string, len(all))
	for i, part := range all {
		parts[i] = pkix.RDNSequence{part}.String()
	}
	return strings.Join(parts, ", ")
}

// renewal is how the last one went: in cert-renew.json the main domain's, with the others' in it.
type renewal struct {
	OK     *bool              `json:"ok,omitempty"`
	Detail string             `json:"detail,omitempty"`
	At     int64              `json:"at,omitempty"`
	Zones  map[string]renewal `json:"zones,omitzero"`
}

func (h *Helper) renewals() (all renewal) { readJSON(h.renewalFile(), &all); return all }

// renewed notes how it went. It never fails the renewal.
func (c *Call) renewed(zone string, ok bool, detail string) {
	all, last := c.renewals(), renewal{OK: &ok, Detail: detail, At: time.Now().Unix()}
	if zone == c.zone {
		last.Zones, all = all.Zones, last
	} else {
		if all.Zones == nil {
			all.Zones = map[string]renewal{}
		}
		all.Zones[zone] = last
	}
	if err := writeJSON(c.renewalFile(), all, 0o644); err != nil {
		log.Printf("how the certificate's renewal went was not saved: %v", err)
	}
}

// ---- the domains

func (c *Call) cmdDomainsStatus([]string) error {
	st, all, zones := c.loadZone(), c.renewals(), c.zones()
	list, rows := c.extraZones(), []map[string]any{}
	if c.zone != "" {
		list = append([]extraZone{{c.zone, true}}, list...)
	}
	for _, z := range list {
		main, last, names := z.Zone == c.zone, all.Zones[z.Zone], 0
		if main {
			last = renewal{OK: all.OK, Detail: all.Detail, At: all.At}
		}
		for _, r := range st.Records {
			if r.Source != "auto" && zoneOf(r.Domain, zones) == z.Zone {
				names++
			}
		}
		row := map[string]any{
			"zone": z.Zone, "main": main, "devices": z.Devices, "names": names, "has_key": exists(c.tokenFile(z.Zone)),
			"last_renew": last, "present": false, "self_signed": false, "issuer": "", "not_after_epoch": nil,
		}
		if cert := c.certificate(z.Zone); cert != nil {
			row["present"], row["self_signed"] = true, bytes.Equal(cert.RawSubject, cert.RawIssuer)
			row["issuer"], row["not_after_epoch"] = shownName(cert.RawIssuer), cert.NotAfter.Unix()
		}
		rows = append(rows, row)
	}
	return c.answer(map[string]any{"enabled": st.Enabled, "domains": rows})
}

// domainArgs reads zone=<domain> and what else is allowed.
func domainArgs(args []string, more ...string) (zone string, opts map[string]string, err error) {
	if opts, err = arguments(args, append(more, "zone")...); err != nil {
		return "", nil, err
	}
	if zone = strings.TrimRight(strings.ToLower(opts["zone"]), "."); !validZone(zone) {
		return "", nil, die("%s is not a domain name (use one like lab.example.com)", quoted(zone))
	}
	return zone, opts, nil
}

// ownDomain is the zone=<domain> of a command that takes any of the domains answered here.
func (c *Call) ownDomain(args []string) (string, error) {
	zone, _, err := domainArgs(args)
	if err == nil && !slices.Contains(c.zones(), zone) {
		err = die("%s is not one of your domains", zone)
	}
	return zone, err
}

func (c *Call) furtherDomain(zone string) bool {
	return zone != c.zone && slices.Contains(c.zones(), zone)
}

// changeZones saves other domains and applies them, or keeps those from before.
func (c *Call) changeZones(change func(*zoneState), apply func() error) error {
	return keepOld(c.loadZone(), c.saveZone, func() error {
		st := c.loadZone()
		change(st)
		if err := c.saveZone(st); err != nil {
			return err
		}
		c.refreshZone()
		return apply()
	})
}

func (c *Call) nameDevices() error { _, _, err := c.reconcile(true); return err }

func (c *Call) domainDone(zone string, err error) error {
	if err != nil {
		return err
	}
	return c.answer(map[string]any{"ok": true, "zone": zone})
}

// cmdDomainAdd: zone=<domain> [devices=1] [nokey=1], and its Cloudflare key on stdin; without one the saved keys are
// tried. The first domain becomes the main one and turns internal names on.
func (c *Call) cmdDomainAdd(args []string) error {
	zone, opts, err := domainArgs(args, "devices", "nokey")
	switch {
	case err != nil:
		return err
	case slices.Contains(c.zones(), zone):
		return die("%s is already one of your domains", zone)
	case c.zone != "" && !c.loadZone().Enabled:
		return die("internal names are off; turn them on first")
	case c.dnsPID(0) == 0:
		return die("the DNS service (opsdesk-vpn-dns.service) is not running; run: docker compose up -d")
	}
	withKey := opts["nokey"] != "1"
	if withKey {
		if err := c.saveKeyFor(zone); err != nil {
			return err
		}
	}
	err = c.changeZones(func(st *zoneState) {
		if c.zone == "" {
			st.Zone, st.Enabled = zone, true
		} else {
			st.Extra = append(st.Extra, extraZone{zone, opts["devices"] == "1"})
		}
	}, c.nameDevices)
	if err != nil {
		return err
	}
	return c.answer(map[string]any{"ok": true, "zone": zone, "has_key": withKey})
}

// cmdDomainSet: zone=<domain> devices=0|1, whether device names answer in it too.
func (c *Call) cmdDomainSet(args []string) error {
	zone, opts, err := domainArgs(args, "devices")
	if err != nil {
		return err
	}
	if !c.furtherDomain(zone) || opts["devices"] != "0" && opts["devices"] != "1" {
		return die("only a further domain can be changed")
	}
	return c.domainDone(zone, c.changeZones(func(st *zoneState) {
		for i := range st.Extra {
			if st.Extra[i].Zone == zone {
				st.Extra[i].Devices = opts["devices"] == "1"
			}
		}
	}, c.nameDevices))
}

// cmdDomainKey: zone=<domain>, and the new Cloudflare key on stdin.
func (c *Call) cmdDomainKey(args []string) error {
	zone, err := c.ownDomain(args)
	if err == nil {
		err = c.saveKeyFor(zone)
	}
	return c.domainDone(zone, err)
}

// cmdDomainRemove: zone=<domain>. Its names, key and certificate go too. The main one is turned off instead.
func (c *Call) cmdDomainRemove(args []string) error {
	zone, _, err := domainArgs(args)
	if err != nil {
		return err
	}
	if !c.furtherDomain(zone) {
		return die("%s is not a further domain", zone)
	}
	zones := c.zones()
	err = c.changeZones(func(st *zoneState) {
		st.Extra = slices.DeleteFunc(st.Extra, func(z extraZone) bool { return z.Zone == zone })
		st.Records = slices.DeleteFunc(st.Records, func(r record) bool { return zoneOf(r.Domain, zones) == zone })
	}, func() error { _, err := c.applyDNS(true); return err })
	if err != nil {
		return err
	}
	cert, key := c.certPaths(zone)
	gone := []string{cert, key, c.tokenFile(zone)}
	for _, ext := range []string{".crt", ".key", ".json", ".issuer.crt"} {
		gone = append(gone, filepath.Join(c.acmeDir(), "certificates", "_."+zone+ext))
	}
	for _, path := range gone {
		if err := removeFile(path); err != nil {
			return err
		}
	}
	all := c.renewals()
	if _, had := all.Zones[zone]; had {
		delete(all.Zones, zone)
		err = writeJSON(c.renewalFile(), all, 0o644)
	}
	return c.domainDone(zone, err)
}

// ---- the certificates

// cmdCertStatus is what the web interface's own certificate covers, and until when.
func (c *Call) cmdCertStatus([]string) error {
	cert := c.certificate(c.zone)
	out := map[string]any{"present": cert != nil, "zone": c.zone}
	if cert != nil {
		var names []string
		for _, name := range cert.DNSNames {
			names = append(names, "DNS:"+name)
		}
		for _, ip := range cert.IPAddresses {
			names = append(names, "IP Address:"+ip.String())
		}
		out["subject"], out["issuer"] = shownName(cert.RawSubject), shownName(cert.RawIssuer)
		out["sans"] = strings.Join(names, ", ")
		out["not_after"] = cert.NotAfter.UTC().Format("Jan _2 15:04:05 2006 GMT")
		out["not_after_epoch"] = cert.NotAfter.Unix()
	}
	return c.answer(out)
}

// cmdCertFiles: zone=<domain>, its certificate and private key, to use on another machine.
func (c *Call) cmdCertFiles(args []string) error {
	zone, err := c.ownDomain(args)
	if err != nil {
		return err
	}
	certFile, keyFile := c.certPaths(zone)
	cert, key := readText(certFile), readText(keyFile)
	if cert == "" || key == "" {
		return die("%s has no certificate yet", zone)
	}
	return c.answer(map[string]any{"ok": true, "zone": zone, "cert": cert, "key": key})
}

// cmdCertSettingsSave: email=, clear_token=1, and the main domain's Cloudflare key on stdin; none keeps the saved one.
func (c *Call) cmdCertSettingsSave(args []string) error {
	opts, err := arguments(args, "email", "clear_token")
	if err != nil {
		return err
	}
	if !typedEmailRe.MatchString(opts["email"]) {
		return die("a valid email address is needed for Let's Encrypt")
	}
	key, err := c.typedKey("token")
	if err != nil {
		return err
	}
	err = writeNew(c.certConf(), "email="+opts["email"]+"\n", 0o600)
	if err == nil && opts["clear_token"] == "1" {
		err = removeFile(c.tokenFile(c.zone))
	} else if err == nil && key != "" {
		err = c.saveKey(c.zone, key)
	}
	if err != nil {
		return err
	}
	return c.answer(map[string]any{"ok": true, "email": opts["email"], "token_configured": exists(c.tokenFile(c.zone))})
}

// cmdCertRenew: [zone=<domain>], or every domain that has a key. One that fails does not stop the others.
func (c *Call) cmdCertRenew(args []string) error {
	if err := c.needZone(); err != nil {
		return err
	}
	zones := slices.DeleteFunc(c.zones(), func(z string) bool { return !exists(c.tokenFile(z)) })
	if len(args) > 0 {
		zone, err := c.ownDomain(args)
		if err != nil {
			return err
		}
		zones = []string{zone}
	} else if len(zones) == 0 {
		zones = []string{c.zone} // says what is missing
	}
	var failed []string
	changed := false
	for _, zone := range zones {
		isNew, err := c.renew(zone)
		if err != nil && len(zones) == 1 {
			return err
		}
		if err != nil {
			failed = append(failed, zone+": "+err.Error())
		}
		if isNew && zone == c.zone {
			c.restartSoon()
		}
		changed = changed || isNew
	}
	if len(failed) > 0 {
		return die("%.900s", strings.Join(failed, "; "))
	}
	cert, _ := c.certPaths(zones[0])
	return c.answer(map[string]any{"ok": true, "method": "lego", "cert": cert, "changed": changed})
}

// renew asks Let's Encrypt for *.zone and zone when that is due, and says whether there is a new certificate.
func (c *Call) renew(zone string) (isNew bool, err error) {
	key, err := c.savedKey(c.tokenFile(zone))
	if err != nil {
		return false, err
	}
	email := "admin@" + c.zone
	if st, err := os.Stat(c.certConf()); err == nil {
		if !rootOnly(st) {
			return false, die("cert config %s must be root-owned and mode 0600", c.certConf())
		}
		email = cmp.Or(readKV(c.certConf())["email"], email)
	}
	if !savedEmailRe.MatchString(email) {
		return false, die("cert email is missing/invalid; set it on the Certificate page (%s)", c.certConf())
	}
	if err := os.MkdirAll(c.acmeDir(), 0o700); err != nil {
		return false, err
	}
	// "run" is for the first one and for the next. Without the last option it may first sleep for minutes.
	r := c.runFor(5*time.Minute, "", "CLOUDFLARE_DNS_API_TOKEN="+key, "lego", "run", "--accept-tos", "--email", email,
		"--dns", "cloudflare", "--domains", "*."+zone, "--domains", zone, "--path", c.acmeDir(), "--no-random-sleep")
	if r.code != 0 {
		said := cmp.Or(r.err, r.out)
		if r.code == 124 {
			said = "Let's Encrypt took over 5 minutes"
		}
		c.renewed(zone, false, tail(cmp.Or(said, "lego failed"), 1000))
		return false, die("certificate renewal failed: %s", tail(strings.TrimSpace(said), 500))
	}
	made := filepath.Join(c.acmeDir(), "certificates", "_."+zone)
	if !exists(made + ".crt") { // it may name them otherwise; the name must be this domain's, not one that contains it
		others, _ := filepath.Glob(filepath.Join(filepath.Dir(made), "*.crt"))
		for _, path := range others {
			path = strings.TrimSuffix(path, ".crt")
			if strings.ReplaceAll(strings.TrimLeft(filepath.Base(path), "_*."), "_", ".") == zone {
				made = path
			}
		}
	}
	if !exists(made+".crt") || !exists(made+".key") {
		c.renewed(zone, false, "lego ran but certificate files not found")
		return false, die("lego completed but certificate files were not found in %s", c.acmeDir())
	}
	if isNew, err = c.install(zone, readText(made+".crt"), readText(made+".key")); err != nil {
		return false, err
	}
	detail := "ok"
	if !isNew {
		detail = "ok (not due; certificate unchanged)"
	}
	c.renewed(zone, true, detail)
	return isNew, nil
}

// install gives the web interface a certificate and its key, the key first. It says whether they are new.
func (c *Call) install(zone, cert, key string) (bool, error) {
	if !strings.Contains(cert, "BEGIN CERTIFICATE") || !strings.Contains(key, "PRIVATE KEY") {
		return false, die("issued certificate/key files look invalid")
	}
	certFile, keyFile := c.certPaths(zone)
	if readText(certFile) == cert && readText(keyFile) == key {
		return false, nil
	}
	uid, gid := webIDs()
	for _, f := range []struct {
		path, text string
		mode       fs.FileMode
	}{{keyFile, key, 0o600}, {certFile, cert, 0o644}} {
		if err := writeNew(f.path, f.text, f.mode); err != nil {
			return false, err
		}
		_ = os.Chown(f.path, uid, gid)
	}
	return true, nil
}

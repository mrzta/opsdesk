package passkey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"maps"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// device is what a phone or a security key does: it has one key, for one site.
type device struct {
	alg   int
	key   crypto.Signer
	id    []byte
	count uint32
	// what a bad one, or a bad site, does differently
	party, origin, kind string
	flags               byte
	cross               any
}

var home = &Party{ID: "vpn.example.com", Origin: "https://vpn.example.com:8090"}

func newDevice(t *testing.T, alg int) *device {
	t.Helper()
	var key crypto.Signer
	var err error
	switch alg {
	case es256:
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case rs256:
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	default:
		_, key, err = ed25519.GenerateKey(rand.Reader)
	}
	if err != nil {
		t.Fatal(err)
	}
	return &device{alg: alg, key: key, id: []byte("an id of a passkey"), party: home.ID, origin: home.Origin, flags: flagPresent | flagVerified}
}

func (d *device) client(kind string, challenge []byte) []byte {
	if d.kind != "" {
		kind = d.kind
	}
	said := map[string]any{"type": kind, "challenge": Encode(challenge), "origin": d.origin}
	if d.cross != nil {
		said["crossOrigin"] = d.cross
	}
	text, _ := json.Marshal(said)
	return text
}

func (d *device) data(flags byte) []byte {
	sum := sha256.Sum256([]byte(d.party))
	return binary.BigEndian.AppendUint32(append(sum[:], flags), d.count)
}

func (d *device) create(t *testing.T, challenge []byte) map[string]any {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(d.key.Public())
	if err != nil {
		t.Fatal(err)
	}
	data := append(d.data(d.flags|flagNew), make([]byte, 16)...)
	data = append(binary.BigEndian.AppendUint16(data, uint16(len(d.id))), d.id...)
	return map[string]any{
		"id": Encode(d.id), "clientDataJSON": Encode(d.client("webauthn.create", challenge)), "authenticatorData": Encode(data),
		"publicKey": Encode(der), "publicKeyAlgorithm": float64(d.alg), "transports": []any{"internal", "<script>", 7},
	}
}

func (d *device) use(t *testing.T, challenge []byte) map[string]any {
	t.Helper()
	client, data := d.client("webauthn.get", challenge), d.data(d.flags)
	sum := sha256.Sum256(client)
	signed, how := append(append([]byte{}, data...), sum[:]...), crypto.Hash(0)
	if d.alg != edDSA {
		hash := sha256.Sum256(signed)
		signed, how = hash[:], crypto.SHA256
	}
	signature, err := d.key.Sign(rand.Reader, signed, how)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"id": Encode(d.id), "clientDataJSON": Encode(client), "authenticatorData": Encode(data), "signature": Encode(signature)}
}

// saved is a passkey as the account's file gives it back.
func saved(t *testing.T, row map[string]any) map[string]any {
	t.Helper()
	text, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	var back map[string]any
	if err := json.Unmarshal(text, &back); err != nil {
		t.Fatal(err)
	}
	return back
}

func TestAPasskeySignsIn(t *testing.T) {
	for _, alg := range Algorithms {
		d, first, second := newDevice(t, alg), []byte("the first challenge"), []byte("the second challenge")
		row, err := home.VerifyNew(d.create(t, first), first)
		if err != nil {
			t.Fatalf("%d: %v", alg, err)
		}
		if tr := row["transports"].([]any); len(tr) != 1 || tr[0] != "internal" {
			t.Errorf("%d: kept %v", alg, tr)
		}
		row = saved(t, row)
		d.count = 5
		answer := d.use(t, second)
		if n, err := home.VerifyUse(answer, second, row); err != nil || n != 5 {
			t.Fatalf("%d: %d %v", alg, n, err)
		}
		// The same answer again: the challenge is another one, and a copy has the old counter.
		if _, err := home.VerifyUse(answer, []byte("a third"), row); err != ErrStale {
			t.Errorf("%d: an old answer: %v", alg, err)
		}
		row["count"] = 5.0
		if _, err := home.VerifyUse(d.use(t, second), second, row); err == nil || !strings.Contains(err.Error(), "copied") {
			t.Errorf("%d: a copied passkey: %v", alg, err)
		}
		row["count"] = 0.0
		// Somebody else's device, with the same id.
		other := newDevice(t, alg)
		other.count = 6
		if _, err := home.VerifyUse(other.use(t, second), second, row); err == nil || !strings.Contains(err.Error(), "did not work") {
			t.Errorf("%d: another key: %v", alg, err)
		}
		// What was signed was changed on the way.
		for _, field := range []string{"signature", "authenticatorData"} {
			raw, _ := decode(answer[field], maxData)
			raw[len(raw)-1] ^= 1
			bad := maps.Clone(answer)
			bad[field] = Encode(raw)
			if _, err := home.VerifyUse(bad, second, row); err == nil {
				t.Errorf("%d: a changed %s is taken", alg, field)
			}
		}
	}
}

func TestAPasskeyOnlyWorksHere(t *testing.T) {
	challenge := []byte("a challenge")
	good := newDevice(t, es256)
	row, err := home.VerifyNew(good.create(t, challenge), challenge)
	if err != nil {
		t.Fatal(err)
	}
	row = saved(t, row)
	for what, spoil := range map[string]func(*device){
		"another site":       func(d *device) { d.origin = "https://vpn.example.com.evil.example" },
		"another port":       func(d *device) { d.origin = "https://vpn.example.com" },
		"not encrypted":      func(d *device) { d.origin = "http://vpn.example.com:8090" },
		"for another name":   func(d *device) { d.party = "example.com" },
		"inside a site":      func(d *device) { d.cross = true },
		"no person was seen": func(d *device) { d.flags = flagVerified },
		"nobody checked":     func(d *device) { d.flags = flagPresent },
		"for something else": func(d *device) { d.kind = "payment.get" },
	} {
		d := *good
		spoil(&d)
		if _, err := home.VerifyUse(d.use(t, challenge), challenge, row); err == nil {
			t.Errorf("%s: it signs in", what)
		}
		if _, err := home.VerifyNew(d.create(t, challenge), challenge); err == nil {
			t.Errorf("%s: it is added", what)
		}
	}
	// One cannot stand for the other.
	if _, err := home.VerifyUse(good.create(t, challenge), challenge, row); err == nil {
		t.Error("making a passkey signs in")
	}
	if _, err := home.VerifyNew(good.use(t, challenge), challenge); err == nil {
		t.Error("signing in adds a passkey")
	}
}

func TestAPasskeyThatIsNotOne(t *testing.T) {
	challenge := []byte("a challenge")
	d := newDevice(t, es256)
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Skip("no weak keys here: ", err)
	}
	der := func(key any) string {
		out, err := x509.MarshalPKIXPublicKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return Encode(out)
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	for what, change := range map[string]map[string]any{
		"no id":               {"id": nil},
		"another id":          {"id": Encode([]byte("another id of one!"))},
		"an id that is long":  {"id": strings.Repeat("A", 4000)},
		"a line break":        {"id": Encode(d.id) + "\n"},
		"no data":             {"authenticatorData": nil},
		"cut data":            {"authenticatorData": Encode(d.data(d.flags | flagNew))},
		"not base64":          {"clientDataJSON": "{}"},
		"not JSON":            {"clientDataJSON": Encode([]byte("hello"))},
		"an unknown kind":     {"publicKeyAlgorithm": -999.0},
		"half a kind":         {"publicKeyAlgorithm": -7.5},
		"no key":              {"publicKey": nil},
		"rubbish for a key":   {"publicKey": Encode([]byte("a key"))},
		"a key of other kind": {"publicKeyAlgorithm": float64(rs256)},
		"a weak key":          {"publicKey": der(weak.Public()), "publicKeyAlgorithm": float64(rs256)},
		"another curve":       {"publicKey": der(p384.Public())},
	} {
		answer := d.create(t, challenge)
		maps.Copy(answer, change)
		if row, err := home.VerifyNew(answer, challenge); err == nil || row != nil {
			t.Errorf("%s: %v %v", what, row, err)
		}
	}
	row, err := home.VerifyNew(d.create(t, challenge), challenge)
	if err != nil {
		t.Fatal(err)
	}
	row = saved(t, row)
	for _, field := range []string{"clientDataJSON", "authenticatorData", "signature"} {
		for _, value := range []any{nil, "", 7.0, "!", strings.Repeat("A", 8000)} {
			answer := d.use(t, challenge)
			answer[field] = value
			if _, err := home.VerifyUse(answer, challenge, row); err == nil {
				t.Errorf("%s as %.10v signs in", field, value)
			}
		}
	}
	if _, err := home.VerifyUse(d.use(t, challenge), challenge, map[string]any{}); err == nil {
		t.Error("a passkey that nobody saved signs in")
	}
}

func TestAChallengeWorksOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c Challenges
		key, value := c.New(Login, "", "a")
		if len(value) != 32 || c.Take("add", key) != nil || c.Take(Login, "") != nil || c.Take(Login, "x") != nil {
			t.Fatal("it is given to whoever asks")
		}
		if got := c.Take(Login, key); got == nil || string(got.Value) != string(value) || got.Party != "a" {
			t.Fatalf("%v", got)
		}
		if c.Take(Login, key) != nil {
			t.Error("it works twice")
		}
		// A new one takes the place of the one before.
		_, old := c.New("add", "session", "a")
		c.New("add", "session", "a")
		if got := c.Take("add", "session"); got == nil || string(got.Value) == string(old) || c.Take("add", "session") != nil {
			t.Error("the older one still works")
		}
		c.New("add", "session", "a")
		time.Sleep(lifetime)
		if c.Take("add", "session") != nil {
			t.Error("it works after its time")
		}
		// Strangers who ask for thousands do not push out the person at work.
		c.New("add", "session", "a")
		for range 3 * maxChallenges {
			c.New(Login, "", "a")
		}
		if len(c.rows) != maxChallenges || c.Take("add", "session") == nil {
			t.Error("a flood pushed it out")
		}
	})
}

func TestPartyOf(t *testing.T) {
	for address, want := range map[string]string{
		"https://VPN.example.com":        "vpn.example.com https://vpn.example.com",
		"https://vpn.example.com:443/x":  "vpn.example.com https://vpn.example.com",
		"https://vpn.example.com:8090":   "vpn.example.com https://vpn.example.com:8090",
		"http://vpn.example.com":         "",
		"https://[2001:db8::1]:8090":     "",
		"https://bücher.example":         "",
		"https://":                       "",
		"vpn.example.com":                "",
		"https://vpn.example.com:80 90/": "",
	} {
		got := ""
		if p := PartyOf(address); p != nil {
			got = p.ID + " " + p.Origin
		}
		if got != want {
			t.Errorf("%s: %q", address, got)
		}
	}
}

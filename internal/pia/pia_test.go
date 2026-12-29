package pia

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestReadPlaces(t *testing.T) {
	got, err := readPlaces([]byte(strings.ReplaceAll(`{"regions":[
		{"id":"b","name":"B","country":"X","offline":false,"servers":{"wg":[{"ip":"192.0.2.1","cn":"one"}]}},
		{"id":"a","name":"A","country":"X","offline":true,"servers":{"wg":[{"ip":"192.0.2.2","cn":"two"}]}},
		{"id":"c","name":"C","country":"X","servers":{"ovpn":[]}},
		{"id":"0","name":"0","country":"X","servers":{"wg":[{"ip":"192.0.2.3","cn":"three"}]}}]}`, "\n", "") + "\nsignature"))
	if err != nil || len(got) != 2 || got[0].ID != "0" || got[1].Servers[0].CN != "one" {
		t.Errorf("%v %v", got, err)
	}
	if _, err := readPlaces([]byte("<html>")); err == nil {
		t.Error("a page was read as places")
	}
}

func TestReadLink(t *testing.T) {
	good := `{"status":"OK","server_key":"K","server_port":1337,"peer_ip":"10.0.0.2","dns_servers":["10.0.0.243"]}`
	got, err := readLink(strings.NewReader(good), "192.0.2.1")
	if want := (Link{Pub: "K", Endpoint: "192.0.2.1:1337", Address: "10.0.0.2", Ask: "10.0.0.243"}); err != nil || got != want {
		t.Errorf("%v %v", got, err)
	}
	for _, bad := range []string{`{"status":"ERROR"}`, `{"status":"OK"}`, "x"} {
		if _, err := readLink(strings.NewReader(bad), "192.0.2.1"); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}

func TestOnlyTheServersOwnNameCounts(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotAfter: time.Now().Add(time.Hour)}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "london401"}, NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, root, root, &key.PublicKey, key)
	signed, _ := x509.ParseCertificate(der)
	der, _ = x509.CreateCertificate(rand.Reader, leaf, signed, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)
	trusted := x509.NewCertPool()
	trusted.AddCert(signed)
	state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	if err := named("london401", trusted)(state); err != nil {
		t.Errorf("its own name was refused: %v", err)
	}
	for _, name := range []string{"paris402", ""} {
		if named(name, trusted)(state) == nil {
			t.Errorf("the name %q was accepted", name)
		}
	}
	if named("london401", x509.NewCertPool())(state) == nil {
		t.Error("another authority was accepted")
	}
	if !x509.NewCertPool().AppendCertsFromPEM(ca) {
		t.Error("PIA's certificate is not readable")
	}
}

type stand func(r *http.Request) (int, string)

func (s stand) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	code, text := s(r)
	w.WriteHeader(code)
	_, _ = w.WriteString(text)
	return w.Result(), nil
}

// A device on the VPN can cause a connection ten times a minute. That must not be a sign-in each time.
func TestOneSignInADay(t *testing.T) {
	defer func(before http.RoundTripper) { http.DefaultTransport = before }(http.DefaultTransport)
	defer func() { addKey = register }()
	var asked, atOnce atomic.Int32
	code, taken, wait := http.StatusOK, "pass 1", 50*time.Millisecond
	http.DefaultTransport = stand(func(*http.Request) (int, string) {
		if atOnce.Add(1) > 1 {
			t.Error("two sign-ins at the same time")
		}
		defer atOnce.Add(-1)
		time.Sleep(wait)
		return code, fmt.Sprintf(`{"token":"pass %d"}`, asked.Add(1))
	})
	addKey = func(_ context.Context, _ Server, pass, _ string) (Link, error) {
		if pass != taken {
			return Link{}, notTaken
		}
		return Link{Pub: pass}, nil
	}
	connect := func(c *Client, password string) string {
		c.places, c.at = []Place{{ID: "uk", Name: "UK", Servers: []Server{{IP: "192.0.2.1"}}}}, time.Now()
		pass, err := c.Connect(t.Context(), "p1", password, "uk", "KEY")
		if err != nil {
			return err.Error()
		}
		return pass.Pub
	}
	is := func(n int32, what string) {
		t.Helper()
		if asked.Load() != n {
			t.Errorf("%s: %d sign-ins instead of %d", what, asked.Load(), n)
		}
	}
	var all sync.WaitGroup
	crowd := &Client{}
	for range 50 {
		all.Go(func() {
			if got, err := crowd.pass(t.Context(), "p1", "right", ""); got != "pass 1" || err != nil {
				t.Error(got, err)
			}
		})
	}
	all.Wait()
	is(1, "fifty at once")

	asked.Store(0)
	synctest.Test(t, func(t *testing.T) {
		c := &Client{}
		connect(c, "right")
		time.Sleep(22 * time.Hour)
		if got := connect(c, "right"); got != "pass 1" {
			t.Error(got)
		}
		is(1, "later that day")
		taken = "pass 2" // the first one is not good any more
		if got := connect(c, "right"); got != "pass 2" {
			t.Error(got)
		}
		is(2, "a pass that is not taken")
		taken = "none"
		for range 5 {
			connect(c, "right")
		}
		is(2, "a new pass that is not taken either")

		code = http.StatusUnauthorized
		for range 5 {
			if got := connect(c, "wrong"); !strings.Contains(got, "refused") {
				t.Error(got)
			}
		}
		is(3, "a refusal")
		connect(c, "wrong too")
		is(4, "another password")
		time.Sleep(refusedFor)
		connect(c, "wrong")
		is(5, "five minutes later")
		code = http.StatusBadGateway
		connect(c, "other")
		connect(c, "other")
		is(6, "no answer")
		time.Sleep(silentFor)
		connect(c, "other")
		is(7, "ten seconds later")
	})
}

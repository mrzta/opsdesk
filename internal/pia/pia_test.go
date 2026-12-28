package pia

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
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

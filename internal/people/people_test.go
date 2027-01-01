package people

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const nonce = "0123456789abcdef0123456789abcdef"

func signIn(t *testing.T, s *Store, name, password, appSees, serverHas string) (in bool, mutual bool) {
	t.Helper()
	h, err := s.Begin(name, nonce, serverHas)
	if err != nil {
		t.Fatal(err)
	}
	proof, want, err := Prove(name, password, nonce, h, appSees)
	if err != nil {
		t.Fatal(err)
	}
	p, own := s.Finish(h.ID, proof)
	if again, _ := s.Finish(h.ID, proof); again != nil {
		t.Error("a proof counts twice")
	}
	return p != nil, bytes.Equal(own, want)
}

func TestSignIn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "people.json")
	s := New(path)
	password, err := s.Add(" Anna ")
	if err != nil || len(password) != 19 {
		t.Fatalf("%q %v", password, err)
	}
	if in, mutual := signIn(t, s, "anna", password, "cert", "cert"); !in || !mutual {
		t.Fatal("the right password does not work, or the server does not prove that it knows it")
	}
	if in, _ := signIn(t, s, "ANNA", strings.ToLower(strings.ReplaceAll(password, "-", " ")), "cert", "cert"); !in {
		t.Error("small letters and spaces are not taken")
	}
	for name, c := range map[string][4]string{
		"wrong password":      {"anna", "AAAA-BBBB-CCCC-DDDD", "cert", "cert"},
		"nobody":              {"bob", password, "cert", "cert"},
		"somebody in between": {"anna", password, "the stranger's", "cert"},
	} {
		if in, mutual := signIn(t, s, c[0], c[1], c[2], c[3]); in || mutual {
			t.Errorf("%s: let in", name)
		}
	}
	// The file is of no use to whoever steals it: neither the password nor anything that signs in is in it.
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), Clean(password)) || strings.Contains(string(data), password) {
		t.Error("the password is in the file")
	}
	// A name that does not exist can not be told from one that does.
	a, _ := s.Begin("bob", nonce, "cert")
	b, _ := New(path).Begin("bob", nonce, "cert")
	if a.Salt != b.Salt || a.Salt == "" || a.Rounds != rounds {
		t.Errorf("nobody's salt changes: %+v %+v", a, b)
	}

	if err := s.Change("anna", func(p *Person) error { p.Off = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if in, _ := signIn(t, s, "anna", password, "cert", "cert"); in {
		t.Error("somebody who is switched off gets in")
	}
	if err := s.Change("anna", func(p *Person) error { p.Off = false; return nil }); err != nil {
		t.Fatal(err)
	}
	fresh, err := s.NewPassword("anna")
	if err != nil || fresh == password {
		t.Fatal("no new password")
	}
	if in, _ := signIn(t, s, "anna", password, "cert", "cert"); in {
		t.Error("the old password still works")
	}
	if in, _ := signIn(t, s, "anna", fresh, "cert", "cert"); !in {
		t.Error("the new password does not work")
	}
	if err := s.Remove("anna"); err != nil {
		t.Errorf("removing: %v", err)
	}
	if in, _ := signIn(t, s, "anna", fresh, "cert", "cert"); in {
		t.Error("somebody who was removed gets in")
	}
}

func TestNames(t *testing.T) {
	s := New(filepath.Join(t.TempDir(), "people.json"))
	for _, bad := range []string{"", "-a", "a b", "ü", strings.Repeat("a", 33), "a\nb"} {
		if _, err := s.Add(bad); err != ErrName {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if _, err := s.Add("anna"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Add("Anna"); err != ErrTaken {
		t.Errorf("twice: %v", err)
	}
	if _, err := s.NewPassword("bob"); err != ErrNobody {
		t.Errorf("nobody: %v", err)
	}
	// A server that wants less work than agreed may be a stranger who wants to guess.
	if _, _, err := Prove("anna", "x", nonce, Hello{Salt: "AAAAAAAAAAAAAAAAAAAAAA==", Rounds: 1}, "cert"); err == nil {
		t.Error("one round is enough")
	}
}

// A stranger who begins as many as they can keeps nobody out.
func TestManyWhoOnlyBegin(t *testing.T) {
	s := New(filepath.Join(t.TempDir(), "people.json"))
	password, err := s.Add("anna")
	if err != nil {
		t.Fatal(err)
	}
	for range waiting + 5 {
		if _, err := s.Begin("x", nonce, "cert"); err != nil {
			t.Fatal(err)
		}
	}
	if in, _ := signIn(t, s, "anna", password, "cert", "cert"); !in || len(s.begun) >= waiting {
		t.Errorf("signed in: %v, and %d wait", in, len(s.begun))
	}
}

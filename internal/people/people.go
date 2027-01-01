// Package people keeps who may connect with the apps: a name and a password that the server made up. Such a login never opens
// the pages of the admin.
//
// The password is never sent. App and server each prove that they know it (SCRAM, RFC 5802, with SHA-256), and both proofs
// cover the certificate that the app sees. So nobody can sit in between, although a new server's certificate is trusted by no
// one, and nobody has to compare a check code. A stranger who poses as the server can only guess passwords afterwards, and one
// of 16 random letters can not be guessed.
package people

import (
	"cmp"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mrzta/opsdesk/internal/jsonstate"
	"github.com/mrzta/opsdesk/internal/secretbox"
)

const (
	letters = "ABCDEFGHJKMNPQRSTUVWXYZ23456789" // no 0/O, 1/I/L
	length  = 16
	rounds  = 100_000
	most    = 200 // people
	waiting = 1000
	patient = time.Minute
)

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)

// Person is somebody who may connect. The password itself is not kept.
type Person struct {
	Name    string `json:"name"`
	Salt    []byte `json:"salt"`
	Stored  []byte `json:"stored"`          // to check the app's proof with
	Server  []byte `json:"server"`          // to make the server's own proof with
	Email   string `json:"email,omitempty"` // where an invitation goes, encrypted: SetEmail and Email
	Off     bool   `json:"off,omitempty"`
	Created int64  `json:"created"`
	Seen    int64  `json:"seen,omitempty"`  // the last sign-in
	Reach   *Reach `json:"reach,omitempty"` // what their devices may reach here; nil: as the switches say
}

// Reach is a rule for what a device may reach besides the internet (internal/core/reach_ops.go).
type Reach struct {
	Mode    string   `json:"mode"`
	Devices []string `json:"devices,omitempty"`
	People  []string `json:"people,omitempty"`
	LAN     bool     `json:"lan,omitempty"`
}

type file struct {
	Fake   []byte    `json:"fake"` // makes the salts of names that do not exist, always the same ones
	People []*Person `json:"people"`
}

// Store keeps them in one file.
type Store struct {
	path  string
	lock  *jsonstate.SharedLock
	mu    sync.Mutex
	begun map[string]*attempt
}

type attempt struct {
	person  *Person // of a name that does not exist too: it fails at the same step
	exists  bool
	message string
	until   time.Time
}

// Errors that are said to a person.
var (
	ErrName   = errors.New("Use 1 to 32 small letters, digits, dots or dashes for the name, and begin with a letter or digit.")
	ErrTaken  = errors.New("There is somebody with that name already.")
	ErrFull   = errors.New("That is the most people this server keeps.")
	ErrNobody = errors.New("There is nobody with that name.")
)

// New keeps the people in path.
func New(path string) *Store {
	return &Store{path: path, lock: &jsonstate.SharedLock{Path: path + ".lock"}, begun: map[string]*attempt{}}
}

func (s *Store) change(do func(f *file) (save bool, err error)) error {
	return s.lock.With(func() error {
		var f file
		if _, err := jsonstate.ReadJSON(s.path, &f); err != nil {
			return err
		}
		if len(f.Fake) == 0 {
			f.Fake = random(32)
		}
		save, err := do(&f)
		if err != nil || !save {
			return err
		}
		slices.SortFunc(f.People, func(a, b *Person) int { return cmp.Compare(a.Name, b.Name) })
		return jsonstate.WriteJSON(s.path, f)
	})
}

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func (f *file) find(name string) *Person {
	if i := slices.IndexFunc(f.People, func(p *Person) bool { return p.Name == name }); i >= 0 {
		return f.People[i]
	}
	return nil
}

// Name is how a typed name is kept.
func Name(typed string) string { return strings.ToLower(strings.TrimSpace(typed)) }

// List is everybody.
func (s *Store) List() (all []Person, err error) {
	err = s.change(func(f *file) (bool, error) {
		for _, p := range f.People {
			all = append(all, *p)
		}
		return false, nil
	})
	return all, err
}

// Find is the person of that name, or ErrNobody.
func (s *Store) Find(name string) (found Person, err error) {
	err = s.change(func(f *file) (bool, error) {
		p := f.find(Name(name))
		if p == nil {
			return false, ErrNobody
		}
		found = *p
		return false, nil
	})
	return found, err
}

// Add makes a login. The password is shown once and not kept.
func (s *Store) Add(name string) (password string, err error) {
	if name = Name(name); !nameRe.MatchString(name) {
		return "", ErrName
	}
	err = s.change(func(f *file) (bool, error) {
		if f.find(name) != nil {
			return false, ErrTaken
		}
		if len(f.People) >= most {
			return false, ErrFull
		}
		p := &Person{Name: name, Created: time.Now().Unix()}
		password, err = p.newPassword()
		f.People = append(f.People, p)
		return true, err
	})
	return password, err
}

const emailPurpose = "people.email"

// SetEmail keeps the mail address of a person. In the file it is only encrypted, with the key that is in no backup.
func (s *Store) SetEmail(name, email string) error {
	sealed, err := secretbox.Seal(email, emailPurpose, filepath.Dir(s.path))
	if err != nil {
		return err
	}
	return s.Change(name, func(p *Person) error { p.Email = sealed; return nil })
}

// Email is the mail address of p, or "" when there is none, or none that this server can read: a backup of another one has it encrypted.
func (s *Store) Email(p Person) string {
	return secretbox.UnsealOrBlank(p.Email, emailPurpose, filepath.Dir(s.path))
}

// NewPassword replaces a password. Devices that are connected stay so.
func (s *Store) NewPassword(name string) (password string, err error) {
	err = s.Change(name, func(p *Person) error {
		password, err = p.newPassword()
		return err
	})
	return password, err
}

func (p *Person) newPassword() (string, error) {
	word := make([]byte, length)
	for i := range word {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(letters))))
		if err != nil {
			return "", err
		}
		word[i] = letters[n.Int64()]
	}
	p.Salt = random(16)
	client, server, err := keys(string(word), p.Salt, rounds)
	if err != nil {
		return "", err
	}
	stored := sha256.Sum256(client)
	p.Stored, p.Server = stored[:], server
	return fmt.Sprintf("%s-%s-%s-%s", word[:4], word[4:8], word[8:12], word[12:]), nil
}

// Change changes what is kept about one person.
func (s *Store) Change(name string, do func(p *Person) error) error {
	return s.change(func(f *file) (bool, error) {
		p := f.find(Name(name))
		if p == nil {
			return false, ErrNobody
		}
		return true, do(p)
	})
}

// Remove takes somebody away.
func (s *Store) Remove(name string) error {
	return s.change(func(f *file) (bool, error) {
		p := f.find(Name(name))
		if p == nil {
			return false, ErrNobody
		}
		f.People = slices.DeleteFunc(f.People, func(q *Person) bool { return q == p })
		return true, nil
	})
}

// Clean is a password as it is used: typed with or without dashes, in small letters or capitals.
func Clean(password string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(password)))
}

func keys(password string, salt []byte, n int) (client, server []byte, err error) {
	salted, err := pbkdf2.Key(sha256.New, Clean(password), salt, n, 32)
	if err != nil {
		return nil, nil, err
	}
	return sum(salted, "Client Key"), sum(salted, "Server Key"), nil
}

func sum(key []byte, text string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(text))
	return h.Sum(nil)
}

// Hello is what the server says first.
type Hello struct {
	ID     string `json:"id"`
	Salt   string `json:"salt"`
	Rounds int    `json:"rounds"`
	Nonce  string `json:"nonce"`
}

// message is what both proofs cover. bound is the SHA-256 of the certificate that the app sees, in small hex, or "trusted" when
// the phone or PC itself trusts it: a proxy in front of the server shows its own.
func message(name, nonce string, h Hello, bound string) string {
	return strings.Join([]string{"opsdesk-login-1", name, nonce, h.ID, h.Salt, fmt.Sprint(h.Rounds), h.Nonce, bound}, "\n")
}

// Begin starts a sign-in. A name that does not exist gets an answer like any other.
func (s *Store) Begin(name, nonce, bound string) (Hello, error) {
	name = Name(name)
	if len(nonce) < 16 || len(nonce) > 100 || len(name) > 100 || strings.ContainsAny(name+nonce+bound, "\n") {
		return Hello{}, errors.New("not a sign-in")
	}
	var p Person
	exists := false
	if err := s.change(func(f *file) (bool, error) {
		if found := f.find(name); found != nil && !found.Off {
			p, exists = *found, true
			return false, nil
		}
		p = Person{Name: name, Salt: sum(f.Fake, name)[:16], Stored: random(32), Server: random(32)}
		return len(f.People) == 0, nil // the first time, so that the salts stay the same
	}); err != nil {
		return Hello{}, err
	}
	h := Hello{ID: hex.EncodeToString(random(16)), Salt: base64.StdEncoding.EncodeToString(p.Salt), Rounds: rounds, Nonce: base64.StdEncoding.EncodeToString(random(24))}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for id, a := range s.begun {
		if now.After(a.until) {
			delete(s.begun, id)
		}
	}
	if len(s.begun) >= waiting { // the one that waits longest: to refuse the new one would let a stranger keep everybody out
		delete(s.begun, slices.MinFunc(slices.Collect(maps.Keys(s.begun)), func(a, b string) int { return s.begun[a].until.Compare(s.begun[b].until) }))
	}
	s.begun[h.ID] = &attempt{person: &p, exists: exists, message: message(name, nonce, h, bound), until: now.Add(patient)}
	return h, nil
}

// Finish checks the app's proof, once. It gives who that is, and the server's own proof; nil: wrong name or password, somebody
// in between, or too late.
func (s *Store) Finish(id string, proof []byte) (p *Person, own []byte) {
	s.mu.Lock()
	a := s.begun[id]
	delete(s.begun, id)
	s.mu.Unlock()
	if a == nil || time.Now().After(a.until) || len(proof) != sha256.Size {
		return nil, nil
	}
	client := make([]byte, sha256.Size)
	subtle.XORBytes(client, proof, sum(a.person.Stored, a.message))
	stored := sha256.Sum256(client)
	if subtle.ConstantTimeCompare(stored[:], a.person.Stored) != 1 || !a.exists {
		return nil, nil
	}
	return a.person, sum(a.person.Server, a.message)
}

// Prove is the app's side: its proof, and the one the server has to give. The apps have the same in their own language.
func Prove(name, password, nonce string, h Hello, bound string) (proof, want []byte, err error) {
	salt, err := base64.StdEncoding.DecodeString(h.Salt)
	if err != nil || len(salt) < 16 || h.Rounds < rounds || h.Rounds > 10*rounds {
		return nil, nil, errors.New("not a sign-in")
	}
	client, server, err := keys(password, salt, h.Rounds)
	if err != nil {
		return nil, nil, err
	}
	stored, text := sha256.Sum256(client), message(Name(name), nonce, h, bound)
	proof = make([]byte, sha256.Size)
	subtle.XORBytes(proof, client, sum(stored[:], text))
	return proof, sum(server, text), nil
}

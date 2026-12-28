package core

import (
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"math/big"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mrzta/opsdesk/internal/invites"
	"github.com/mrzta/opsdesk/internal/jsonstate"
)

const (
	pcCodeSecs  = 900
	maxPCCodes  = 20
	codeLetters = "ABCDEFGHJKMNPQRSTUVWXYZ23456789" // no 0/O, 1/I/L
)

// Place is where the VPN server moves to.
type Place struct {
	Endpoint  string `json:"endpoint"`
	PublicKey string `json:"public_key"`
}

type pcCodeRow struct {
	Device string `json:"device"`
	Until  int64  `json:"until"`
}

type pcFile struct {
	Codes map[string]pcCodeRow `json:"codes"`
	Next  *Place               `json:"next"`
}

// PCStore keeps the one-time codes that connect a new PC (only a hash of each), and where the server moves to.
type PCStore struct {
	path  string
	mu    sync.Mutex
	limit *invites.RequestLimiter
}

// NewPCStore keeps its codes in path.
func NewPCStore(path string) *PCStore {
	return &PCStore{path: path, limit: invites.NewRequestLimiter(10, 600)}
}

func (s *PCStore) read() pcFile {
	var f pcFile
	_, _ = jsonstate.ReadJSON(s.path, &f)
	if f.Codes == nil {
		f.Codes = map[string]pcCodeRow{}
	}
	now := time.Now().Unix()
	maps.DeleteFunc(f.Codes, func(_ string, r pcCodeRow) bool { return r.Until <= now })
	if f.Next != nil && f.Next.Endpoint == "" {
		f.Next = nil
	}
	return f
}

func codeHash(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

// NewCode makes a code for this device; an earlier one for it stops working.
func (s *PCStore) NewCode(device string) (string, int64, error) {
	letters := make([]byte, 16)
	for i := range letters {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(codeLetters))))
		if err != nil {
			return "", 0, err
		}
		letters[i] = codeLetters[n.Int64()]
	}
	code, until := string(letters), time.Now().Unix()+pcCodeSecs
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.read()
	maps.DeleteFunc(f.Codes, func(_ string, r pcCodeRow) bool { return r.Device == device })
	oldest := slices.SortedFunc(maps.Keys(f.Codes), func(a, b string) int {
		return cmp.Compare(f.Codes[a].Until, f.Codes[b].Until)
	})
	for _, hash := range oldest[:max(0, len(oldest)-(maxPCCodes-1))] {
		delete(f.Codes, hash)
	}
	f.Codes[codeHash(code)] = pcCodeRow{device, until}
	shown := strings.Join([]string{code[:4], code[4:8], code[8:12], code[12:]}, "-")
	return shown, until, jsonstate.WriteJSON(s.path, f)
}

// UseCode is the device a code was made for, once; empty when it is wrong, used or too old.
func (s *PCStore) UseCode(code string) (string, error) {
	hash := codeHash(strings.NewReplacer("-", "", " ", "").Replace(strings.ToUpper(code)))
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.read()
	row, ok := f.Codes[hash]
	if !ok {
		return "", nil
	}
	delete(f.Codes, hash)
	return row.Device, jsonstate.WriteJSON(s.path, f)
}

// Next is where the server moves to, or nil.
func (s *PCStore) Next() *Place {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.read().Next
}

// SetNext announces a move, or takes it back with nil.
func (s *PCStore) SetNext(place *Place) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.read()
	f.Next = place
	return jsonstate.WriteJSON(s.path, f)
}

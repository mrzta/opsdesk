package core

import (
	"cmp"
	"crypto/rand"
	"maps"
	"math/big"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mrzta/opsdesk/internal/auth"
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
	limit *auth.RequestLimiter
}

// NewPCStore keeps its codes in path.
func NewPCStore(path string) *PCStore {
	return &PCStore{path: path, limit: auth.NewRequestLimiter(10, 10*time.Minute)}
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
	f.Codes[auth.Hash(code)] = pcCodeRow{device, until}
	shown := strings.Join([]string{code[:4], code[4:8], code[8:12], code[12:]}, "-")
	return shown, until, jsonstate.WriteJSON(s.path, f)
}

// UseCode is the device a code was made for, once; empty when it is wrong, used or too old. giveBack makes it good again for the rest of its time, when what
// it was for did not come of it. Until then nobody else can use it.
func (s *PCStore) UseCode(code string) (device string, giveBack func() error, err error) {
	hash := auth.Hash(strings.NewReplacer("-", "", " ", "").Replace(strings.ToUpper(code)))
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.read()
	row, ok := f.Codes[hash]
	if !ok {
		return "", nil, nil
	}
	delete(f.Codes, hash)
	giveBack = func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		f := s.read()
		for _, r := range f.Codes {
			if r.Device == row.Device { // a newer one has taken its place
				return nil
			}
		}
		f.Codes[hash] = row
		return jsonstate.WriteJSON(s.path, f)
	}
	return row.Device, giveBack, jsonstate.WriteJSON(s.path, f)
}

// Forget ends the codes of a device that is gone. The next one of that name is another device.
func (s *PCStore) Forget(device string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.read()
	had := len(f.Codes)
	if maps.DeleteFunc(f.Codes, func(_ string, r pcCodeRow) bool { return r.Device == device }); len(f.Codes) == had {
		return nil
	}
	return jsonstate.WriteJSON(s.path, f)
}

// Next is where the server moves to, or nil.
func (s *PCStore) Next() *Place {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.read().Next
}

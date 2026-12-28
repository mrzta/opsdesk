// Package core implements the transport-free operation registry matching
// opsdesk/core/registry.py.
package core

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mrzta/opsdesk/internal/actionlog"
	"github.com/mrzta/opsdesk/internal/apptokens"
	"github.com/mrzta/opsdesk/internal/auth"
	"github.com/mrzta/opsdesk/internal/clientmeta"
	"github.com/mrzta/opsdesk/internal/config"
	"github.com/mrzta/opsdesk/internal/helper"
	"github.com/mrzta/opsdesk/internal/history"
	"github.com/mrzta/opsdesk/internal/invites"
	"github.com/mrzta/opsdesk/internal/logs"
	"github.com/mrzta/opsdesk/internal/passkey"
	"github.com/mrzta/opsdesk/internal/status"
	"github.com/mrzta/opsdesk/internal/updates"
)

// Mode distinguishes read-only operations from state-changing ones.
type Mode string

const (
	ModeRead  Mode = "read"
	ModeWrite Mode = "write"
)

// OpContext carries dependencies passed to every core operation.
type OpContext struct {
	Config         config.Config
	Helper         helper.Client
	Snapshot       func(ctx context.Context) (map[string]any, error)
	InterfaceSince func(ctx context.Context) int64
	FindClient     func(ctx context.Context, name string) (map[string]any, error)
	History        *history.Store
	Rates          *RateTracker
	Accounts       *auth.AccountStore
	Auth           *auth.AuthService
	Sessions       *auth.SessionStore
	AppTokens      *apptokens.Store
	ActionLog      *actionlog.Logger
	Meta           *clientmeta.Store
	Invites        *invites.Store
	Cache          *Cache
	DropState      func()
	Canonical      func(ctx context.Context) string
	Challenges     *passkey.Challenges
	PCs            *PCStore
	Providers      *Providers
	Status         *status.Service
	Logs           *logs.Store
	Updates        *updates.Service
	AppToken       *apptokens.Token // the app that asks; nil for a person
	CallerIP       string
	CallerUser     string
	SessionID      string
	Now            func() float64
}

func (o OpContext) nowSecs() float64 {
	if o.Now != nil {
		return o.Now()
	}
	return float64(time.Now().UnixNano()) / 1e9
}

// logAction writes a line about no device in particular.
func (o OpContext) logAction(action, result string, extra ...actionlog.Field) {
	o.logFor(action, "", result, extra...)
}

// logFor writes a line about name: a device, or an app.
func (o OpContext) logFor(action, name, result string, extra ...actionlog.Field) {
	if o.ActionLog == nil {
		return
	}
	user := o.CallerUser
	if user == "" {
		if o.Config.Auth == "none" {
			user = "internal"
		} else {
			user = "-"
		}
	}
	o.ActionLog.Record(action, user, o.CallerIP, name, result, extra...)
}

// OpError carries a structured error code and HTTP status matching CoreError.
type OpError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Status  int    `json:"-"`
}

func (e *OpError) Error() string {
	return e.Message
}

// FieldDesc describes one input field in GET /api/v1 (matching registry.py:describe).
type FieldDesc struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Required bool   `json:"required"`
	Default  any    `json:"default"`
	Secret   bool   `json:"secret,omitempty"`
}

// OutputDesc describes one output field in GET /api/v1 (matching registry.py:describe).
type OutputDesc struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// Spec describes a registered operation exposed through /api/v1.
type Spec struct {
	ID      string                                                                      `json:"id"`
	Area    string                                                                      `json:"area"`
	Mode    Mode                                                                        `json:"mode"`
	Summary string                                                                      `json:"summary"`
	Inputs  []FieldDesc                                                                 `json:"inputs"`
	Outputs []OutputDesc                                                                `json:"outputs"`
	Errors  []string                                                                    `json:"errors"`
	Private bool                                                                        `json:"-"` // only for the server itself, not in the API
	Handler func(ctx context.Context, op OpContext, input json.RawMessage) (any, error) `json:"-"`
}

// Registry stores registered core operations.
type Registry struct {
	mu  sync.RWMutex
	ops map[string]Spec
}

// NewRegistry returns an empty Registry.
func NewRegistry() *Registry {
	return &Registry{ops: make(map[string]Spec)}
}

// Register adds an operation to the registry, panicking on duplicate IDs.
func (r *Registry) Register(spec Spec) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.ops[spec.ID]; exists {
		panic(fmt.Sprintf("duplicate operation: %s", spec.ID))
	}
	if spec.Area == "" {
		spec.Area, _, _ = strings.Cut(spec.ID, ".")
	}
	if spec.Inputs == nil {
		spec.Inputs = []FieldDesc{}
	}
	if spec.Outputs == nil {
		spec.Outputs = []OutputDesc{}
	}
	if spec.Errors == nil {
		spec.Errors = []string{}
	}
	r.ops[spec.ID] = spec
}

// Get returns an operation spec by ID.
func (r *Registry) Get(id string) (Spec, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	spec, ok := r.ops[id]
	return spec, ok
}

// List returns all registered operations sorted by ID.
func (r *Registry) List() []Spec {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Spec, 0, len(r.ops))
	for _, spec := range r.ops {
		out = append(out, spec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Execute runs an operation by ID.
func (r *Registry) Execute(ctx context.Context, id string, op OpContext, input json.RawMessage) (any, error) {
	spec, ok := r.Get(id)
	if !ok {
		return nil, &OpError{
			Code:    "not_found",
			Message: fmt.Sprintf("unknown operation: %s", id),
			Status:  404,
		}
	}
	if len(input) == 0 {
		input = json.RawMessage(`{}`)
	}
	out, err := spec.Handler(ctx, op, input)
	if err != nil {
		err = helperFailed(err)
		if known, ok := err.(*OpError); ok {
			log.Printf("op=%s code=%s status=%d: %s", id, known.Code, known.Status, known.Message)
		} else {
			log.Printf("ERROR op=%s: %v", id, err)
		}
		return nil, err
	}
	return out, nil
}

// Public are the operations the API offers, sorted by ID.
func (r *Registry) Public() []Spec {
	return slices.DeleteFunc(r.List(), func(s Spec) bool { return s.Private })
}

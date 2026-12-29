package ui

import (
	"context"
	"errors"
	"strings"
	"time"

	"wintray/internal/core"
	"wintray/internal/vpn/wire"
)

// This file gives the PC its own key and moves the VPN into this app. It has no Windows calls,
// so every way it can go is tested. The service goes back to the old connection by itself
// whenever this does not reach the end.

// oldState is what became of the connection the PC had before.
type oldState int

const (
	oldUntouched oldState = iota // it was never stopped
	oldNone                      // there was none
	oldBack                      // the server answered through it again
	oldStarted                   // it was started again, but there is no way to ask through it
	oldSilent                    // it was started again, but nothing answered yet
	oldOff                       // the connection of the person's file did not work, so it is off again
	oldKept                      // nor did it here, and the VPN that it was to replace is back
	oldOpen                      // the service is still finding out which key the server uses
)

type vpnResult struct {
	reply   *core.VPNReply
	status  *wire.Status
	err     error
	old     oldState
	offline bool // the server was not reached, and nothing was changed
}

var (
	errCancelled = errors.New("You cancelled it.")
	errDeclined  = errors.New("You did not allow it.")
	errTooLate   = errors.New("The question was open for too long, so the server forgot the new key.")
	errOpen      = errors.New("The VPN is still finding out which key the server uses. It goes on by itself.")
)

type vpnJob struct {
	ask     func(wire.Request) (wire.Response, error) // the service
	ensure  func() error                              // puts the service there when it is not
	prepare func(context.Context, string) (*core.VPNReply, error)
	confirm func(context.Context, *core.VPNReply, string) error
	reach   func(context.Context) error // asks the server through the old connection; nil: not possible

	agreed  *wire.Settings // what the person saw before saying yes; nil: nothing yet
	service bool           // the service knows what was agreed, and compares by itself

	step      func(stepID)
	question  func(context.Context, askKind, *wire.Settings, []string) bool
	replacing func() // the old connection is about to stop
	final     func() // from here on it cannot be cancelled
	settling  func() // it failed; the old connection is coming back

	pause, limit, answer, settle, back time.Duration
}

// defaults fills in the waiting times and the calls nobody asked for.
func (j *vpnJob) defaults() {
	for d, v := range map[*time.Duration]time.Duration{
		&j.pause: time.Second, &j.limit: 3 * time.Minute, &j.settle: 90 * time.Second, &j.back: 30 * time.Second,
		&j.answer: 8 * time.Minute, // the server keeps a prepared key for ten
	} {
		if *d == 0 {
			*d = v
		}
	}
	for _, f := range []*func(){&j.replacing, &j.final, &j.settling} {
		if *f == nil {
			*f = func() {}
		}
	}
}

func rest(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// request sends one message to the service and turns a no into an error.
var errReplace = errors.New("This PC already has a VPN connection here.")

// bring hands a file to the service and waits for the first answer of its server. Without one the service goes back to what
// was there. It gives errReplace when that is a VPN and nobody said yet that it may go.
func bring(ask func(wire.Request) (wire.Response, error), file wire.Request, sent, wait func()) vpnResult {
	if now, err := ask(wire.Request{Op: wire.OpStatus}); err == nil && now.Status.There() && !file.Replace {
		return vpnResult{err: errReplace, old: oldUntouched}
	}
	if _, err := ask(file); err != nil {
		return vpnResult{err: err, old: oldUntouched}
	}
	sent()
	res := vpnResult{err: errors.New("The server did not answer."), old: oldOff}
	for end := time.Now().Add(time.Minute); ; wait() {
		now, err := ask(wire.Request{Op: wire.OpStatus})
		switch {
		case err == nil && now.Status.GaveUp && now.Status.There():
			res.old = oldKept
			return res
		case err == nil && !now.Status.There():
			return res
		case err == nil && serverThere(now.Status):
			return vpnResult{status: now.Status}
		case time.Now().After(end): // the service gives up by itself after half a minute, so something is wrong with it
			_, _ = ask(wire.Request{Op: wire.OpDown})
			return res
		}
	}
}

// letGo switches the VPN off if it is wanted. Without the service there is nothing to let go of.
func letGo(ask func(wire.Request) (wire.Response, error)) error {
	now, err := ask(wire.Request{Op: wire.OpStatus})
	if err != nil || now.Status == nil || !now.Status.Want {
		return nil
	}
	_, err = ask(wire.Request{Op: wire.OpDown})
	return err
}

func (j *vpnJob) request(r wire.Request) (wire.Response, error) {
	out, err := j.ask(r)
	if err == nil && out.Error != "" {
		err = errors.New(out.Error)
	}
	return out, err
}

func (j *vpnJob) run(ctx context.Context) vpnResult {
	j.defaults()
	reply, key, res := j.ready(ctx)
	if res.err != nil {
		if ctx.Err() != nil {
			res.err, res.offline = errCancelled, false
		}
		return res
	}
	return j.test(ctx, reply, key)
}

// ready does everything that leaves the old connection alone.
func (j *vpnJob) ready(ctx context.Context) (*core.VPNReply, string, vpnResult) {
	no := func(err error) (*core.VPNReply, string, vpnResult) { return nil, "", vpnResult{err: err} }
	j.step(stepInstalled)
	if err := j.ensure(); err != nil {
		return no(err)
	}
	if ctx.Err() != nil {
		return no(errCancelled)
	}
	j.step(stepKey)
	made, err := j.request(wire.Request{Op: wire.OpNewKey})
	if err != nil {
		return no(err)
	}
	one, stop := context.WithTimeout(ctx, time.Minute)
	reply, err := j.prepare(one, made.PublicKey)
	stop()
	if err != nil {
		var said *core.VPNError
		var cert *core.CertError
		return nil, "", vpnResult{err: err, offline: !errors.As(err, &said) && !errors.As(err, &cert)}
	}
	at := time.Now()
	if err := reply.Settings.Validate(); err != nil {
		return no(errors.New("The server sent VPN settings that are not valid: " + err.Error() + "."))
	}
	asked := false
	want := func(kind askKind, wider []string) error {
		if asked {
			return nil
		}
		if asked = j.question(ctx, kind, &reply.Settings, wider); !asked {
			return errDeclined
		}
		if time.Since(at) > j.answer {
			return errTooLate
		}
		return nil
	}
	switch {
	case j.service:
	case j.agreed == nil:
		err = want(askRoute, nil)
	default:
		if wider := reply.Settings.Wider(j.agreed, j.agreed); len(wider) > 0 {
			err = want(askWider, wider)
		}
	}
	if err != nil {
		return no(err)
	}
	if ctx.Err() != nil {
		return no(errCancelled)
	}
	out, err := j.request(wire.Request{Op: wire.OpSwitch, Settings: &reply.Settings})
	if err == nil && len(out.Wider) > 0 {
		if err = want(askWider, out.Wider); err == nil && ctx.Err() == nil {
			_, err = j.request(wire.Request{Op: wire.OpSwitch, Settings: &reply.Settings, Widen: true})
		} else if err == nil {
			err = errCancelled
		}
	}
	if err != nil {
		return no(err)
	}
	return reply, made.PublicKey, vpnResult{}
}

// test waits until the service has tried the new connection, and has the server confirm it.
func (j *vpnJob) test(ctx context.Context, reply *core.VPNReply, key string) vpnResult {
	j.step(stepTested)
	j.replacing()
	work, stop := context.WithTimeout(ctx, j.limit)
	defer stop()
	end := time.Now().Add(j.limit)
	// The server may take the key although its answer gets lost. So once the confirmation is
	// sent, a cancel no longer goes back to the old key: that one may have ended.
	confirmed, sent, sawOld := false, false, false
	var why error
	for why == nil {
		if rest(work, j.pause); sent {
			if time.Sleep(j.pause); time.Now().After(end) {
				break
			}
		} else if work.Err() != nil {
			break
		}
		now, err := j.ask(wire.Request{Op: wire.OpStatus})
		if err != nil || now.Status == nil {
			continue
		}
		sawOld = sawOld || now.Status.Old != ""
		switch now.Status.Phase {
		case "prepared", "testing", "restoring", "undecided":
		case "confirming":
			if !confirmed {
				sent = true
				j.final()
				one, done := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
				err = j.confirm(one, reply, key)
				done()
				var no *core.VPNError
				switch {
				case err == nil:
					confirmed = true
					// When this is lost the service finds out by itself which key works (undecided).
					_, _ = j.ask(wire.Request{Op: wire.OpConfirm})
				case errors.As(err, &no):
					sent, why = false, err
				}
			} else {
				// The server already has the new key; never confirm again, just
				// keep telling the service to move on until it leaves "confirming".
				sent = true
				_, _ = j.ask(wire.Request{Op: wire.OpConfirm})
			}
		default:
			if now.Status.Phase == "active" && (confirmed || own(now.Status)) {
				return j.finish(reply, now.Status)
			}
			why = errors.New(reason(now.Status.Message))
		}
	}
	switch {
	case why != nil:
	case sent:
		why = errOpen
	case ctx.Err() != nil:
		why = errCancelled
	default:
		why = errors.New("The new connection was not ready in time.")
	}
	return j.settled(reply, why, sent, sawOld)
}

// own reports whether the service says that the PC's own new key is in use.
func own(s *wire.Status) bool { return strings.HasPrefix(s.Message, "Connected with") }

// reason is the service's sentence without what it says about the old connection: that is
// checked here and said in its own words.
func reason(message string) string {
	if s := strings.TrimSpace(strings.TrimSuffix(message, "The old connection comes back.")); s != "" {
		return s
	}
	return "The new connection did not work."
}

// finish waits a moment until the old connection no longer starts with Windows. The service
// keeps trying when that takes longer.
func (j *vpnJob) finish(reply *core.VPNReply, st *wire.Status) vpnResult {
	if st.Old != "" {
		j.step(stepOld)
		for end := time.Now().Add(15 * j.pause); !st.OldDone && time.Now().Before(end); time.Sleep(j.pause) {
			if r, err := j.ask(wire.Request{Op: wire.OpStatus}); err == nil && r.Status != nil {
				st = r.Status
			}
		}
	}
	return vpnResult{reply: reply, status: st}
}

// settled goes back to the old connection and looks whether it is really there.
func (j *vpnJob) settled(reply *core.VPNReply, why error, sent, sawOld bool) vpnResult {
	j.settling()
	calm := false
	for end := time.Now().Add(j.settle); !calm && time.Now().Before(end); time.Sleep(j.pause) {
		r, err := j.ask(wire.Request{Op: wire.OpStatus})
		if err != nil || r.Status == nil {
			continue
		}
		sawOld = sawOld || r.Status.Old != ""
		switch r.Status.Phase {
		case "testing", "confirming":
			if !sent {
				_, _ = j.ask(wire.Request{Op: wire.OpRefuse}) // asked again on the next look
			}
		case "active", "idle":
			if own(r.Status) && sent {
				return j.finish(reply, r.Status)
			}
			calm, sawOld = true, sawOld || r.Status.Phase == "active"
			if why == errOpen {
				why = errors.New(reason(r.Status.Message))
			}
		case "undecided":
			return vpnResult{err: why, old: oldOpen}
		}
	}
	switch {
	case !calm:
		return vpnResult{err: why, old: oldSilent}
	case j.reach == nil && sawOld:
		return vpnResult{err: why, old: oldStarted}
	case j.reach == nil:
		return vpnResult{err: why, old: oldNone}
	}
	for end := time.Now().Add(j.back); ; time.Sleep(j.pause) {
		one, stop := context.WithTimeout(context.Background(), 5*time.Second)
		err := j.reach(one)
		stop()
		if err == nil {
			return vpnResult{err: why, old: oldBack}
		}
		if !time.Now().Before(end) {
			return vpnResult{err: why, old: oldSilent}
		}
	}
}

// look is what the server says about this PC before anything starts.
type look struct {
	kind     lookKind
	why      string
	cert     string
	status   *core.Status
	settings *wire.Settings
}

type lookKind int

const (
	lookFine    lookKind = iota
	lookOffline          // no answer
	lookOutside          // it answers, but this PC does not come through its VPN
	lookRefused          // the token is no longer accepted
	lookScope            // the token may not manage this PC
	lookCert             // the certificate is not trusted
	lookNo               // the server says no for another reason
)

type looker interface {
	Check(context.Context) (*core.Status, error)
	VPNSettings(context.Context) (*core.VPNReply, error)
}

// lookAt asks for the status and this PC's VPN settings. Neither changes anything.
func lookAt(ctx context.Context, c looker) look {
	st, err := c.Check(ctx)
	var cert *core.CertError
	switch {
	case errors.Is(err, core.ErrRefused):
		return look{kind: lookRefused}
	case errors.As(err, &cert):
		return look{kind: lookCert, cert: cert.SHA256}
	case err != nil:
		return look{kind: lookOffline, why: err.Error()}
	case st.Me.Scope != "manage":
		return look{kind: lookScope, status: st}
	}
	reply, err := c.VPNSettings(ctx)
	var no *core.VPNError
	switch {
	case errors.As(err, &no) && no.Status == 401:
		return look{kind: lookRefused}
	case errors.As(err, &no) && no.Status == 403:
		return look{kind: lookOutside, status: st}
	case errors.As(err, &no):
		return look{kind: lookNo, status: st, why: no.Text}
	case err != nil:
		return look{kind: lookOffline, status: st, why: err.Error()}
	}
	if err := reply.Settings.Validate(); err != nil {
		return look{kind: lookNo, status: st, why: "The server sent VPN settings that are not valid: " + err.Error() + "."}
	}
	return look{kind: lookFine, status: st, settings: &reply.Settings}
}

// serverThere says whether the server answers through the VPN, also while it is not known yet where the internet goes.
func serverThere(st *wire.Status) bool {
	return st != nil && st.Phase == "active" && st.Want && (st.Connected || st.Waiting && st.Handshake != 0)
}

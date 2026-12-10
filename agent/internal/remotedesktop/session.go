// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package remotedesktop

import (
	"context"
	"errors"
	"io"
	"log"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/VuteTech/Bor/agent/internal/remoteshell"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// Refusal codes of the agent.
const (
	RefusedDisabled   = "disabled_on_node"
	RefusedConsent    = "not_approved"
	RefusedBusy       = "busy"
	RefusedLocked     = "locked"
	RefusedNotWayland = "not_wayland"
)

const (
	defaultMaxDuration = time.Hour
	// lockPoll is how often the lock state of the shown session is read
	// when no change was announced.
	lockPoll    = 15 * time.Second
	goodbyeWait = 2 * time.Second
	// maxRects bounds the rectangles of one frame: a full screen of the
	// largest size in single tiles stays far below it.
	maxRects = 4096
	// maxInputPerSecond bounds the operator's input events. A mouse
	// reports a few hundred positions a second at most.
	maxInputPerSecond = 500
)

var sessionIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Stream is the agent's end of the RemoteDesktop stream.
type Stream interface {
	Send(*pb.RemoteDesktopAgentFrame) error
	Recv() (*pb.RemoteDesktopServerFrame, error)
}

// Options configure a Runner.
type Options struct {
	// Enabled false refuses every session.
	Enabled bool
	// MinConsent is the node's own floor; a desktop session always asks
	// the user, whatever is configured.
	MinConsent pb.RemoteShellConsent
	// MaxDuration caps a session whatever the server allows; 0 leaves it
	// to the server.
	MaxDuration time.Duration
	// AllowControl false keeps every session to viewing.
	AllowControl bool
	// ControlApproved reports whether the request a session runs under
	// asked the user for control. Nil means no.
	ControlApproved func(requestID string) bool
	// Approved returns the desktop session whose user allowed the
	// request a session runs under. Nil refuses every session.
	Approved func(requestID string) (remoteshell.DesktopSession, bool)
	// Current returns the state of a desktop session now; false when it
	// is gone.
	Current func(sessionID string) (remoteshell.DesktopSession, bool)
	// StartHelper starts the helper process in the desktop session and
	// returns the link to it. Closing the link ends the helper.
	StartHelper func(s *remoteshell.DesktopSession) (io.ReadWriteCloser, error)
	// Session tells the logged-in users that a session runs; end lets
	// them end it. It returns the function that tells them the session
	// ended. May be nil.
	Session func(start *pb.RemoteShellStart, consent pb.RemoteShellConsent, control bool, end func(reason string)) (ended func())
	// Asking is called before the desktop asks the user its own
	// question; the returned function is called when the session has
	// started or will not start. May be nil.
	Asking func(requestID string) (answered func())
	// Declined records that the user refused the desktop's own question.
	// May be nil.
	Declined func(requestID, user string)
	// LockChanges calls onChange whenever a session of the node is
	// locked or unlocked, until ctx is done. May be nil.
	LockChanges func(ctx context.Context, onChange func())
}

// Runner runs one desktop session at a time.
type Runner struct {
	opts Options
	busy atomic.Bool
}

// NewRunner creates a Runner.
func NewRunner(opts Options) *Runner { //nolint:gocritic // options are passed once
	return &Runner{opts: opts}
}

type lockedStream struct {
	mu sync.Mutex
	Stream
}

func (s *lockedStream) send(f *pb.RemoteDesktopAgentFrame) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Send(f)
}

func (s *lockedStream) refuse(code, message string) {
	_ = s.send(&pb.RemoteDesktopAgentFrame{Frame: &pb.RemoteDesktopAgentFrame_Refused{
		Refused: &pb.RemoteDesktopRefused{Code: code, Message: message},
	}})
}

// Run serves the session of a start command over stream and returns when
// it has ended. Every refusal and every end is reported to the server
// and written to the log.
func (r *Runner) Run(ctx context.Context, start *pb.RemoteDesktopStart, raw Stream) {
	id := start.GetSessionId()
	if !sessionIDPattern.MatchString(id) {
		log.Printf("remote desktop: ignoring a start command with a malformed session id")
		return
	}
	stream := &lockedStream{Stream: raw}
	if err := stream.send(&pb.RemoteDesktopAgentFrame{Frame: &pb.RemoteDesktopAgentFrame_Hello{
		Hello: &pb.RemoteDesktopHello{SessionId: id},
	}}); err != nil {
		log.Printf("remote desktop: session %s: %v", id, err)
		return
	}
	who := start.GetRequestedBy()
	refuse := func(code, message string) {
		log.Printf("remote desktop: session %s requested by %q refused: %s", id, who, message)
		stream.refuse(code, message)
	}
	if !r.opts.Enabled {
		refuse(RefusedDisabled, "desktop assistance is disabled in the agent's configuration")
		return
	}
	if r.opts.Approved == nil || r.opts.Current == nil || r.opts.StartHelper == nil {
		refuse(RefusedUnavailable, "this node cannot show a screen")
		return
	}
	approvedIn, ok := r.opts.Approved(start.GetRequestId())
	if !ok {
		refuse(RefusedConsent, "no user of this node has allowed the session")
		return
	}
	// The screen that is shown belongs to the user who allowed it, and
	// only while they sit in front of it.
	session, ok := r.opts.Current(approvedIn.ID)
	switch {
	case !ok || session.UID != approvedIn.UID:
		refuse(RefusedConsent, "the user who allowed the session is no longer logged in")
		return
	case !session.Wayland:
		refuse(RefusedNotWayland, "the desktop session does not run on Wayland")
		return
	case session.Locked || !session.Active:
		refuse(RefusedLocked, "the screen is locked")
		return
	}
	if !r.busy.CompareAndSwap(false, true) {
		refuse(RefusedBusy, "another desktop session is open on this node")
		return
	}
	defer r.busy.Store(false)

	if r.opts.Asking != nil {
		// Put back in any case; a session that started has shown its
		// own notice by then.
		defer r.opts.Asking(start.GetRequestId())()
	}
	link, err := r.opts.StartHelper(&session)
	if err != nil {
		log.Printf("remote desktop: session %s: starting the helper: %v", id, err)
		refuse(RefusedStartFailed, "the helper could not be started")
		return
	}
	defer func() { _ = link.Close() }()
	consent := remoteshell.EffectiveConsent(start.GetConsent(), max(r.opts.MinConsent, pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_APPROVAL))
	began := time.Now()
	reason, received := r.relay(ctx, start, stream, link, &session, consent)
	if reason == "" {
		// Refused; already reported.
		return
	}
	_ = link.Close()
	if err := stream.send(&pb.RemoteDesktopAgentFrame{Frame: &pb.RemoteDesktopAgentFrame_Exit{
		Exit: &pb.RemoteDesktopExit{Reason: reason},
	}}); err == nil {
		if half, isHalf := raw.(interface{ CloseSend() error }); isHalf {
			_ = half.CloseSend()
		}
		select {
		case <-received:
		case <-time.After(goodbyeWait):
		}
	}
	log.Printf("remote desktop: session %s of %q ended after %s: %s", id, who, time.Since(began).Round(time.Second), reason)
}

// relay passes frames between the helper and the stream until the
// session ends, and returns why; "" when the helper refused to start.
// received is closed when the stream has nothing more to deliver.
func (r *Runner) relay(ctx context.Context, start *pb.RemoteDesktopStart, stream *lockedStream, link io.ReadWriter, session *remoteshell.DesktopSession, consent pb.RemoteShellConsent) (reason string, received <-chan struct{}) {
	id, who := start.GetSessionId(), start.GetRequestedBy()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	receiveDone := make(chan struct{})

	var linkMu sync.Mutex
	toHelper := func(m *pb.RemoteDesktopServerFrame) error {
		linkMu.Lock()
		defer linkMu.Unlock()
		return WriteMessage(link, m)
	}
	// The helper gets what it needs to know and nothing about who asks.
	linkMu.Lock()
	// Control is asked of the desktop only when the server asks for it,
	// the node allows it and the user allowed a request that named it.
	askControl := start.GetControl() && r.opts.AllowControl && r.opts.ControlApproved != nil && r.opts.ControlApproved(start.GetRequestId())
	var control atomic.Bool
	err := WriteMessage(link, &pb.RemoteDesktopStart{
		SessionId: id, Consent: consent, Control: askControl,
		MaxFps: start.GetMaxFps(), Quality: start.GetQuality(), MaxSide: start.GetMaxSide(),
	})
	linkMu.Unlock()
	if err != nil {
		log.Printf("remote desktop: session %s: %v", id, err)
		stream.refuse(RefusedStartFailed, "the helper could not be started")
		close(receiveDone)
		return "", receiveDone
	}

	end := make(chan string, 4)
	finish := func(why string) {
		select {
		case end <- why:
		default:
		}
	}
	// From the server: acknowledgements and input for the helper, and
	// the close.
	go func() {
		defer close(receiveDone)
		limiter := newInputLimiter(maxInputPerSecond)
		for {
			in, rerr := stream.Recv()
			if rerr != nil {
				if !errors.Is(rerr, io.EOF) {
					finish("server_disconnected")
				}
				return
			}
			switch f := in.GetFrame().(type) {
			case *pb.RemoteDesktopServerFrame_Ack:
				if toHelper(&pb.RemoteDesktopServerFrame{Frame: f}) != nil {
					return
				}
			case *pb.RemoteDesktopServerFrame_Input:
				// Dropped unless the user gave the operator control;
				// malformed and excessive input goes no further.
				if !control.Load() || !ValidInput(f.Input) || !limiter.allow(f.Input, time.Now()) {
					continue
				}
				if toHelper(&pb.RemoteDesktopServerFrame{Frame: f}) != nil {
					return
				}
			case *pb.RemoteDesktopServerFrame_Close:
				finish("closed")
			}
		}
	}()
	// From the helper: everything it says is checked before it travels.
	fromHelper := make(chan *pb.RemoteDesktopAgentFrame)
	go func() {
		defer close(fromHelper)
		for {
			out := &pb.RemoteDesktopAgentFrame{}
			if ReadMessage(link, out) != nil {
				return
			}
			select {
			case fromHelper <- out:
			case <-ctx.Done():
				return
			}
		}
	}()

	maxDuration := limit(start.GetMaxDurationSeconds(), defaultMaxDuration)
	if r.opts.MaxDuration > 0 && r.opts.MaxDuration < maxDuration {
		maxDuration = r.opts.MaxDuration
	}
	deadline := time.NewTimer(maxDuration + portalTimeout)
	defer deadline.Stop()
	lockChanged := make(chan struct{}, 1)
	if r.opts.LockChanges != nil {
		go r.opts.LockChanges(ctx, func() {
			select {
			case lockChanged <- struct{}{}:
			default:
			}
		})
	}
	poll := time.NewTicker(lockPoll)
	defer poll.Stop()

	started := false
	var ended func()
	defer func() {
		if ended != nil {
			ended()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return "agent_stopping", receiveDone
		case why := <-end:
			return why, receiveDone
		case <-deadline.C:
			return "max_duration", receiveDone
		case <-lockChanged:
		case <-poll.C:
		case out, open := <-fromHelper:
			if !open {
				if !started {
					log.Printf("remote desktop: session %s: the helper ended before it showed a screen", id)
					stream.refuse(RefusedStartFailed, "the helper ended before it showed a screen")
					return "", receiveDone
				}
				return "error", receiveDone
			}
			switch f := out.GetFrame().(type) {
			case *pb.RemoteDesktopAgentFrame_Refused:
				if started {
					return "error", receiveDone
				}
				code, message := word(f.Refused.GetCode()), clean(f.Refused.GetMessage(), 200)
				log.Printf("remote desktop: session %s requested by %q refused: %s (%s)", id, who, code, message)
				// The refusal goes first: the report that the request
				// was declined ends the session on the server too, and
				// the operator should read why, not just that it ended.
				stream.refuse(code, message)
				if code == RefusedDeclined && r.opts.Declined != nil {
					r.opts.Declined(start.GetRequestId(), session.User)
				}
				return "", receiveDone
			case *pb.RemoteDesktopAgentFrame_Started:
				if started {
					continue
				}
				started = true
				deadline.Reset(maxDuration)
				granted := askControl && f.Started.GetControl()
				control.Store(granted)
				if r.opts.Session != nil {
					ended = r.opts.Session(&pb.RemoteShellStart{
						SessionId: id, RequestId: start.GetRequestId(), RequestedBy: who, Reason: start.GetReason(),
					}, consent, granted, finish)
				}
				access := "view only"
				switch {
				case granted:
					access = "with control"
				case askControl:
					access = "view only, the user did not allow control"
				}
				log.Printf("remote desktop: session %s started for %q on the screen of %s, %s (reason: %q)", id, who, session.User, access, start.GetReason())
				f.Started.Consent, f.Started.Desktop, f.Started.Control = consent, clean(f.Started.GetDesktop(), 32), granted
				if stream.send(out) != nil {
					return "server_disconnected", receiveDone
				}
			case *pb.RemoteDesktopAgentFrame_Picture:
				if !started || len(f.Picture.GetRects()) > maxRects {
					return "error", receiveDone
				}
				if stream.send(out) != nil {
					return "server_disconnected", receiveDone
				}
			case *pb.RemoteDesktopAgentFrame_Exit:
				if !started {
					stream.refuse(RefusedStartFailed, clean(f.Exit.GetMessage(), 200))
					return "", receiveDone
				}
				if why := word(f.Exit.GetReason()); why != "" {
					return why, receiveDone
				}
				return "error", receiveDone
			}
			continue
		}
		// The screen is shown only while its user sits in front of it.
		if now, ok := r.opts.Current(session.ID); !ok || now.Locked || !now.Active {
			if !started {
				stream.refuse(RefusedLocked, "the screen was locked")
				return "", receiveDone
			}
			return "locked", receiveDone
		}
	}
}

func limit(seconds int32, fallback time.Duration) time.Duration {
	if seconds <= 0 {
		return fallback
	}
	return time.Duration(seconds) * time.Second
}

// word keeps a machine-readable code as lower-case letters and
// underscores; what the helper sends is not trusted.
func word(s string) string {
	if len(s) > 32 {
		s = s[:32]
	}
	return strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || r == '_' {
			return r
		}
		return -1
	}, s)
}

// clean keeps printable text of at most n characters.
func clean(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == utf8.RuneError {
			return ' '
		}
		return r
	}, s)
	if utf8.RuneCountInString(s) > n {
		s = string([]rune(s)[:n])
	}
	return s
}

// LibraryInstalled reports whether the PipeWire client library is on the
// node, without loading it into the calling process.
func LibraryInstalled() bool {
	for _, pattern := range []string{
		"/usr/lib64/", "/usr/lib/", "/usr/lib/*-linux-gnu/", "/lib64/", "/lib/*-linux-gnu/",
	} {
		if found, err := filepath.Glob(pattern + pipewireLibrary); err == nil && len(found) > 0 {
			return true
		}
	}
	return false
}

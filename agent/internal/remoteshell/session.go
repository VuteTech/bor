// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package remoteshell runs the terminal sessions an operator opens on
// this node from the Bor console. A session is a root shell on a
// pseudo-terminal, relayed over a gRPC stream to the server; the node's
// own configuration can switch the feature off, demand a stricter consent
// than the server asks for and cap the length of a session.
package remoteshell

import (
	"context"
	"io"
	"log"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

const (
	defaultMaxDuration = time.Hour
	defaultIdleTimeout = 15 * time.Minute
	// outputChunk is the most terminal output sent in one frame.
	outputChunk = 32 * 1024
	// drainWait is how long the last output of an exited shell is waited
	// for before the session is reported as ended.
	drainWait = 500 * time.Millisecond
	// goodbyeWait is how long the server gets to close the stream after
	// the exit was sent, so the connection is not torn down under it.
	goodbyeWait = 5 * time.Second
)

// Causes of a refusal, as sent to the server.
const (
	RefusedDisabled = "disabled_on_node"
	RefusedConsent  = "not_approved"
	RefusedBusy     = "busy"
	RefusedStart    = "start_failed"
)

var sessionIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Stream is the agent's side of the RemoteShell RPC.
type Stream interface {
	Send(*pb.RemoteShellAgentFrame) error
	Recv() (*pb.RemoteShellServerFrame, error)
}

// Terminal is a running shell on a pseudo-terminal.
type Terminal interface {
	io.Reader
	io.Writer
	Resize(cols, rows uint16) error
	// Wait blocks until the shell process exits and returns its exit
	// code.
	Wait() int
	// Close ends the shell and everything it left running.
	Close() error
}

// Options configure a Runner.
type Options struct {
	// Enabled false refuses every session.
	Enabled bool
	// MinConsent is the least restrictive consent this node accepts;
	// unspecified accepts what the server asks for.
	MinConsent pb.RemoteShellConsent
	// MaxDuration caps a session whatever the server allows; 0 leaves it
	// to the server.
	MaxDuration time.Duration
	// Start opens the shell.
	Start func(sessionID string, cols, rows uint16) (term Terminal, shell string, err error)
	// Approved reports whether a user of the node allowed the access
	// request a session runs under. Nil refuses every session that needs
	// an approval.
	Approved func(requestID string) bool
	// Session tells the logged-in users that a session runs under the
	// given consent; end lets them end it. It returns the function that
	// tells them the session ended. May be nil.
	Session func(start *pb.RemoteShellStart, consent pb.RemoteShellConsent, end func(reason string)) (ended func())
}

// Runner runs one session at a time.
type Runner struct {
	opts Options
	busy atomic.Bool
}

// NewRunner creates a Runner.
func NewRunner(opts Options) *Runner {
	return &Runner{opts: opts}
}

// Capability is what the node reports about its remote shell support.
func (r *Runner) Capability() *pb.RemoteShellCapability {
	return &pb.RemoteShellCapability{
		Enabled:            r.opts.Enabled,
		MinConsent:         r.opts.MinConsent,
		MaxDurationSeconds: int32(r.opts.MaxDuration / time.Second), //nolint:gosec // a configured duration of hours
	}
}

// EffectiveConsent is the stricter of what the server asks and what the
// node demands. A request without a consent is treated as the strictest
// the server can mean, approval.
func EffectiveConsent(asked, minimum pb.RemoteShellConsent) pb.RemoteShellConsent {
	if asked == pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_UNSPECIFIED {
		asked = pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_APPROVAL
	}
	if minimum > asked {
		return minimum
	}
	return asked
}

// lockedStream serializes Send: a gRPC stream allows one sender.
type lockedStream struct {
	mu sync.Mutex
	Stream
}

func (s *lockedStream) send(f *pb.RemoteShellAgentFrame) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Send(f)
}

func (s *lockedStream) refuse(code, message string) {
	_ = s.send(&pb.RemoteShellAgentFrame{Frame: &pb.RemoteShellAgentFrame_Refused{
		Refused: &pb.RemoteShellRefused{Code: code, Message: message},
	}})
}

// Run serves the session of a start command over stream and returns when
// it has ended. Every refusal and every end is reported to the server
// and written to the log.
func (r *Runner) Run(ctx context.Context, start *pb.RemoteShellStart, raw Stream) {
	id := start.GetSessionId()
	if !sessionIDPattern.MatchString(id) {
		log.Printf("remote shell: ignoring a start command with a malformed session id")
		return
	}
	stream := &lockedStream{Stream: raw}
	if err := stream.send(&pb.RemoteShellAgentFrame{Frame: &pb.RemoteShellAgentFrame_Hello{
		Hello: &pb.RemoteShellHello{SessionId: id},
	}}); err != nil {
		log.Printf("remote shell: session %s: %v", id, err)
		return
	}
	who := start.GetRequestedBy()
	refuse := func(code, message string) {
		log.Printf("remote shell: session %s requested by %q refused: %s", id, who, message)
		stream.refuse(code, message)
	}
	if !r.opts.Enabled {
		refuse(RefusedDisabled, "the remote shell is disabled in the agent's configuration")
		return
	}
	consent := EffectiveConsent(start.GetConsent(), r.opts.MinConsent)
	if consent >= pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_APPROVAL &&
		(r.opts.Approved == nil || !r.opts.Approved(start.GetRequestId())) {
		refuse(RefusedConsent, "no user of this node has allowed the session")
		return
	}
	if !r.busy.CompareAndSwap(false, true) {
		refuse(RefusedBusy, "another remote shell session is open on this node")
		return
	}
	defer r.busy.Store(false)

	cols, rows := clampSize(start.GetCols(), 80, 500), clampSize(start.GetRows(), 24, 200)
	term, shell, err := r.opts.Start(id, cols, rows)
	if err != nil {
		log.Printf("remote shell: session %s: starting the shell: %v", id, err)
		refuse(RefusedStart, "the shell could not be started")
		return
	}
	// A user of the node can end the session from the notice.
	local := make(chan string, 1)
	if r.opts.Session != nil {
		endLocal := func(why string) {
			select {
			case local <- why:
			default:
			}
		}
		if ended := r.opts.Session(start, consent, endLocal); ended != nil {
			defer ended()
		}
	}
	log.Printf("remote shell: session %s started for %q (reason: %q, consent: %s)", id, who, start.GetReason(), consentName(consent))
	began := time.Now()
	reason, code, received := r.relay(ctx, start, stream, term, shell, consent, local)
	_ = term.Close()
	if err := stream.send(&pb.RemoteShellAgentFrame{Frame: &pb.RemoteShellAgentFrame_Exit{
		Exit: &pb.RemoteShellExit{ExitCode: int32(code), Reason: reason}, //nolint:gosec // an exit status
	}}); err == nil {
		// The caller closes the connection when Run returns; wait for
		// the server to have read the exit and ended the stream.
		if half, ok := raw.(interface{ CloseSend() error }); ok {
			_ = half.CloseSend()
		}
		select {
		case <-received:
		case <-time.After(goodbyeWait):
		}
	}
	log.Printf("remote shell: session %s of %q ended after %s: %s", id, who, time.Since(began).Round(time.Second), reason)
}

// relay moves bytes between the terminal and the stream until the
// session ends, and returns why it ended. received is closed when the
// stream has nothing more to deliver.
func (r *Runner) relay(ctx context.Context, start *pb.RemoteShellStart, stream *lockedStream, term Terminal, shell string, consent pb.RemoteShellConsent, local <-chan string) (reason string, exitCode int, received <-chan struct{}) {
	receiveDone := make(chan struct{})
	if err := stream.send(&pb.RemoteShellAgentFrame{Frame: &pb.RemoteShellAgentFrame_Started{
		Started: &pb.RemoteShellStarted{Shell: shell, Consent: consent},
	}}); err != nil {
		close(receiveDone)
		return "server_disconnected", -1, receiveDone
	}

	maxDuration := limit(start.GetMaxDurationSeconds(), defaultMaxDuration)
	if r.opts.MaxDuration > 0 && r.opts.MaxDuration < maxDuration {
		maxDuration = r.opts.MaxDuration
	}
	idle := limit(start.GetIdleTimeoutSeconds(), defaultIdleTimeout)

	ended := make(chan string, 3)
	end := func(why string) {
		select {
		case ended <- why:
		default:
		}
	}
	activity := make(chan struct{}, 1)

	// Terminal output to the server.
	outputDone := make(chan struct{})
	go func() {
		defer close(outputDone)
		buf := make([]byte, outputChunk)
		for {
			n, rerr := term.Read(buf)
			if n > 0 {
				chunk := append([]byte(nil), buf[:n]...)
				if serr := stream.send(&pb.RemoteShellAgentFrame{Frame: &pb.RemoteShellAgentFrame_Output{Output: chunk}}); serr != nil {
					end("server_disconnected")
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	// Input, resizes and the close request from the server.
	go func() {
		defer close(receiveDone)
		for {
			frame, rerr := stream.Recv()
			if rerr != nil {
				end("server_disconnected")
				return
			}
			switch f := frame.GetFrame().(type) {
			case *pb.RemoteShellServerFrame_Input:
				// A write fails once the shell is gone; keep reading so
				// the end of the stream is seen.
				_, _ = term.Write(f.Input)
				select {
				case activity <- struct{}{}:
				default:
				}
			case *pb.RemoteShellServerFrame_Resize:
				_ = term.Resize(clampSize(f.Resize.GetCols(), 80, 500), clampSize(f.Resize.GetRows(), 24, 200))
			case *pb.RemoteShellServerFrame_Close:
				why := f.Close.GetReason()
				if why == "" {
					why = "closed"
				}
				end(why)
			}
		}
	}()

	exited := make(chan int, 1)
	go func() { exited <- term.Wait() }()

	total := time.NewTimer(maxDuration)
	defer total.Stop()
	idleTimer := time.NewTimer(idle)
	defer idleTimer.Stop()
	for {
		select {
		case code := <-exited:
			// Let the last output reach the server before the exit does.
			select {
			case <-outputDone:
			case <-time.After(drainWait):
			}
			return "shell_exited", code, receiveDone
		case why := <-ended:
			return why, -1, receiveDone
		case why := <-local:
			return why, -1, receiveDone
		case <-activity:
			if !idleTimer.Stop() {
				select {
				case <-idleTimer.C:
				default:
				}
			}
			idleTimer.Reset(idle)
		case <-idleTimer.C:
			return "idle_timeout", -1, receiveDone
		case <-total.C:
			return "max_duration", -1, receiveDone
		case <-ctx.Done():
			return "agent_stopping", -1, receiveDone
		}
	}
}

func limit(seconds int32, fallback time.Duration) time.Duration {
	if seconds <= 0 {
		return fallback
	}
	return time.Duration(seconds) * time.Second
}

func clampSize(v uint32, fallback, highest uint16) uint16 {
	if v == 0 || v > uint32(highest) {
		return fallback
	}
	return uint16(v) //nolint:gosec // v is at most highest
}

func consentName(c pb.RemoteShellConsent) string {
	switch c {
	case pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_SILENT:
		return "silent"
	case pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_NOTIFY:
		return "notify"
	case pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_APPROVAL:
		return "approval"
	case pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_APPROVAL_PASSWORD:
		return "approval_password"
	}
	return "unspecified"
}

// ParseConsent reads the min_consent value of the agent configuration.
// "none" and "" accept whatever the server asks for.
func ParseConsent(s string) (pb.RemoteShellConsent, bool) {
	switch s {
	case "", "none":
		return pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_UNSPECIFIED, true
	case "notify":
		return pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_NOTIFY, true
	case "approval":
		return pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_APPROVAL, true
	case "approval_password":
		return pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_APPROVAL_PASSWORD, true
	}
	return pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_UNSPECIFIED, false
}

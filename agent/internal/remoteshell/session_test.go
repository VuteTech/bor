// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package remoteshell

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

const testID = "0123456789abcdef0123456789abcdef"

// fakeStream is the agent's end of a RemoteShell stream.
type fakeStream struct {
	sent   chan *pb.RemoteShellAgentFrame
	toRecv chan *pb.RemoteShellServerFrame
	closed chan struct{}
	once   sync.Once
}

func newFakeStream() *fakeStream {
	return &fakeStream{
		sent:   make(chan *pb.RemoteShellAgentFrame, 64),
		toRecv: make(chan *pb.RemoteShellServerFrame, 64),
		closed: make(chan struct{}),
	}
}

func (s *fakeStream) Send(f *pb.RemoteShellAgentFrame) error {
	s.sent <- f
	return nil
}

func (s *fakeStream) Recv() (*pb.RemoteShellServerFrame, error) {
	select {
	case f := <-s.toRecv:
		return f, nil
	case <-s.closed:
		return nil, io.EOF
	}
}

// CloseSend stands for the server ending the stream once it saw the exit.
func (s *fakeStream) CloseSend() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

func (s *fakeStream) next(t *testing.T) *pb.RemoteShellAgentFrame {
	t.Helper()
	select {
	case f := <-s.sent:
		return f
	case <-time.After(5 * time.Second):
		t.Fatal("no frame from the agent")
		return nil
	}
}

// fakeTerminal echoes its input in upper case.
type fakeTerminal struct {
	mu      sync.Mutex
	out     chan []byte
	exit    chan int
	size    [2]uint16
	closed  bool
	exitOne sync.Once
}

func newFakeTerminal() *fakeTerminal {
	return &fakeTerminal{out: make(chan []byte, 16), exit: make(chan int, 1)}
}

func (t *fakeTerminal) Read(p []byte) (int, error) {
	b, ok := <-t.out
	if !ok {
		return 0, io.EOF
	}
	return copy(p, b), nil
}

func (t *fakeTerminal) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return 0, errors.New("closed")
	}
	t.out <- []byte(strings.ToUpper(string(p)))
	return len(p), nil
}

func (t *fakeTerminal) Resize(cols, rows uint16) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.size = [2]uint16{cols, rows}
	return nil
}

func (t *fakeTerminal) Wait() int { return <-t.exit }

func (t *fakeTerminal) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.closed {
		t.closed = true
		close(t.out)
		t.exitOne.Do(func() { t.exit <- -1 })
	}
	return nil
}

func (t *fakeTerminal) isClosed() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closed
}

func (t *fakeTerminal) currentSize() [2]uint16 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.size
}

func runSession(t *testing.T, opts Options, start *pb.RemoteShellStart) (*fakeStream, *fakeTerminal, <-chan struct{}) {
	t.Helper()
	term := newFakeTerminal()
	if opts.Start == nil {
		opts.Start = func(string, uint16, uint16) (Terminal, string, error) { return term, "/bin/test", nil }
	}
	stream := newFakeStream()
	done := make(chan struct{})
	go func() {
		defer close(done)
		NewRunner(opts).Run(context.Background(), start, stream)
	}()
	return stream, term, done
}

func waitDone(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the session did not end")
	}
}

func TestRunRefusals(t *testing.T) {
	silent := pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_SILENT
	tests := []struct {
		name  string
		opts  Options
		start *pb.RemoteShellStart
		want  string
	}{
		{"disabled on the node", Options{Enabled: false}, &pb.RemoteShellStart{SessionId: testID, Consent: silent}, RefusedDisabled},
		{"the server asks for approval", Options{Enabled: true},
			&pb.RemoteShellStart{SessionId: testID, Consent: pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_APPROVAL}, RefusedConsent},
		{"the node demands approval", Options{Enabled: true, MinConsent: pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_APPROVAL_PASSWORD},
			&pb.RemoteShellStart{SessionId: testID, Consent: silent}, RefusedConsent},
		{"no consent stated", Options{Enabled: true}, &pb.RemoteShellStart{SessionId: testID}, RefusedConsent},
		{"the shell does not start", Options{Enabled: true, Start: func(string, uint16, uint16) (Terminal, string, error) {
			return nil, "", errors.New("no pty")
		}}, &pb.RemoteShellStart{SessionId: testID, Consent: silent}, RefusedStart},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			started := false
			if tt.opts.Start == nil {
				tt.opts.Start = func(string, uint16, uint16) (Terminal, string, error) {
					started = true
					return newFakeTerminal(), "/bin/test", nil
				}
			}
			stream, _, done := runSession(t, tt.opts, tt.start)
			if hello := stream.next(t).GetHello(); hello.GetSessionId() != testID {
				t.Fatalf("first frame is not the hello: %+v", hello)
			}
			refused := stream.next(t).GetRefused()
			if refused.GetCode() != tt.want {
				t.Fatalf("refused = %+v, want code %q", refused, tt.want)
			}
			waitDone(t, done)
			if started {
				t.Error("a shell was started for a refused session")
			}
		})
	}
}

func TestRunIgnoresMalformedSessionID(t *testing.T) {
	stream, _, done := runSession(t, Options{Enabled: true}, &pb.RemoteShellStart{SessionId: "../../etc", Consent: pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_SILENT})
	waitDone(t, done)
	select {
	case f := <-stream.sent:
		t.Fatalf("unexpected frame %+v", f)
	default:
	}
}

func TestRunSession(t *testing.T) {
	var notified, ended bool
	var mu sync.Mutex
	opts := Options{
		Enabled:    true,
		MinConsent: pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_NOTIFY,
		Session: func(*pb.RemoteShellStart, pb.RemoteShellConsent, func(string)) func() {
			mu.Lock()
			notified = true
			mu.Unlock()
			return func() {
				mu.Lock()
				ended = true
				mu.Unlock()
			}
		},
	}
	stream, term, done := runSession(t, opts, &pb.RemoteShellStart{
		SessionId: testID, RequestedBy: "operator", Reason: "test",
		Consent: pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_SILENT, Cols: 100, Rows: 30,
	})
	stream.next(t) // hello
	started := stream.next(t).GetStarted()
	// The node's minimum turned the silent request into a notice.
	if started.GetShell() != "/bin/test" || started.GetConsent() != pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_NOTIFY {
		t.Fatalf("started = %+v", started)
	}
	mu.Lock()
	if !notified {
		t.Error("the users were not notified")
	}
	mu.Unlock()

	stream.toRecv <- &pb.RemoteShellServerFrame{Frame: &pb.RemoteShellServerFrame_Input{Input: []byte("hello")}}
	if got := stream.next(t).GetOutput(); string(got) != "HELLO" {
		t.Fatalf("output = %q", got)
	}
	stream.toRecv <- &pb.RemoteShellServerFrame{Frame: &pb.RemoteShellServerFrame_Resize{Resize: &pb.RemoteShellResize{Cols: 132, Rows: 43}}}
	stream.toRecv <- &pb.RemoteShellServerFrame{Frame: &pb.RemoteShellServerFrame_Input{Input: []byte("x")}}
	stream.next(t)
	if got := term.currentSize(); got != [2]uint16{132, 43} {
		t.Fatalf("size = %v", got)
	}

	// The shell exits with a status.
	term.exitOne.Do(func() { term.exit <- 3 })
	exit := stream.next(t).GetExit()
	if exit.GetReason() != "shell_exited" || exit.GetExitCode() != 3 {
		t.Fatalf("exit = %+v", exit)
	}
	waitDone(t, done)
	if !term.isClosed() {
		t.Error("the terminal was not closed")
	}
	mu.Lock()
	defer mu.Unlock()
	if !ended {
		t.Error("the users were not told that the session ended")
	}
}

func TestRunEndings(t *testing.T) {
	silent := pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_SILENT
	tests := []struct {
		name  string
		opts  Options
		start *pb.RemoteShellStart
		act   func(s *fakeStream)
		want  string
	}{
		{name: "closed by the server", opts: Options{Enabled: true},
			start: &pb.RemoteShellStart{SessionId: testID, Consent: silent},
			act: func(s *fakeStream) {
				s.toRecv <- &pb.RemoteShellServerFrame{Frame: &pb.RemoteShellServerFrame_Close{Close: &pb.RemoteShellClose{Reason: "revoked"}}}
			}, want: "revoked"},
		{name: "the server goes away", opts: Options{Enabled: true},
			start: &pb.RemoteShellStart{SessionId: testID, Consent: silent},
			act:   func(s *fakeStream) { _ = s.CloseSend() }, want: "server_disconnected"},
		{name: "idle", opts: Options{Enabled: true},
			start: &pb.RemoteShellStart{SessionId: testID, Consent: silent, IdleTimeoutSeconds: 1}, want: "idle_timeout"},
		{name: "the server's maximum", opts: Options{Enabled: true},
			start: &pb.RemoteShellStart{SessionId: testID, Consent: silent, MaxDurationSeconds: 1}, want: "max_duration"},
		{name: "the node's maximum", opts: Options{Enabled: true, MaxDuration: 300 * time.Millisecond},
			start: &pb.RemoteShellStart{SessionId: testID, Consent: silent, MaxDurationSeconds: 3600}, want: "max_duration"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stream, term, done := runSession(t, tt.opts, tt.start)
			stream.next(t) // hello
			stream.next(t) // started
			if tt.act != nil {
				tt.act(stream)
			}
			if exit := stream.next(t).GetExit(); exit.GetReason() != tt.want {
				t.Fatalf("exit = %+v, want reason %q", exit, tt.want)
			}
			waitDone(t, done)
			if !term.isClosed() {
				t.Error("the terminal was not closed")
			}
		})
	}
}

func TestRunOneSessionAtATime(t *testing.T) {
	term := newFakeTerminal()
	runner := NewRunner(Options{Enabled: true, Start: func(string, uint16, uint16) (Terminal, string, error) { return term, "/bin/test", nil }})
	start := &pb.RemoteShellStart{SessionId: testID, Consent: pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_SILENT}
	first := newFakeStream()
	done := make(chan struct{})
	go func() {
		defer close(done)
		runner.Run(context.Background(), start, first)
	}()
	first.next(t)
	first.next(t) // started

	second := newFakeStream()
	runner.Run(context.Background(), start, second)
	second.next(t)
	if refused := second.next(t).GetRefused(); refused.GetCode() != RefusedBusy {
		t.Fatalf("second session = %+v, want busy", refused)
	}

	first.toRecv <- &pb.RemoteShellServerFrame{Frame: &pb.RemoteShellServerFrame_Close{Close: &pb.RemoteShellClose{}}}
	waitDone(t, done)

	// The node accepts a session again once the first has ended.
	third, _, thirdDone := runSession(t, Options{Enabled: true}, start)
	third.next(t)
	if third.next(t).GetStarted() == nil {
		t.Fatal("a new session did not start")
	}
	_ = third.CloseSend()
	waitDone(t, thirdDone)
}

func TestEffectiveConsent(t *testing.T) {
	const (
		none     = pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_UNSPECIFIED
		silent   = pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_SILENT
		notify   = pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_NOTIFY
		approval = pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_APPROVAL
		password = pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_APPROVAL_PASSWORD
	)
	tests := []struct{ asked, minimum, want pb.RemoteShellConsent }{
		{silent, none, silent},
		{silent, notify, notify},
		{notify, silent, notify},
		{notify, password, password},
		{approval, notify, approval},
		{none, none, approval},
		{none, password, password},
	}
	for _, tt := range tests {
		if got := EffectiveConsent(tt.asked, tt.minimum); got != tt.want {
			t.Errorf("EffectiveConsent(%v, %v) = %v, want %v", tt.asked, tt.minimum, got, tt.want)
		}
	}
}

func TestParseConsent(t *testing.T) {
	tests := []struct {
		in   string
		want pb.RemoteShellConsent
		ok   bool
	}{
		{"", pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_UNSPECIFIED, true},
		{"none", pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_UNSPECIFIED, true},
		{"notify", pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_NOTIFY, true},
		{"approval", pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_APPROVAL, true},
		{"approval_password", pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_APPROVAL_PASSWORD, true},
		{"silent", pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_UNSPECIFIED, false},
		{"Approval", pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_UNSPECIFIED, false},
	}
	for _, tt := range tests {
		got, ok := ParseConsent(tt.in)
		if got != tt.want || ok != tt.ok {
			t.Errorf("ParseConsent(%q) = %v, %v; want %v, %v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}

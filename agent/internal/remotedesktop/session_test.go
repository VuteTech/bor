// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package remotedesktop

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/VuteTech/Bor/agent/internal/remoteshell"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

const testSession = "0123456789abcdef0123456789abcdef"

// fakeStream is the server's end of the stream.
type fakeStream struct {
	mu   sync.Mutex
	sent []*pb.RemoteDesktopAgentFrame
	in   chan *pb.RemoteDesktopServerFrame
	got  chan struct{}
}

func newFakeStream() *fakeStream {
	return &fakeStream{in: make(chan *pb.RemoteDesktopServerFrame, 8), got: make(chan struct{}, 64)}
}

func (s *fakeStream) Send(f *pb.RemoteDesktopAgentFrame) error {
	s.mu.Lock()
	s.sent = append(s.sent, f)
	s.mu.Unlock()
	s.got <- struct{}{}
	return nil
}

func (s *fakeStream) Recv() (*pb.RemoteDesktopServerFrame, error) {
	f, ok := <-s.in
	if !ok {
		return nil, io.EOF
	}
	return f, nil
}

func (s *fakeStream) frames() []*pb.RemoteDesktopAgentFrame {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*pb.RemoteDesktopAgentFrame(nil), s.sent...)
}

// wait blocks until the stream has n frames.
func (s *fakeStream) wait(t *testing.T, n int) []*pb.RemoteDesktopAgentFrame {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		if f := s.frames(); len(f) >= n {
			return f
		}
		select {
		case <-s.got:
		case <-deadline:
			t.Fatalf("the stream has %d frames, want %d", len(s.frames()), n)
		}
	}
}

type testNode struct {
	mu       sync.Mutex
	session  remoteshell.DesktopSession
	present  bool
	approved bool
	declined string
	ended    bool
	helper   net.Conn // the helper's end of the link
	// allowControl is the node's setting; controlAsked tells whether the
	// approved request named control; controlling is what the users were
	// told about the running session.
	allowControl, controlAsked, controlling bool
	lock                                    chan struct{}
}

func newTestNode() *testNode {
	return &testNode{
		session: remoteshell.DesktopSession{ID: "3", UID: 1000, GID: 1000, User: "ana", Active: true, Wayland: true},
		present: true, approved: true, lock: make(chan struct{}, 1),
	}
}

func (n *testNode) options() Options {
	return Options{
		Enabled: true,
		Approved: func(string) (remoteshell.DesktopSession, bool) {
			n.mu.Lock()
			defer n.mu.Unlock()
			return n.session, n.approved
		},
		Current: func(string) (remoteshell.DesktopSession, bool) {
			n.mu.Lock()
			defer n.mu.Unlock()
			return n.session, n.present
		},
		StartHelper: func(*remoteshell.DesktopSession) (io.ReadWriteCloser, error) {
			agentEnd, helperEnd := net.Pipe()
			n.mu.Lock()
			n.helper = helperEnd
			n.mu.Unlock()
			return agentEnd, nil
		},
		AllowControl:    n.allowControl,
		ControlApproved: func(string) bool { return n.controlAsked },
		Session: func(_ *pb.RemoteShellStart, _ pb.RemoteShellConsent, control bool, _ func(string)) func() {
			n.mu.Lock()
			n.controlling = control
			n.mu.Unlock()
			return func() {
				n.mu.Lock()
				n.ended = true
				n.mu.Unlock()
			}
		},
		Declined: func(_, user string) {
			n.mu.Lock()
			n.declined = user
			n.mu.Unlock()
		},
		LockChanges: func(ctx context.Context, onChange func()) {
			for {
				select {
				case <-n.lock:
					onChange()
				case <-ctx.Done():
					return
				}
			}
		},
	}
}

// helperLink waits for the helper to be started and reads the start
// command the agent hands it.
func (n *testNode) helperLink(t *testing.T) (net.Conn, *pb.RemoteDesktopStart) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		n.mu.Lock()
		link := n.helper
		n.mu.Unlock()
		if link != nil {
			start := &pb.RemoteDesktopStart{}
			if err := ReadMessage(link, start); err != nil {
				t.Fatalf("reading the start command: %v", err)
			}
			return link, start
		}
		if time.Now().After(deadline) {
			t.Fatal("the helper was not started")
		}
	}
}

func startCommand() *pb.RemoteDesktopStart {
	return &pb.RemoteDesktopStart{
		SessionId: testSession, RequestId: testSession, RequestedBy: "admin", Reason: "printer does not work", MaxFps: 10,
	}
}

func run(r *Runner, stream *fakeStream) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Run(context.Background(), startCommand(), stream)
	}()
	return done
}

func waitDone(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the session did not end")
	}
}

func started() *pb.RemoteDesktopAgentFrame {
	return &pb.RemoteDesktopAgentFrame{Frame: &pb.RemoteDesktopAgentFrame_Started{
		Started: &pb.RemoteDesktopStarted{Width: 640, Height: 480, Desktop: "KDE\x07"},
	}}
}

func picture(seq uint64) *pb.RemoteDesktopAgentFrame {
	return &pb.RemoteDesktopAgentFrame{Frame: &pb.RemoteDesktopAgentFrame_Picture{
		Picture: &pb.RemoteDesktopFrame{Sequence: seq, Width: 640, Height: 480, Complete: true,
			Rects: []*pb.RemoteDesktopRect{{Width: 64, Height: 64, Jpeg: []byte{0xff, 0xd8}}}},
	}}
}

func TestRunnerRefusals(t *testing.T) {
	tests := []struct {
		name   string
		change func(n *testNode, o *Options)
		code   string
	}{
		{"disabled", func(_ *testNode, o *Options) { o.Enabled = false }, RefusedDisabled},
		{"not approved", func(n *testNode, _ *Options) { n.approved = false }, RefusedConsent},
		{"user gone", func(n *testNode, _ *Options) { n.present = false }, RefusedConsent},
		{"x11", func(n *testNode, _ *Options) { n.session.Wayland = false }, RefusedNotWayland},
		{"locked", func(n *testNode, _ *Options) { n.session.Locked = true }, RefusedLocked},
		{"another seat is active", func(n *testNode, _ *Options) { n.session.Active = false }, RefusedLocked},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			node := newTestNode()
			opts := node.options()
			tt.change(node, &opts)
			stream := newFakeStream()
			waitDone(t, run(NewRunner(opts), stream))
			frames := stream.frames()
			if len(frames) != 2 || frames[0].GetHello().GetSessionId() != testSession {
				t.Fatalf("frames = %v, want hello and a refusal", frames)
			}
			if got := frames[1].GetRefused().GetCode(); got != tt.code {
				t.Fatalf("refused with %q, want %q", got, tt.code)
			}
			if node.helper != nil {
				t.Fatal("the helper was started for a refused session")
			}
		})
	}
}

func TestRunnerRelaysAndCloses(t *testing.T) {
	node := newTestNode()
	stream := newFakeStream()
	done := run(NewRunner(node.options()), stream)
	link, start := node.helperLink(t)
	if start.GetRequestedBy() != "" || start.GetReason() != "" || start.GetRequestId() != "" {
		t.Fatalf("the helper was told who asks: %v", start)
	}
	if start.GetMaxFps() != 10 {
		t.Fatalf("max fps = %d, want 10", start.GetMaxFps())
	}
	if err := WriteMessage(link, started()); err != nil {
		t.Fatal(err)
	}
	if err := WriteMessage(link, picture(1)); err != nil {
		t.Fatal(err)
	}
	frames := stream.wait(t, 3)
	st := frames[1].GetStarted()
	if st == nil || st.GetDesktop() != "KDE " || st.GetConsent() != pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_APPROVAL {
		t.Fatalf("started = %v, want the cleaned desktop name and the approval consent", st)
	}
	if frames[2].GetPicture().GetSequence() != 1 {
		t.Fatalf("frame 2 = %v, want the picture", frames[2])
	}

	// An acknowledgement of the server reaches the helper.
	stream.in <- &pb.RemoteDesktopServerFrame{Frame: &pb.RemoteDesktopServerFrame_Ack{Ack: &pb.RemoteDesktopAck{Sequence: 1}}}
	ack := &pb.RemoteDesktopServerFrame{}
	if err := ReadMessage(link, ack); err != nil || ack.GetAck().GetSequence() != 1 {
		t.Fatalf("the helper got %v (%v), want the acknowledgement", ack, err)
	}

	stream.in <- &pb.RemoteDesktopServerFrame{Frame: &pb.RemoteDesktopServerFrame_Close{Close: &pb.RemoteDesktopClose{}}}
	close(stream.in)
	waitDone(t, done)
	frames = stream.frames()
	if got := frames[len(frames)-1].GetExit().GetReason(); got != "closed" {
		t.Fatalf("exit reason = %q, want closed", got)
	}
	if _, err := link.Read(make([]byte, 1)); err == nil {
		t.Fatal("the link to the helper is still open")
	}
	if !node.ended {
		t.Fatal("the users were not told that the session ended")
	}
}

func TestRunnerEndsWhenTheScreenLocks(t *testing.T) {
	node := newTestNode()
	stream := newFakeStream()
	done := run(NewRunner(node.options()), stream)
	link, _ := node.helperLink(t)
	if err := WriteMessage(link, started()); err != nil {
		t.Fatal(err)
	}
	stream.wait(t, 2)
	node.mu.Lock()
	node.session.Locked = true
	node.mu.Unlock()
	node.lock <- struct{}{}
	waitDone(t, done)
	frames := stream.frames()
	if got := frames[len(frames)-1].GetExit().GetReason(); got != "locked" {
		t.Fatalf("exit reason = %q, want locked", got)
	}
}

func TestRunnerUserDeclinesTheDesktopQuestion(t *testing.T) {
	node := newTestNode()
	stream := newFakeStream()
	done := run(NewRunner(node.options()), stream)
	link, _ := node.helperLink(t)
	if err := WriteMessage(link, &pb.RemoteDesktopAgentFrame{Frame: &pb.RemoteDesktopAgentFrame_Refused{
		Refused: &pb.RemoteDesktopRefused{Code: RefusedDeclined, Message: "no"},
	}}); err != nil {
		t.Fatal(err)
	}
	waitDone(t, done)
	frames := stream.frames()
	if got := frames[len(frames)-1].GetRefused().GetCode(); got != RefusedDeclined {
		t.Fatalf("refused with %q, want %q", got, RefusedDeclined)
	}
	if node.declined != "ana" {
		t.Fatalf("declined by %q, want the request closed as denied by ana", node.declined)
	}
}

func TestRunnerDistrustsTheHelper(t *testing.T) {
	t.Run("picture before started", func(t *testing.T) {
		node := newTestNode()
		stream := newFakeStream()
		done := run(NewRunner(node.options()), stream)
		link, _ := node.helperLink(t)
		go func() { _ = WriteMessage(link, picture(1)) }()
		waitDone(t, done)
		for _, f := range stream.frames() {
			if f.GetPicture() != nil {
				t.Fatal("a picture travelled before the session started")
			}
		}
	})
	t.Run("helper dies", func(t *testing.T) {
		node := newTestNode()
		stream := newFakeStream()
		done := run(NewRunner(node.options()), stream)
		link, _ := node.helperLink(t)
		_ = link.Close()
		waitDone(t, done)
		frames := stream.frames()
		if got := frames[len(frames)-1].GetRefused().GetCode(); got != RefusedStartFailed {
			t.Fatalf("refused with %q, want %q", got, RefusedStartFailed)
		}
	})
	t.Run("codes are reduced to words", func(t *testing.T) {
		if got := word("user_declined\n<b>X"); got != "user_declinedb" {
			t.Fatalf("word = %q", got)
		}
	})
}

func TestMessageLimit(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	go func() { _, _ = a.Write([]byte{0x7f, 0xff, 0xff, 0xff}) }()
	if err := ReadMessage(b, &pb.RemoteDesktopAgentFrame{}); err == nil {
		t.Fatal("a message of 2 GiB was accepted")
	}
}

func keyInput(keysym uint32, down bool) *pb.RemoteDesktopServerFrame {
	return &pb.RemoteDesktopServerFrame{Frame: &pb.RemoteDesktopServerFrame_Input{Input: &pb.RemoteDesktopInput{
		Event: &pb.RemoteDesktopInput_Key{Key: &pb.RemoteDesktopKey{Key: &pb.RemoteDesktopKey_Keysym{Keysym: keysym}, Down: down}},
	}}}
}

// Control needs four yeses: the server asks for it, the node allows it,
// the user allowed a request that named it, and the desktop granted it.
// Without all of them no input reaches the helper.
func TestRunnerControl(t *testing.T) {
	tests := []struct {
		name                                 string
		serverAsks, nodeAllows, requestAsked bool
		desktopGrants                        bool
		wantAsked, wantControl               bool
	}{
		{name: "granted", serverAsks: true, nodeAllows: true, requestAsked: true, desktopGrants: true, wantAsked: true, wantControl: true},
		{name: "the user allowed viewing only in the desktop's dialog", serverAsks: true, nodeAllows: true, requestAsked: true, wantAsked: true},
		{name: "a view session", nodeAllows: true, requestAsked: true, desktopGrants: true},
		{name: "the node allows viewing only", serverAsks: true, requestAsked: true, desktopGrants: true},
		{name: "the approved request was for viewing", serverAsks: true, nodeAllows: true, desktopGrants: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			node := newTestNode()
			node.allowControl, node.controlAsked = tt.nodeAllows, tt.requestAsked
			stream := newFakeStream()
			cmd := startCommand()
			cmd.Control = tt.serverAsks
			done := make(chan struct{})
			go func() {
				defer close(done)
				NewRunner(node.options()).Run(context.Background(), cmd, stream)
			}()
			link, start := node.helperLink(t)
			if start.GetControl() != tt.wantAsked {
				t.Fatalf("the helper was asked for control = %v, want %v", start.GetControl(), tt.wantAsked)
			}
			// A helper that claims control it was not asked for is not believed.
			st := started()
			st.GetStarted().Control = tt.desktopGrants
			if err := WriteMessage(link, st); err != nil {
				t.Fatal(err)
			}
			if got := stream.wait(t, 2)[1].GetStarted().GetControl(); got != tt.wantControl {
				t.Fatalf("started.control = %v, want %v", got, tt.wantControl)
			}
			node.mu.Lock()
			told := node.controlling
			node.mu.Unlock()
			if told != tt.wantControl {
				t.Fatalf("the users were told control = %v, want %v", told, tt.wantControl)
			}

			// Input, a malformed event, then an acknowledgement: the
			// helper sees the input only in a session with control, and
			// never the malformed event.
			stream.in <- keyInput(0x61, true)
			stream.in <- keyInput(0, true)
			stream.in <- &pb.RemoteDesktopServerFrame{Frame: &pb.RemoteDesktopServerFrame_Ack{Ack: &pb.RemoteDesktopAck{Sequence: 1}}}
			got := &pb.RemoteDesktopServerFrame{}
			if err := ReadMessage(link, got); err != nil {
				t.Fatal(err)
			}
			if tt.wantControl {
				if got.GetInput().GetKey().GetKeysym() != 0x61 {
					t.Fatalf("the helper got %v, want the key", got)
				}
				got = &pb.RemoteDesktopServerFrame{}
				if err := ReadMessage(link, got); err != nil {
					t.Fatal(err)
				}
			}
			if got.GetAck().GetSequence() != 1 {
				t.Fatalf("the helper got %v, want the acknowledgement", got)
			}
			stream.in <- &pb.RemoteDesktopServerFrame{Frame: &pb.RemoteDesktopServerFrame_Close{Close: &pb.RemoteDesktopClose{}}}
			close(stream.in)
			waitDone(t, done)
		})
	}
}

func TestValidInput(t *testing.T) {
	pointer := func(x, y uint32) *pb.RemoteDesktopInput {
		return &pb.RemoteDesktopInput{Event: &pb.RemoteDesktopInput_Pointer{Pointer: &pb.RemoteDesktopPointer{X: x, Y: y}}}
	}
	button := func(b uint32) *pb.RemoteDesktopInput {
		return &pb.RemoteDesktopInput{Event: &pb.RemoteDesktopInput_Button{Button: &pb.RemoteDesktopButton{Button: b, Down: true}}}
	}
	scroll := func(dx, dy int32) *pb.RemoteDesktopInput {
		return &pb.RemoteDesktopInput{Event: &pb.RemoteDesktopInput_Scroll{Scroll: &pb.RemoteDesktopScroll{Dx: dx, Dy: dy}}}
	}
	keycode := func(c uint32) *pb.RemoteDesktopInput {
		return &pb.RemoteDesktopInput{Event: &pb.RemoteDesktopInput_Key{Key: &pb.RemoteDesktopKey{Key: &pb.RemoteDesktopKey_Keycode{Keycode: c}}}}
	}
	tests := []struct {
		name string
		in   *pb.RemoteDesktopInput
		want bool
	}{
		{"pointer", pointer(100, 200), true},
		{"pointer far outside any screen", pointer(70000, 1), false},
		{"left button", button(0x110), true},
		{"a key code sent as a button", button(30), false},
		{"wheel", scroll(0, -1), true},
		{"wheel that does not turn", scroll(0, 0), false},
		{"wheel spun too far", scroll(0, 500), false},
		{"key code", keycode(30), true},
		{"key code zero", keycode(0), false},
		{"key code beyond the last key", keycode(5000), false},
		{"key symbol", keyInput(0x01000439, true).GetInput(), true},
		{"key symbol of a control character", keyInput(0x07, true).GetInput(), false},
		{"key symbol outside the range", keyInput(0x7fffffff, true).GetInput(), false},
		{"a key without a code", &pb.RemoteDesktopInput{Event: &pb.RemoteDesktopInput_Key{Key: &pb.RemoteDesktopKey{}}}, false},
		{"empty", &pb.RemoteDesktopInput{}, false},
	}
	for _, tt := range tests {
		if got := ValidInput(tt.in); got != tt.want {
			t.Errorf("%s: valid = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestInputLimiterLetsReleasesThrough(t *testing.T) {
	l := newInputLimiter(10)
	now := time.Unix(1000, 0)
	passed := 0
	for range 50 {
		if l.allow(keyInput(0x61, true).GetInput(), now) {
			passed++
		}
	}
	if passed != 10 {
		t.Fatalf("%d presses passed at once, want 10", passed)
	}
	if !l.allow(keyInput(0x61, false).GetInput(), now) {
		t.Fatal("a release was dropped")
	}
	if !l.allow(keyInput(0x61, true).GetInput(), now.Add(time.Second)) {
		t.Fatal("nothing passes after a second")
	}
}

func TestHoldTracksWhatIsDown(t *testing.T) {
	set := map[uint32]bool{}
	if hold(set, 30, false) {
		t.Fatal("a release of a key that is not down was passed on")
	}
	if !hold(set, 30, true) {
		t.Fatal("a press was not passed on")
	}
	if !hold(set, 30, true) {
		t.Fatal("the repeat of a press was not passed on")
	}
	for code := uint32(100); len(set) < maxHeld; code++ {
		hold(set, code, true)
	}
	if hold(set, 999, true) {
		t.Fatal("more keys are down than a keyboard has fingers for")
	}
	if !hold(set, 30, false) || set[30] {
		t.Fatal("the release was not passed on")
	}
}

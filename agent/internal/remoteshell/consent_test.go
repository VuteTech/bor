// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package remoteshell

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const testRequestID = "abcdef0123456789abcdef0123456789"

type fakePrompt struct {
	mu      sync.Mutex
	shown   []*Notice
	actions chan string
	closed  bool
	removed bool
	hidden  int
}

func (p *fakePrompt) Hide() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.hidden++
}

func (p *fakePrompt) Show(n *Notice) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.shown = append(p.shown, n)
	return nil
}
func (p *fakePrompt) Actions() <-chan string { return p.actions }
func (p *fakePrompt) Close()                 { p.end(true) }
func (p *fakePrompt) Release()               { p.end(false) }
func (p *fakePrompt) end(remove bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.closed {
		p.closed, p.removed = true, remove
		close(p.actions)
	}
}
func (p *fakePrompt) last() *Notice {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.shown) == 0 {
		return nil
	}
	return p.shown[len(p.shown)-1]
}
func (p *fakePrompt) isClosed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closed
}

type fakeDesktop struct {
	mu       sync.Mutex
	sessions []DesktopSession
	prompts  map[string][]*fakePrompt
	cannot   map[string]bool
	auth     func(ctx context.Context) (bool, error)
	messages []string
	alerts   []string
}

func (d *fakeDesktop) Sessions() []DesktopSession {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]DesktopSession(nil), d.sessions...)
}
func (d *fakeDesktop) set(sessions ...DesktopSession) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sessions = sessions
}
func (d *fakeDesktop) Open(s *DesktopSession) (Prompter, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cannot[s.ID] {
		return nil, ErrCannotAsk
	}
	p := &fakePrompt{actions: make(chan string, 4)}
	if d.prompts == nil {
		d.prompts = map[string][]*fakePrompt{}
	}
	d.prompts[s.ID] = append(d.prompts[s.ID], p)
	return p, nil
}
func (d *fakeDesktop) Authenticate(ctx context.Context, _ *DesktopSession, message string) (bool, error) {
	d.mu.Lock()
	d.messages = append(d.messages, message)
	auth := d.auth
	d.mu.Unlock()
	return auth(ctx)
}
func (d *fakeDesktop) Alert(s *DesktopSession, n *Notice, _ uint32) (uint32, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.alerts = append(d.alerts, s.User+": "+n.Summary)
	return 7, nil
}
func (d *fakeDesktop) prompt(t *testing.T, sessionID string) *fakePrompt {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	list := d.prompts[sessionID]
	if len(list) == 0 {
		t.Fatalf("no notice was shown in session %s", sessionID)
	}
	return list[len(list)-1]
}
func (d *fakeDesktop) count(sessionID string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.prompts[sessionID])
}

type fakeReports struct {
	mu   sync.Mutex
	list []string
	fail bool
	gone bool
}

func (r *fakeReports) report(_ context.Context, _ string, d pb.RemoteShellDecision, user string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail {
		return false, errors.New("offline")
	}
	r.list = append(r.list, strings.TrimPrefix(d.String(), "REMOTE_SHELL_DECISION_")+":"+user)
	return !r.gone, nil
}
func (r *fakeReports) all() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.list, " ")
}

type consentFixture struct {
	c       *Consent
	desktop *fakeDesktop
	reports *fakeReports
	now     time.Time
	mu      sync.Mutex
}

var (
	alice = DesktopSession{ID: "2", UID: 1000, User: "alice", Leader: 4242, Active: true}
	bob   = DesktopSession{ID: "5", UID: 1001, User: "bob", Leader: 5151, Active: true}
)

func newConsentFixture(t *testing.T, sessions ...DesktopSession) *consentFixture {
	t.Helper()
	f := &consentFixture{desktop: &fakeDesktop{sessions: sessions}, reports: &fakeReports{}, now: time.Now()}
	f.c = NewConsent(ConsentOptions{
		Desktop: f.desktop, Report: f.reports.report,
		Now: func() time.Time {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.now
		},
	})
	return f
}

func (f *consentFixture) advance(d time.Duration) {
	f.mu.Lock()
	f.now = f.now.Add(d)
	f.mu.Unlock()
}

func (f *consentFixture) ask(consent pb.RemoteShellConsent) {
	f.c.Handle(&pb.RemoteShellAccess{
		RequestId: testRequestID, RequestedBy: "operator <b>", Reason: "ticket 4711",
		Consent: consent, GrantWindowSeconds: 3600,
		ExpiresAt: timestamppb.New(f.now.Add(24 * time.Hour)),
	})
	f.c.Sync()
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", what)
}

const approval = pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_APPROVAL

func TestConsentAllow(t *testing.T) {
	f := newConsentFixture(t, alice)
	f.ask(approval)
	p := f.desktop.prompt(t, alice.ID)
	n := p.last()
	if n.Summary != "Remote support request" || !n.Critical || strings.Join(n.Actions, ",") != "allow,Allow,deny,Deny" {
		t.Fatalf("notice = %+v", n)
	}
	if !strings.Contains(n.Body, "operator &lt;b&gt;") || !strings.Contains(n.Body, "Reason: ticket 4711. If you allow it") || !strings.Contains(n.Body, "1 hour") {
		t.Fatalf("body = %q", n.Body)
	}
	if f.c.Approved(testRequestID) {
		t.Fatal("approved before anybody answered")
	}
	if got := f.reports.all(); got != "SHOWN:alice" {
		t.Fatalf("reports = %q", got)
	}

	p.actions <- actionAllow
	eventually(t, "the approval", func() bool { return f.c.Approved(testRequestID) })
	eventually(t, "the approved notice", func() bool { return p.last().Summary == "Remote support approved" })
	if got := f.reports.all(); got != "SHOWN:alice ALLOWED:alice" {
		t.Fatalf("reports = %q", got)
	}

	// The approval ends with its window.
	f.advance(61 * time.Minute)
	if f.c.Approved(testRequestID) {
		t.Fatal("approved after the window")
	}
	f.c.Sync()
	if !p.isClosed() {
		t.Fatal("the notice stayed after the window")
	}
}

func TestConsentDenyAndStrayActions(t *testing.T) {
	f := newConsentFixture(t, alice, bob)
	f.ask(approval)
	pa, pb2 := f.desktop.prompt(t, alice.ID), f.desktop.prompt(t, bob.ID)
	// Buttons that are not on the notice do nothing.
	pa.actions <- actionWithdraw
	pa.actions <- actionReview
	pb2.actions <- actionDeny
	eventually(t, "the denial", func() bool { return strings.HasSuffix(f.reports.all(), "DENIED:bob") })
	eventually(t, "both notices closed", func() bool { return pa.isClosed() && pb2.isClosed() })
	if f.c.Approved(testRequestID) {
		t.Fatal("approved after a denial")
	}
	// A late Allow from the other screen changes nothing.
	f.c.Sync()
	if f.desktop.count(alice.ID) != 1 {
		t.Fatal("a denied request was shown again")
	}
}

func TestConsentWaitsForAnUnlockedSession(t *testing.T) {
	f := newConsentFixture(t)
	f.ask(approval)
	if got := f.reports.all(); got != "WAITING_FOR_USER:" {
		t.Fatalf("reports = %q", got)
	}
	locked := alice
	locked.Locked = true
	f.desktop.set(locked)
	f.c.Sync()
	if f.desktop.count(alice.ID) != 0 {
		t.Fatal("the request was shown on a locked screen")
	}
	f.desktop.set(alice)
	f.c.Sync()
	p := f.desktop.prompt(t, alice.ID)
	if got := f.reports.all(); got != "WAITING_FOR_USER: SHOWN:alice" {
		t.Fatalf("reports = %q", got)
	}

	// Dismissed without an answer: back after the pause, or at once
	// after the next unlock.
	p.actions <- ActionClosed
	eventually(t, "the dismissal", func() bool { return p.isClosed() })
	f.c.Sync()
	if f.desktop.count(alice.ID) != 1 {
		t.Fatal("a dismissed request came back at once")
	}
	f.desktop.set(locked)
	f.c.Sync()
	f.desktop.set(alice)
	f.c.Sync()
	if f.desktop.count(alice.ID) != 2 {
		t.Fatal("the request did not come back after the unlock")
	}
	p2 := f.desktop.prompt(t, alice.ID)
	p2.actions <- ActionClosed
	eventually(t, "the second dismissal", func() bool { return p2.isClosed() })
	f.advance(31 * time.Minute)
	f.c.Sync()
	if f.desktop.count(alice.ID) != 3 {
		t.Fatal("the request did not come back after the pause")
	}
}

func TestConsentCannotAsk(t *testing.T) {
	f := newConsentFixture(t, alice)
	f.desktop.cannot = map[string]bool{alice.ID: true}
	f.ask(approval)
	if got := f.reports.all(); got != "CANNOT_ASK:alice" {
		t.Fatalf("reports = %q", got)
	}
	// Another session that can answer takes over.
	f.desktop.set(alice, bob)
	f.c.Sync()
	if got := f.reports.all(); got != "CANNOT_ASK:alice SHOWN:bob" {
		t.Fatalf("reports = %q", got)
	}
}

func TestConsentPassword(t *testing.T) {
	f := newConsentFixture(t, alice)
	answers := make(chan bool, 1)
	f.desktop.auth = func(context.Context) (bool, error) { return <-answers, nil }
	f.ask(pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_APPROVAL_PASSWORD)
	p := f.desktop.prompt(t, alice.ID)
	if got := strings.Join(p.last().Actions, ","); got != "review,Review,deny,Deny" {
		t.Fatalf("actions = %q", got)
	}
	// Allow is not a button of this mode.
	p.actions <- actionAllow
	p.actions <- actionReview
	answers <- false // the dialog was cancelled
	eventually(t, "the question again", func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return len(p.shown) == 2
	})
	if f.c.Approved(testRequestID) {
		t.Fatal("approved without authentication")
	}
	p.actions <- actionReview
	answers <- true
	eventually(t, "the approval", func() bool { return f.c.Approved(testRequestID) })
	f.desktop.mu.Lock()
	message := f.desktop.messages[0]
	f.desktop.mu.Unlock()
	if strings.ContainsAny(message, "<>") || !strings.Contains(message, "Reason: ticket 4711. Authenticate") {
		t.Fatalf("polkit message = %q", message)
	}
	// The notice made way for the dialog both times.
	p.mu.Lock()
	hidden := p.hidden
	p.mu.Unlock()
	if hidden != 2 {
		t.Fatalf("the notice was hidden %d times, want 2", hidden)
	}
}

func TestConsentPasswordWithoutDialog(t *testing.T) {
	f := newConsentFixture(t, alice)
	f.desktop.auth = func(context.Context) (bool, error) { return false, ErrCannotAsk }
	f.ask(pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_APPROVAL_PASSWORD)
	p := f.desktop.prompt(t, alice.ID)
	p.actions <- actionReview
	eventually(t, "the notice removed", func() bool { return p.isClosed() })
	f.c.Sync()
	if got := f.reports.all(); got != "SHOWN:alice CANNOT_ASK:alice" {
		t.Fatalf("reports = %q", got)
	}
}

func TestConsentSessionNoticesAndWithdraw(t *testing.T) {
	f := newConsentFixture(t, alice)
	f.ask(approval)
	p := f.desktop.prompt(t, alice.ID)
	p.actions <- actionAllow
	eventually(t, "the approval", func() bool { return f.c.Approved(testRequestID) })

	ended := make(chan string, 2)
	done := f.c.SessionStarted(&pb.RemoteShellStart{SessionId: testID, RequestId: testRequestID, RequestedBy: "operator"},
		approval, func(why string) { ended <- why })
	if n := p.last(); n.Summary != "Remote support session in progress" || strings.Join(n.Actions, ",") != "end,End session,withdraw,Withdraw approval" {
		t.Fatalf("notice = %+v", n)
	}
	p.actions <- actionEnd
	if why := <-ended; why != "user_ended" {
		t.Fatalf("end reason = %q", why)
	}
	done()
	if n := p.last(); n.Summary != "Remote support approved" {
		t.Fatalf("notice after the session = %+v", n)
	}
	if !f.c.Approved(testRequestID) {
		t.Fatal("ending a session took the approval away")
	}

	// A second session, and the user withdraws.
	f.c.SessionStarted(&pb.RemoteShellStart{SessionId: testID, RequestId: testRequestID}, approval, func(why string) { ended <- why })
	p.actions <- actionWithdraw
	if why := <-ended; why != "revoked" {
		t.Fatalf("end reason = %q", why)
	}
	eventually(t, "the withdrawal", func() bool { return strings.HasSuffix(f.reports.all(), "WITHDRAWN:alice") })
	if f.c.Approved(testRequestID) {
		t.Fatal("approved after the withdrawal")
	}
}

func TestConsentNotifySession(t *testing.T) {
	locked := bob
	locked.Locked = true
	f := newConsentFixture(t, alice, locked)
	f.desktop.cannot = map[string]bool{bob.ID: true}
	ended := make(chan string, 1)
	done := f.c.SessionStarted(&pb.RemoteShellStart{SessionId: testID, RequestedBy: "operator", Reason: "ticket 1"},
		pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_NOTIFY, func(why string) { ended <- why })
	p := f.desktop.prompt(t, alice.ID)
	if n := p.last(); n.Summary != "Remote support session in progress" || strings.Join(n.Actions, ",") != "end,End session" {
		t.Fatalf("notice = %+v", n)
	}
	// The desktop without buttons still gets a plain notice.
	if len(f.desktop.alerts) != 1 || f.desktop.alerts[0] != "bob: Remote support session in progress" {
		t.Fatalf("alerts = %v", f.desktop.alerts)
	}
	if f.reports.all() != "" {
		t.Fatalf("a session without a request was reported: %q", f.reports.all())
	}
	done()
	if n := p.last(); n.Summary != "Remote support session ended" || n.TimeoutMS == 0 || p.removed {
		t.Fatalf("final notice = %+v removed = %v", n, p.removed)
	}
	if len(f.desktop.alerts) != 2 {
		t.Fatalf("alerts = %v", f.desktop.alerts)
	}

	// Silent sessions show nothing.
	f.c.SessionStarted(&pb.RemoteShellStart{SessionId: testID}, pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_SILENT, func(string) {})()
	if f.desktop.count(alice.ID) != 1 {
		t.Fatal("a silent session was announced")
	}
}

func TestConsentCancelledAndOffline(t *testing.T) {
	f := newConsentFixture(t, alice)
	f.reports.fail = true
	f.ask(approval)
	p := f.desktop.prompt(t, alice.ID)
	p.actions <- actionAllow
	eventually(t, "the approval", func() bool { return f.c.Approved(testRequestID) })
	// The answer is kept until the server can be reached.
	f.reports.mu.Lock()
	f.reports.fail = false
	f.reports.mu.Unlock()
	f.c.Sync()
	if got := f.reports.all(); got != "SHOWN:alice ALLOWED:alice" {
		t.Fatalf("reports = %q", got)
	}

	ended := make(chan string, 1)
	f.c.SessionStarted(&pb.RemoteShellStart{SessionId: testID, RequestId: testRequestID}, approval, func(why string) { ended <- why })
	f.c.Handle(&pb.RemoteShellAccess{RequestId: testRequestID, Cancelled: true})
	if why := <-ended; why != "revoked" {
		t.Fatalf("end reason = %q", why)
	}
	if f.c.Approved(testRequestID) || !p.isClosed() {
		t.Fatal("a cancelled request stayed")
	}

	// A request the server no longer knows is dropped.
	f.reports.gone = true
	f.ask(approval)
	if f.c.Approved(testRequestID) {
		t.Fatal("unexpected approval")
	}
	f.c.Sync()
	if p2 := f.desktop.prompt(t, alice.ID); !p2.isClosed() {
		t.Fatal("the notice of a request the server dropped stayed")
	}
}

func TestParseStartTime(t *testing.T) {
	stat := "4242 (my (odd) name) S 1 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1000 200 18446744073709551615"
	got, err := parseStartTime(stat)
	if err != nil || got != 987654 {
		t.Fatalf("parseStartTime = %d, %v", got, err)
	}
	if _, err := parseStartTime("garbage"); err == nil {
		t.Fatal("no error for a malformed line")
	}
}

func TestRunWithApproval(t *testing.T) {
	opts := Options{Enabled: true, Approved: func(id string) bool { return id == testRequestID }}
	start := &pb.RemoteShellStart{SessionId: testID, RequestId: testRequestID, Consent: approval}
	stream, term, done := runSession(t, opts, start)
	stream.next(t) // hello
	if started := stream.next(t).GetStarted(); started.GetConsent() != approval {
		t.Fatalf("started = %+v", started)
	}
	term.exit <- 0
	waitDone(t, done)
}

func TestConsentDisclosesRecording(t *testing.T) {
	f := newConsentFixture(t, alice)
	f.c.Handle(&pb.RemoteShellAccess{RequestId: testRequestID, RequestedBy: "operator", Consent: approval, Recorded: true})
	f.c.Sync()
	p := f.desktop.prompt(t, alice.ID)
	if !strings.Contains(p.last().Body, "What the terminal shows is recorded.") {
		t.Fatalf("the request does not disclose the recording: %q", p.last().Body)
	}
	p.actions <- actionAllow
	eventually(t, "the approval", func() bool { return f.c.Approved(testRequestID) })
	f.c.SessionStarted(&pb.RemoteShellStart{SessionId: testID, RequestId: testRequestID, Recorded: true}, approval, func(string) {})
	if !strings.Contains(p.last().Body, "What the terminal shows is recorded.") {
		t.Fatalf("the session notice does not disclose the recording: %q", p.last().Body)
	}
}

// A user who closed the notice of the approval is still told when a
// session starts, and whether the operator controls the screen.
func TestConsentAnnouncesASessionAfterADismissedNotice(t *testing.T) {
	f := newConsentFixture(t, alice)
	f.c.Handle(&pb.RemoteShellAccess{
		RequestId: testRequestID, RequestedBy: "operator", Reason: "printer", Consent: approval, GrantWindowSeconds: 3600,
		ExpiresAt: timestamppb.New(f.now.Add(24 * time.Hour)),
		Kind:      pb.RemoteAccessKind_REMOTE_ACCESS_KIND_DESKTOP, Control: true,
	})
	f.c.Sync()
	p := f.desktop.prompt(t, alice.ID)
	if n := p.last(); !strings.Contains(n.Body, "asks to view and control the screen") || strings.Contains(n.Body, "cannot control") {
		t.Fatalf("request notice = %q", n.Body)
	}
	p.actions <- actionAllow
	eventually(t, "the approval", func() bool { return f.c.ScreenControl(testRequestID) })
	if f.c.Approved(testRequestID) {
		t.Fatal("an approval for the screen opens a terminal")
	}
	// While the desktop asks its own question, the notice is out of the
	// way of the dialog's buttons; it is back afterwards.
	before := len(p.shown)
	back := f.c.HideNotice(testRequestID)
	if p.hidden != 1 {
		t.Fatalf("hidden %d times, want once", p.hidden)
	}
	back()
	if len(p.shown) != before+1 || p.last().Summary != "Remote support approved" {
		t.Fatalf("the notice did not come back: %+v", p.last())
	}
	p.actions <- ActionClosed
	eventually(t, "the dismissal", func() bool { return p.isClosed() })
	shown := f.desktop.count(alice.ID)

	done := f.c.ScreenSessionStarted(&pb.RemoteShellStart{SessionId: testID, RequestId: testRequestID, RequestedBy: "operator"},
		approval, true, func(string) {})
	if f.desktop.count(alice.ID) != shown+1 {
		t.Fatal("the session was not announced after the notice was dismissed")
	}
	if n := f.desktop.prompt(t, alice.ID).last(); n.Summary != "Remote support session in progress" || !strings.Contains(n.Body, "viewing and controlling") {
		t.Fatalf("session notice = %+v", n)
	}
	done()
}

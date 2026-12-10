// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/VuteTech/Bor/server/internal/models"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// newDesktopFixture is a server where desktop assistance is switched on
// and the node reported what the capability says. The shell's mode is
// consent.
func newDesktopFixture(t *testing.T, consent string, screen *models.RemoteDesktopCapability) *shellFixture {
	t.Helper()
	f := newShellFixture(t, consent, &models.RemoteShellCapability{Enabled: true})
	f.settings.kv[remoteDesktopKeyEnabled] = "true"
	f.svc.facts = shellFacts{capability: &models.RemoteShellCapability{Enabled: true}, screen: screen}
	return f
}

var screenReady = &models.RemoteDesktopCapability{Enabled: true, Available: true}

func testJPEG(n int) []byte {
	out := make([]byte, n)
	out[0], out[1] = 0xff, 0xd8
	return out
}

func TestRemoteDesktopStatus(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name     string
		screen   *models.RemoteDesktopCapability
		mutate   func(f *shellFixture)
		wantCode string
	}{
		{"asks the user", screenReady, nil, "approval_required"},
		{"switched off", screenReady, func(f *shellFixture) { f.settings.kv[remoteDesktopKeyEnabled] = "false" }, "disabled"},
		{"off in the configuration", screenReady, func(f *shellFixture) { f.svc.desktopDisabledByConfig = true }, "disabled_by_config"},
		{"old agent", nil, nil, "unsupported"},
		{"off on the node", &models.RemoteDesktopCapability{Available: true}, nil, "disabled_on_node"},
		{"no library", &models.RemoteDesktopCapability{Enabled: true, Reason: "no_pipewire"}, nil, "unavailable"},
		{"shell switched off", screenReady, func(f *shellFixture) { f.settings.kv[remoteShellKeyEnabled] = "false" }, "approval_required"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The shell would start at once with nothing shown; the
			// screen of a user is still never shown without asking.
			f := newDesktopFixture(t, models.RemoteShellConsentSilent, tt.screen)
			if tt.mutate != nil {
				tt.mutate(f)
			}
			st, err := f.svc.DesktopStatus(ctx, f.node, f.actor.UserID)
			if err != nil {
				t.Fatal(err)
			}
			if st.Code != tt.wantCode {
				t.Fatalf("code = %q (%s), want %q", st.Code, st.Message, tt.wantCode)
			}
			if tt.wantCode == "approval_required" && (st.Consent != models.RemoteShellConsentApproval || !st.NeedsApproval || st.Recorded) {
				t.Fatalf("status = %+v, want the approval mode and no recording", st)
			}
		})
	}

	t.Run("the node's floor applies", func(t *testing.T) {
		f := newDesktopFixture(t, models.RemoteShellConsentSilent, screenReady)
		f.svc.facts = shellFacts{
			capability: &models.RemoteShellCapability{MinConsent: models.RemoteShellConsentApprovalPassword, MaxDurationSeconds: 600},
			screen:     screenReady,
		}
		st, _ := f.svc.DesktopStatus(ctx, f.node, f.actor.UserID)
		if st.Consent != models.RemoteShellConsentApprovalPassword || st.MaxSessionSeconds != 600 {
			t.Fatalf("consent %q, max %d; want the node's password mode and 600 s", st.Consent, st.MaxSessionSeconds)
		}
	})
}

func TestRemoteDesktopSettingsValidation(t *testing.T) {
	ctx := context.Background()
	f := newDesktopFixture(t, "approval", screenReady)
	good := models.RemoteDesktopSettings{Enabled: true, MaxSessionSeconds: 1800, MaxFPS: 10, Quality: 60, AllowControl: true}
	for name, change := range map[string]func(s *models.RemoteDesktopSettings){
		"session too short": func(s *models.RemoteDesktopSettings) { s.MaxSessionSeconds = 10 },
		"session too long":  func(s *models.RemoteDesktopSettings) { s.MaxSessionSeconds = 9 * 3600 },
		"no frames":         func(s *models.RemoteDesktopSettings) { s.MaxFPS = 0 },
		"too many frames":   func(s *models.RemoteDesktopSettings) { s.MaxFPS = 60 },
		"quality too low":   func(s *models.RemoteDesktopSettings) { s.Quality = 5 },
		"quality too high":  func(s *models.RemoteDesktopSettings) { s.Quality = 100 },
	} {
		in := good
		change(&in)
		if err := f.svc.UpdateDesktopSettings(ctx, &in); shellCode(err) != "invalid" {
			t.Errorf("%s: %v, want invalid", name, err)
		}
	}
	if err := f.svc.UpdateDesktopSettings(ctx, &good); err != nil {
		t.Fatal(err)
	}
	got, err := f.svc.DesktopSettings(ctx)
	if err != nil || *got != good {
		t.Fatalf("settings = %+v, %v; want %+v", got, err, good)
	}
	f.svc.desktopDisabledByConfig = true
	if err := f.svc.UpdateDesktopSettings(ctx, &good); shellCode(err) != "disabled_by_config" {
		t.Fatalf("update with the configuration switch off = %v", err)
	}
}

// approveDesktop files a desktop request and lets a user of the node
// allow it.
func approveDesktop(t *testing.T, f *shellFixture) *models.RemoteShellRequest {
	t.Helper()
	ctx := context.Background()
	req, err := f.svc.RequestDesktop(ctx, f.node, f.actor, "ticket 4711, printer", false)
	if err != nil {
		t.Fatalf("RequestDesktop: %v", err)
	}
	if open, derr := f.svc.Decision(ctx, f.node.ID, req.ID, shellAllowed, "alice"); derr != nil || !open {
		t.Fatalf("Decision(allowed) = %v, %v", open, derr)
	}
	return req
}

func TestRemoteDesktopRequestIsItsOwnKind(t *testing.T) {
	ctx := context.Background()
	f := newDesktopFixture(t, "approval", screenReady)

	// An approval for a terminal shows no screen.
	shellReq, err := f.svc.Request(ctx, f.node, f.actor, "a terminal, please")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.svc.Decision(ctx, f.node.ID, shellReq.ID, shellAllowed, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err = f.svc.StartDesktop(ctx, f.node, f.actor, false); shellCode(err) != "approval_required" {
		t.Fatalf("StartDesktop under a shell approval = %v, want approval_required", err)
	}

	req := approveDesktop(t, f)
	if req.Kind != models.RemoteAccessDesktop {
		t.Fatalf("kind = %q", req.Kind)
	}
	sent := f.sender.accessSent()
	last := sent[len(sent)-1]
	if last.GetKind() != pb.RemoteAccessKind_REMOTE_ACCESS_KIND_DESKTOP || last.GetRecorded() {
		t.Fatalf("access sent = %v, want a desktop request that is not recorded", last)
	}
	// And the other way round: the shell's status still shows its own
	// request.
	st, _ := f.svc.Status(ctx, f.node, f.actor.UserID)
	if st.Request == nil || st.Request.ID != shellReq.ID {
		t.Fatalf("the shell's request = %+v, want %s", st.Request, shellReq.ID)
	}
	if _, err = f.svc.RequestDesktop(ctx, f.node, f.actor, "once more, please", false); shellCode(err) != "request_open" {
		t.Fatalf("second desktop request = %v, want request_open", err)
	}
}

func TestRemoteDesktopSessionRelay(t *testing.T) {
	ctx := context.Background()
	f := newDesktopFixture(t, "approval", screenReady)
	req := approveDesktop(t, f)

	session, err := f.svc.StartDesktop(ctx, f.node, f.actor, false)
	if err != nil {
		t.Fatalf("StartDesktop: %v", err)
	}
	if session.Kind != models.RemoteAccessDesktop || session.RequestID != req.ID || session.Reason != "ticket 4711, printer" {
		t.Fatalf("session = %+v", session)
	}
	start := f.sender.screens[0]
	if start.GetSessionId() != session.ID || start.GetRequestId() != req.ID || start.GetMaxFps() != 15 ||
		start.GetQuality() != 70 || start.GetMaxSide() != 1920 || start.GetMaxDurationSeconds() != 3600 {
		t.Fatalf("start = %v", start)
	}
	// A terminal can run beside it; a second desktop session cannot.
	if _, err = f.svc.StartDesktop(ctx, f.node, f.actor, false); shellCode(err) != "busy" {
		t.Fatalf("second StartDesktop = %v, want busy", err)
	}

	if _, err = f.svc.AttachDesktopAgent(session.ID, "another-node"); err == nil {
		t.Fatal("a foreign node attached to the session")
	}
	if _, err = f.svc.AttachDesktopBrowser(session.ID, "user-2"); err == nil {
		t.Fatal("another operator attached to the session")
	}
	relay, err := f.svc.AttachDesktopAgent(session.ID, f.node.Name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.svc.AttachDesktopAgent(session.ID, f.node.Name); err == nil {
		t.Fatal("the agent attached twice")
	}
	if _, err = f.svc.AttachDesktopBrowser(session.ID, f.actor.UserID); err != nil {
		t.Fatal(err)
	}

	relay.Started(ctx, 1280, 800, "KDE", models.RemoteShellConsentApproval, true)
	ev := <-relay.ToBrowser()
	if ev.State == nil || ev.State.State != models.RemoteShellStateActive || ev.State.Width != 1280 || ev.State.Desktop != "KDE" {
		t.Fatalf("state event = %+v", ev.State)
	}
	// A view session: the node's claim of control is not believed, and
	// input goes nowhere.
	if ev.State.Control || ev.State.ControlDeclined {
		t.Fatalf("state event = %+v, want a view session", ev.State)
	}
	relay.Input(ctx, desktopKey(0x61))
	select {
	case got := <-relay.ToAgent():
		t.Fatalf("input of a view session reached the agent: %v", got)
	default:
	}
	frame := &pb.RemoteDesktopFrame{Sequence: 1, Width: 1280, Height: 800, Complete: true, Rects: []*pb.RemoteDesktopRect{
		{X: 64, Y: 128, Width: 64, Height: 64, Jpeg: testJPEG(100)},
	}}
	if !relay.Picture(ctx, frame) {
		t.Fatal("the picture was not passed on")
	}
	ev = <-relay.ToBrowser()
	if len(ev.Frame) != 12+12+100 || binary.BigEndian.Uint32(ev.Frame) != 1 || binary.BigEndian.Uint16(ev.Frame[4:]) != 1280 ||
		binary.BigEndian.Uint16(ev.Frame[8:]) != 1 || ev.Frame[10] != 1 || binary.BigEndian.Uint16(ev.Frame[14:]) != 128 {
		t.Fatalf("frame for the browser = %v", ev.Frame[:24])
	}

	// Only what was sent can be acknowledged, and only once.
	relay.Ack(7)
	relay.Ack(1)
	relay.Ack(1)
	select {
	case ack := <-relay.ToAgent():
		if ack.GetAck().GetSequence() != 1 {
			t.Fatalf("ack = %v", ack)
		}
	case <-time.After(time.Second):
		t.Fatal("the acknowledgement did not reach the agent")
	}
	select {
	case extra := <-relay.ToAgent():
		t.Fatalf("unexpected frame for the agent: %v", extra)
	default:
	}

	relay.End("user_ended", "")
	if reason := f.store.waitEnd(t); reason != "user_ended" {
		t.Fatalf("end reason = %q", reason)
	}
	<-relay.Finished()
	stored, _ := f.store.Get(ctx, session.ID)
	if stored.Shell != "KDE" || stored.BytesOut != int64(len(ev.Frame)) || stored.BytesIn != 0 {
		t.Fatalf("stored session = %+v", stored)
	}
	if f.svc.OpenSessions() != 0 {
		t.Fatal("the session is still counted as open")
	}
}

func TestRemoteDesktopDistrustsTheNode(t *testing.T) {
	ctx := context.Background()
	rect := func(change func(r *pb.RemoteDesktopRect)) *pb.RemoteDesktopFrame {
		r := &pb.RemoteDesktopRect{X: 0, Y: 0, Width: 64, Height: 64, Jpeg: testJPEG(16)}
		change(r)
		return &pb.RemoteDesktopFrame{Sequence: 1, Width: 640, Height: 480, Rects: []*pb.RemoteDesktopRect{r}}
	}
	bad := map[string]*pb.RemoteDesktopFrame{
		"outside to the right": rect(func(r *pb.RemoteDesktopRect) { r.X = 600 }),
		"outside below":        rect(func(r *pb.RemoteDesktopRect) { r.Y = 479; r.Height = 2 }),
		"overflowing":          rect(func(r *pb.RemoteDesktopRect) { r.X = 1; r.Width = 1<<32 - 1 }),
		"empty":                rect(func(r *pb.RemoteDesktopRect) { r.Width = 0 }),
		"not a JPEG":           rect(func(r *pb.RemoteDesktopRect) { r.Jpeg = []byte("<svg onload=alert(1)>") }),
		"too large":            rect(func(r *pb.RemoteDesktopRect) { r.Jpeg = testJPEG(2 << 20) }),
		"no size":              {Sequence: 1},
		"huge picture":         {Sequence: 1, Width: 100000, Height: 10},
		"no sequence":          {Width: 640, Height: 480},
	}
	for name, frame := range bad {
		if _, err := EncodeDesktopFrame(frame); err == nil {
			t.Errorf("%s: the frame was accepted", name)
		}
	}

	f := newDesktopFixture(t, "approval", screenReady)
	approveDesktop(t, f)
	session, err := f.svc.StartDesktop(ctx, f.node, f.actor, false)
	if err != nil {
		t.Fatal(err)
	}
	relay, _ := f.svc.AttachDesktopAgent(session.ID, f.node.Name)
	good := &pb.RemoteDesktopFrame{Sequence: 1, Width: 640, Height: 480}
	if relay.Picture(ctx, good) {
		t.Fatal("a picture was passed on before the session started")
	}
	if reason := f.store.waitEnd(t); reason != "protocol_error" {
		t.Fatalf("end reason = %q, want protocol_error", reason)
	}
}

func TestRemoteDesktopEndsWithItsApprovalAndSwitch(t *testing.T) {
	ctx := context.Background()
	t.Run("the user withdraws", func(t *testing.T) {
		f := newDesktopFixture(t, "approval", screenReady)
		req := approveDesktop(t, f)
		if _, err := f.svc.StartDesktop(ctx, f.node, f.actor, false); err != nil {
			t.Fatal(err)
		}
		if _, err := f.svc.Decision(ctx, f.node.ID, req.ID, shellWithdrawn, "alice"); err != nil {
			t.Fatal(err)
		}
		if reason := f.store.waitEnd(t); reason != "revoked" {
			t.Fatalf("end reason = %q, want revoked", reason)
		}
	})
	t.Run("switched off", func(t *testing.T) {
		f := newDesktopFixture(t, "approval", screenReady)
		approveDesktop(t, f)
		if _, err := f.svc.StartDesktop(ctx, f.node, f.actor, false); err != nil {
			t.Fatal(err)
		}
		if err := f.svc.UpdateDesktopSettings(ctx, &models.RemoteDesktopSettings{MaxSessionSeconds: 3600, MaxFPS: 15, Quality: 70}); err != nil {
			t.Fatal(err)
		}
		if reason := f.store.waitEnd(t); reason != "revoked" {
			t.Fatalf("end reason = %q, want revoked", reason)
		}
	})
	t.Run("terminated by an administrator", func(t *testing.T) {
		f := newDesktopFixture(t, "approval", screenReady)
		approveDesktop(t, f)
		session, err := f.svc.StartDesktop(ctx, f.node, f.actor, false)
		if err != nil {
			t.Fatal(err)
		}
		if err = f.svc.Terminate(ctx, session.ID, RemoteShellActor{UserID: "user-9", Username: "chief"}); err != nil {
			t.Fatal(err)
		}
		if reason := f.store.waitEnd(t); reason != "terminated" {
			t.Fatalf("end reason = %q, want terminated", reason)
		}
	})
	t.Run("nobody answers the desktop's question", func(t *testing.T) {
		f := newDesktopFixture(t, "approval", screenReady)
		approveDesktop(t, f)
		f.svc.startTimeout = 20 * time.Millisecond
		if _, err := f.svc.StartDesktop(ctx, f.node, f.actor, false); err != nil {
			t.Fatal(err)
		}
		if reason := f.store.waitEnd(t); reason != "agent_timeout" {
			t.Fatalf("end reason = %q, want agent_timeout", reason)
		}
	})
}

// desktopKey is the press of the key with a key symbol.
func desktopKey(keysym uint32) *pb.RemoteDesktopInput {
	return &pb.RemoteDesktopInput{Event: &pb.RemoteDesktopInput_Key{
		Key: &pb.RemoteDesktopKey{Key: &pb.RemoteDesktopKey_Keysym{Keysym: keysym}, Down: true},
	}}
}

var screenWithControl = &models.RemoteDesktopCapability{Enabled: true, Available: true, Control: true}

// controlSession opens a desktop session under an approved request that
// asked for control and attaches both ends.
func controlSession(t *testing.T, f *shellFixture, mayControl bool) (*DesktopRelay, *pb.RemoteDesktopStart) {
	t.Helper()
	ctx := context.Background()
	req, err := f.svc.RequestDesktop(ctx, f.node, f.actor, "ticket 4711, printer", true)
	if err != nil {
		t.Fatalf("RequestDesktop: %v", err)
	}
	if !req.Control || !f.sender.access[len(f.sender.access)-1].GetControl() {
		t.Fatalf("the request does not ask for control: %+v", req)
	}
	if open, derr := f.svc.Decision(ctx, f.node.ID, req.ID, shellAllowed, "alice"); derr != nil || !open {
		t.Fatalf("Decision(allowed) = %v, %v", open, derr)
	}
	session, err := f.svc.StartDesktop(ctx, f.node, f.actor, mayControl)
	if err != nil {
		t.Fatalf("StartDesktop: %v", err)
	}
	relay, err := f.svc.AttachDesktopAgent(session.ID, f.node.Name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.svc.AttachDesktopBrowser(session.ID, f.actor.UserID); err != nil {
		t.Fatal(err)
	}
	return relay, f.sender.screens[len(f.sender.screens)-1]
}

func TestRemoteDesktopControl(t *testing.T) {
	ctx := context.Background()

	t.Run("status offers control only when the setting and the node allow it", func(t *testing.T) {
		f := newDesktopFixture(t, "approval", screenWithControl)
		if st, _ := f.svc.DesktopStatus(ctx, f.node, f.actor.UserID); !st.Control {
			t.Fatal("control is not on offer")
		}
		f.settings.kv[remoteDesktopKeyControl] = "false"
		if st, _ := f.svc.DesktopStatus(ctx, f.node, f.actor.UserID); st.Control {
			t.Fatal("control is on offer although it is switched off")
		}
		if _, err := f.svc.RequestDesktop(ctx, f.node, f.actor, "ticket 4711, printer", true); shellCode(err) != "control_unavailable" {
			t.Fatalf("request for control = %v, want control_unavailable", err)
		}
		f = newDesktopFixture(t, "approval", screenReady)
		if _, err := f.svc.RequestDesktop(ctx, f.node, f.actor, "ticket 4711, printer", true); shellCode(err) != "control_unavailable" {
			t.Fatalf("request for control on a view-only node = %v, want control_unavailable", err)
		}
	})

	t.Run("granted: input reaches the agent", func(t *testing.T) {
		f := newDesktopFixture(t, "approval", screenWithControl)
		relay, start := controlSession(t, f, true)
		if !start.GetControl() {
			t.Fatal("the agent was not asked for control")
		}
		relay.Started(ctx, 1280, 800, "KDE", models.RemoteShellConsentApproval, true)
		if ev := <-relay.ToBrowser(); !ev.State.Control || ev.State.ControlDeclined {
			t.Fatalf("state event = %+v, want control", ev.State)
		}
		relay.Input(ctx, desktopKey(0x61))
		relay.Input(ctx, desktopKey(0x03)) // not a key symbol
		relay.Input(ctx, &pb.RemoteDesktopInput{Event: &pb.RemoteDesktopInput_Button{Button: &pb.RemoteDesktopButton{Button: 30, Down: true}}})
		select {
		case got := <-relay.ToAgent():
			if got.GetInput().GetKey().GetKeysym() != 0x61 {
				t.Fatalf("the agent got %v, want the key", got)
			}
		case <-time.After(time.Second):
			t.Fatal("the key did not reach the agent")
		}
		select {
		case extra := <-relay.ToAgent():
			t.Fatalf("malformed input reached the agent: %v", extra)
		default:
		}
		stored, _ := f.store.Get(ctx, relay.SessionID())
		if !stored.Control {
			t.Fatal("the session is not recorded as controlled")
		}

		// Switching control off ends the session that has it.
		settings, _ := f.svc.DesktopSettings(ctx)
		settings.AllowControl = false
		if err := f.svc.UpdateDesktopSettings(ctx, settings); err != nil {
			t.Fatal(err)
		}
		if reason := f.store.waitEnd(t); reason != "revoked" {
			t.Fatalf("end reason = %q, want revoked", reason)
		}
	})

	t.Run("the user allowed viewing only", func(t *testing.T) {
		f := newDesktopFixture(t, "approval", screenWithControl)
		relay, _ := controlSession(t, f, true)
		relay.Started(ctx, 1280, 800, "GNOME", models.RemoteShellConsentApproval, false)
		if ev := <-relay.ToBrowser(); ev.State.Control || !ev.State.ControlDeclined {
			t.Fatalf("state event = %+v, want control declined", ev.State)
		}
		relay.Input(ctx, desktopKey(0x61))
		select {
		case got := <-relay.ToAgent():
			t.Fatalf("input reached the agent without control: %v", got)
		default:
		}
		relay.End("closed", "")
		f.store.waitEnd(t)
	})

	t.Run("an operator who lost the permission gets a view session", func(t *testing.T) {
		f := newDesktopFixture(t, "approval", screenWithControl)
		relay, start := controlSession(t, f, false)
		if start.GetControl() {
			t.Fatal("the agent was asked for control")
		}
		relay.Started(ctx, 1280, 800, "KDE", models.RemoteShellConsentApproval, true)
		if ev := <-relay.ToBrowser(); ev.State.Control || ev.State.ControlDeclined {
			t.Fatalf("state event = %+v, want a view session", ev.State)
		}
		relay.End("closed", "")
		f.store.waitEnd(t)
	})
}

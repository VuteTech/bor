// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VuteTech/Bor/server/internal/models"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

type shellStore struct {
	mu       sync.Mutex
	sessions map[string]*models.RemoteShellSession
	ended    chan string
}

func newShellStore() *shellStore {
	return &shellStore{sessions: map[string]*models.RemoteShellSession{}, ended: make(chan string, 16)}
}

func (s *shellStore) Create(_ context.Context, in *models.RemoteShellSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	in.State = models.RemoteShellStateStarting
	in.CreatedAt = time.Now()
	cp := *in
	s.sessions[in.ID] = &cp
	return nil
}

func (s *shellStore) Get(_ context.Context, id string) (*models.RemoteShellSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.sessions[id]; ok {
		cp := *v
		return &cp, nil
	}
	return nil, nil
}

func (s *shellStore) MarkActive(_ context.Context, id, consent, shell string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.sessions[id]; ok {
		v.State, v.AppliedConsent, v.Shell = models.RemoteShellStateActive, consent, shell
	}
	return nil
}

func (s *shellStore) End(_ context.Context, id, reason, message string, in, out int64) error {
	s.mu.Lock()
	if v, ok := s.sessions[id]; ok && v.State != models.RemoteShellStateEnded {
		v.State, v.EndReason, v.EndMessage, v.BytesIn, v.BytesOut = models.RemoteShellStateEnded, reason, message, in, out
	}
	s.mu.Unlock()
	s.ended <- reason
	return nil
}

func (s *shellStore) EndOpen(context.Context, string) ([]*models.RemoteShellSession, error) {
	return nil, nil
}

func (s *shellStore) OpenForNode(_ context.Context, nodeID string) (*models.RemoteShellSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range s.sessions {
		if v.NodeID == nodeID && v.State != models.RemoteShellStateEnded {
			cp := *v
			return &cp, nil
		}
	}
	return nil, nil
}

func (s *shellStore) ListForNode(_ context.Context, nodeID, userID string, _ int) ([]*models.RemoteShellSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*models.RemoteShellSession
	for _, v := range s.sessions {
		if v.NodeID == nodeID && (userID == "" || v.UserID == userID) {
			cp := *v
			out = append(out, &cp)
		}
	}
	return out, nil
}

func (s *shellStore) waitEnd(t *testing.T) string {
	t.Helper()
	select {
	case reason := <-s.ended:
		return reason
	case <-time.After(5 * time.Second):
		t.Fatal("the session did not end")
		return ""
	}
}

type shellSettings struct {
	mu sync.Mutex
	kv map[string]string
}

func (s *shellSettings) Get(_ context.Context, key string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.kv[key], nil
}

func (s *shellSettings) Set(_ context.Context, key, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.kv[key] = value
	return nil
}

type shellFacts struct{ capability *models.RemoteShellCapability }

func (f shellFacts) GetNodeFact(_ context.Context, _, _ string, dest any) (*models.NodeFact, error) {
	if f.capability == nil {
		return nil, nil
	}
	raw, _ := json.Marshal(f.capability)
	_ = json.Unmarshal(raw, dest)
	return &models.NodeFact{Kind: models.FactRemoteShell}, nil
}

type shellSender struct {
	mu        sync.Mutex
	connected bool
	sent      []*pb.RemoteShellStart
}

func (s *shellSender) SendRemoteShellStart(_ string, start *pb.RemoteShellStart) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.connected {
		return false
	}
	s.sent = append(s.sent, start)
	return true
}

type shellFixture struct {
	svc      *RemoteShellService
	store    *shellStore
	settings *shellSettings
	sender   *shellSender
	node     *models.Node
	actor    RemoteShellActor
}

func newShellFixture(t *testing.T, consent string, capability *models.RemoteShellCapability) *shellFixture {
	t.Helper()
	f := &shellFixture{
		store: newShellStore(),
		settings: &shellSettings{kv: map[string]string{
			remoteShellKeyEnabled: "true", remoteShellKeyConsent: consent,
			remoteShellKeyMax: "3600", remoteShellKeyIdle: "900",
		}},
		sender: &shellSender{connected: true},
		node:   &models.Node{ID: "node-1", Name: "alpha", StatusCached: models.NodeStatusOnline, NodeGroupIDs: []string{"g1"}},
		actor:  RemoteShellActor{UserID: "user-1", Username: "operator"},
	}
	f.svc = NewRemoteShellService(f.store, f.settings, shellFacts{capability}, f.sender, nil, false)
	f.svc.tick = 5 * time.Millisecond
	return f
}

func shellCode(err error) string {
	var refusal *RemoteShellError
	if errors.As(err, &refusal) {
		return refusal.Code
	}
	if err != nil {
		return "error: " + err.Error()
	}
	return ""
}

func TestRemoteShellStatus(t *testing.T) {
	enabled := &models.RemoteShellCapability{Enabled: true}
	tests := []struct {
		name       string
		consent    string
		capability *models.RemoteShellCapability
		mutate     func(f *shellFixture)
		wantCode   string
		wantMode   string
		wantMax    int
	}{
		{name: "notify is available", consent: "notify", capability: enabled, wantMode: "notify", wantMax: 3600},
		{name: "silent is available", consent: "silent", capability: enabled, wantMode: "silent", wantMax: 3600},
		{name: "switched off", consent: "notify", capability: enabled,
			mutate: func(f *shellFixture) { f.settings.kv[remoteShellKeyEnabled] = "false" }, wantCode: "disabled", wantMode: "notify", wantMax: 3600},
		{name: "agent without support", consent: "notify", wantCode: "unsupported", wantMode: "notify", wantMax: 3600},
		{name: "disabled on the node", consent: "notify", capability: &models.RemoteShellCapability{}, wantCode: "disabled_on_node", wantMode: "notify", wantMax: 3600},
		{name: "approval cannot be asked for", consent: "approval", capability: enabled, wantCode: "approval_unavailable", wantMode: "approval", wantMax: 3600},
		{name: "the node tightens the consent", consent: "silent",
			capability: &models.RemoteShellCapability{Enabled: true, MinConsent: "notify"}, wantMode: "notify", wantMax: 3600},
		{name: "the node demands approval", consent: "silent",
			capability: &models.RemoteShellCapability{Enabled: true, MinConsent: "approval_password"}, wantCode: "approval_unavailable", wantMode: "approval_password", wantMax: 3600},
		{name: "the node caps the length", consent: "notify",
			capability: &models.RemoteShellCapability{Enabled: true, MaxDurationSeconds: 600}, wantMode: "notify", wantMax: 600},
		{name: "offline node", consent: "notify", capability: enabled,
			mutate: func(f *shellFixture) { f.node.StatusCached = models.NodeStatusOffline }, wantCode: "offline", wantMode: "notify", wantMax: 3600},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newShellFixture(t, tt.consent, tt.capability)
			if tt.mutate != nil {
				tt.mutate(f)
			}
			st, err := f.svc.Status(context.Background(), f.node)
			if err != nil {
				t.Fatalf("Status: %v", err)
			}
			if st.Code != tt.wantCode || st.Available != (tt.wantCode == "") {
				t.Errorf("code = %q available = %v, want code %q", st.Code, st.Available, tt.wantCode)
			}
			if st.Consent != tt.wantMode {
				t.Errorf("consent = %q, want %q", st.Consent, tt.wantMode)
			}
			if st.MaxSessionSeconds != tt.wantMax {
				t.Errorf("max = %d, want %d", st.MaxSessionSeconds, tt.wantMax)
			}
			if st.IdleTimeoutSeconds > st.MaxSessionSeconds {
				t.Errorf("idle timeout %d exceeds the session length %d", st.IdleTimeoutSeconds, st.MaxSessionSeconds)
			}
		})
	}
}

func TestRemoteShellDisabledByConfig(t *testing.T) {
	f := newShellFixture(t, "notify", &models.RemoteShellCapability{Enabled: true})
	f.svc.disabledByConfig = true
	st, err := f.svc.Status(context.Background(), f.node)
	if err != nil || st.Code != "disabled_by_config" {
		t.Fatalf("status = %+v, %v; want disabled_by_config", st, err)
	}
	settings, err := f.svc.Settings(context.Background())
	if err != nil || settings.Enabled || !settings.DisabledByConfig {
		t.Fatalf("settings = %+v, %v; want disabled and locked", settings, err)
	}
	err = f.svc.UpdateSettings(context.Background(), &models.RemoteShellSettings{Enabled: true, Consent: "notify", MaxSessionSeconds: 600, IdleTimeoutSeconds: 60})
	if shellCode(err) != "disabled_by_config" {
		t.Fatalf("UpdateSettings = %v, want disabled_by_config", err)
	}
	if _, err := f.svc.Start(context.Background(), f.node, f.actor, "a valid reason", 80, 24); shellCode(err) != "disabled_by_config" {
		t.Fatalf("Start = %v, want disabled_by_config", err)
	}
}

func TestRemoteShellUpdateSettingsValidation(t *testing.T) {
	tests := []struct {
		name string
		in   models.RemoteShellSettings
		ok   bool
	}{
		{"valid", models.RemoteShellSettings{Enabled: true, Consent: "notify", MaxSessionSeconds: 3600, IdleTimeoutSeconds: 900}, true},
		{"unknown consent", models.RemoteShellSettings{Consent: "always", MaxSessionSeconds: 3600, IdleTimeoutSeconds: 900}, false},
		{"session too long", models.RemoteShellSettings{Consent: "notify", MaxSessionSeconds: 9 * 3600, IdleTimeoutSeconds: 900}, false},
		{"session too short", models.RemoteShellSettings{Consent: "notify", MaxSessionSeconds: 30, IdleTimeoutSeconds: 30}, false},
		{"idle above the length", models.RemoteShellSettings{Consent: "notify", MaxSessionSeconds: 600, IdleTimeoutSeconds: 900}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newShellFixture(t, "notify", nil)
			err := f.svc.UpdateSettings(context.Background(), &tt.in)
			if (err == nil) != tt.ok {
				t.Fatalf("UpdateSettings = %v, want ok=%v", err, tt.ok)
			}
		})
	}
}

func TestRemoteShellStartRefusals(t *testing.T) {
	enabled := &models.RemoteShellCapability{Enabled: true}
	tests := []struct {
		name   string
		reason string
		mutate func(f *shellFixture)
		want   string
	}{
		{name: "reason too short", reason: "hi", want: "invalid_reason"},
		{name: "reason too long", reason: strings.Repeat("x", 201), want: "invalid_reason"},
		{name: "reason with a line break", reason: "first line\nsecond", want: "invalid_reason"},
		{name: "agent not connected", reason: "a valid reason", mutate: func(f *shellFixture) { f.sender.connected = false }, want: "offline"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newShellFixture(t, "notify", enabled)
			if tt.mutate != nil {
				tt.mutate(f)
			}
			_, err := f.svc.Start(context.Background(), f.node, f.actor, tt.reason, 80, 24)
			if shellCode(err) != tt.want {
				t.Fatalf("Start = %v, want code %q", err, tt.want)
			}
			if tt.want == "offline" && f.store.waitEnd(t) != "not_connected" {
				t.Error("a session that could not be sent must be recorded as ended")
			}
			if f.svc.OpenSessions() != 0 {
				t.Errorf("open sessions = %d, want 0", f.svc.OpenSessions())
			}
		})
	}
}

func TestRemoteShellSessionRelay(t *testing.T) {
	f := newShellFixture(t, "notify", &models.RemoteShellCapability{Enabled: true})
	ctx := context.Background()
	session, err := f.svc.Start(ctx, f.node, f.actor, "  repair the printer  ", 0, 0)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if session.Reason != "repair the printer" || session.Consent != "notify" || len(session.ID) != 32 {
		t.Fatalf("session = %+v", session)
	}
	sent := f.sender.sent[0]
	if sent.GetSessionId() != session.ID || sent.GetConsent() != pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_NOTIFY ||
		sent.GetCols() != 80 || sent.GetRows() != 24 || sent.GetMaxDurationSeconds() != 3600 || sent.GetIdleTimeoutSeconds() != 900 {
		t.Fatalf("start command = %+v", sent)
	}

	// One session per node.
	if _, serr := f.svc.Start(ctx, f.node, f.actor, "a second session", 80, 24); shellCode(serr) != "busy" {
		t.Fatalf("second Start = %v, want busy", serr)
	}

	// Only the node of the session and the operator who asked may attach.
	if _, aerr := f.svc.AttachAgent(session.ID, "another-node"); aerr == nil {
		t.Fatal("another node attached to the session")
	}
	if _, aerr := f.svc.AttachBrowser(session.ID, "another-user"); aerr == nil {
		t.Fatal("another user attached to the session")
	}
	agent, err := f.svc.AttachAgent(session.ID, f.node.Name)
	if err != nil {
		t.Fatalf("AttachAgent: %v", err)
	}
	browser, err := f.svc.AttachBrowser(session.ID, f.actor.UserID)
	if err != nil {
		t.Fatalf("AttachBrowser: %v", err)
	}
	if _, err := f.svc.AttachAgent(session.ID, f.node.Name); err == nil {
		t.Fatal("the agent attached twice")
	}
	if _, err := f.svc.AttachBrowser(session.ID, f.actor.UserID); err == nil {
		t.Fatal("the browser attached twice")
	}
	if got := browser.Snapshot(); got.State != models.RemoteShellStateStarting {
		t.Fatalf("snapshot before the start = %+v", got)
	}

	agent.Started(ctx, "/bin/bash", "notify")
	ev := <-browser.ToBrowser()
	if ev.State == nil || ev.State.State != models.RemoteShellStateActive || ev.State.Shell != "/bin/bash" || ev.State.MaxSeconds <= 0 {
		t.Fatalf("state event = %+v", ev.State)
	}

	if !browser.Input(ctx, []byte("ls\n")) || !browser.Resize(ctx, 120, 40) {
		t.Fatal("input or resize was not queued")
	}
	if got := (<-agent.ToAgent()).GetInput(); string(got) != "ls\n" {
		t.Fatalf("input = %q", got)
	}
	if got := (<-agent.ToAgent()).GetResize(); got.GetCols() != 120 || got.GetRows() != 40 {
		t.Fatalf("resize = %+v", got)
	}
	// A nonsensical size is dropped, not forwarded.
	browser.Resize(ctx, 0, 100000)
	select {
	case frame := <-agent.ToAgent():
		t.Fatalf("unexpected frame %+v", frame)
	default:
	}
	if !agent.Output(ctx, []byte("file\n")) {
		t.Fatal("output was not queued")
	}
	if got := <-browser.ToBrowser(); string(got.Output) != "file\n" {
		t.Fatalf("output = %q", got.Output)
	}

	agent.End("shell_exited", "")
	agent.End("agent_disconnected", "late") // only the first end counts
	if reason := f.store.waitEnd(t); reason != "shell_exited" {
		t.Fatalf("end reason = %q", reason)
	}
	<-browser.Done()
	if browser.Input(ctx, []byte("x")) {
		t.Error("input was accepted after the end")
	}
	stored, _ := f.store.Get(ctx, session.ID)
	if stored.State != models.RemoteShellStateEnded || stored.BytesIn != 3 || stored.BytesOut != 5 || stored.Shell != "/bin/bash" {
		t.Fatalf("stored session = %+v", stored)
	}
	deadline := time.Now().Add(2 * time.Second)
	for f.svc.OpenSessions() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if f.svc.OpenSessions() != 0 {
		t.Fatal("the ended session is still held")
	}
	// The node is free again.
	if _, err := f.svc.Start(ctx, f.node, f.actor, "a new session", 80, 24); err != nil {
		t.Fatalf("Start after the end: %v", err)
	}
}

func TestRemoteShellTimeouts(t *testing.T) {
	tests := []struct {
		name  string
		setup func(f *shellFixture)
		start bool
		want  string
	}{
		{name: "agent never answers", setup: func(f *shellFixture) { f.svc.startTimeout = 30 * time.Millisecond }, want: "agent_timeout"},
		{name: "browser never attaches", setup: func(f *shellFixture) { f.svc.attachTimeout = 30 * time.Millisecond }, start: true, want: "abandoned"},
		{name: "idle", setup: func(f *shellFixture) { f.settings.kv[remoteShellKeyIdle] = "1" }, start: true, want: "idle_timeout"},
		{name: "maximum length", setup: func(f *shellFixture) {
			f.settings.kv[remoteShellKeyMax] = "1"
			f.settings.kv[remoteShellKeyIdle] = "1"
		}, start: true, want: "max_duration"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newShellFixture(t, "silent", &models.RemoteShellCapability{Enabled: true})
			tt.setup(f)
			session, err := f.svc.Start(context.Background(), f.node, f.actor, "a valid reason", 80, 24)
			if err != nil {
				t.Fatalf("Start: %v", err)
			}
			if tt.start {
				relay, aerr := f.svc.AttachAgent(session.ID, f.node.Name)
				if aerr != nil {
					t.Fatalf("AttachAgent: %v", aerr)
				}
				if tt.want != "abandoned" {
					if _, berr := f.svc.AttachBrowser(session.ID, f.actor.UserID); berr != nil {
						t.Fatalf("AttachBrowser: %v", berr)
					}
				}
				relay.Started(context.Background(), "/bin/sh", "silent")
				if tt.want == "max_duration" {
					// Input keeps the session from idling out first.
					stop := make(chan struct{})
					defer close(stop)
					go func() {
						for {
							select {
							case <-stop:
								return
							case <-relay.ToAgent():
							case <-time.After(20 * time.Millisecond):
								relay.Input(context.Background(), []byte("x"))
							}
						}
					}()
				}
			}
			if reason := f.store.waitEnd(t); reason != tt.want {
				t.Fatalf("end reason = %q, want %q", reason, tt.want)
			}
		})
	}
}

func TestRemoteShellSwitchOffEndsSessions(t *testing.T) {
	f := newShellFixture(t, "notify", &models.RemoteShellCapability{Enabled: true})
	ctx := context.Background()
	if _, err := f.svc.Start(ctx, f.node, f.actor, "a valid reason", 80, 24); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := f.svc.UpdateSettings(ctx, &models.RemoteShellSettings{Consent: "notify", MaxSessionSeconds: 3600, IdleTimeoutSeconds: 900}); err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}
	if reason := f.store.waitEnd(t); reason != "revoked" {
		t.Fatalf("end reason = %q, want revoked", reason)
	}
}

func TestRemoteShellRateLimit(t *testing.T) {
	f := newShellFixture(t, "notify", &models.RemoteShellCapability{Enabled: true})
	ctx := context.Background()
	for i := 0; i < remoteShellRequestsPerWindow; i++ {
		session, err := f.svc.Start(ctx, f.node, f.actor, "a valid reason", 80, 24)
		if err != nil {
			t.Fatalf("Start %d: %v", i, err)
		}
		relay, _ := f.svc.AttachAgent(session.ID, f.node.Name)
		relay.End("shell_exited", "")
		f.store.waitEnd(t)
		for f.svc.OpenSessions() != 0 {
			time.Sleep(time.Millisecond)
		}
	}
	if _, err := f.svc.Start(ctx, f.node, f.actor, "a valid reason", 80, 24); shellCode(err) != "rate_limited" {
		t.Fatalf("Start over the limit = %v, want rate_limited", err)
	}
	// Another operator is not affected.
	if _, err := f.svc.Start(ctx, f.node, RemoteShellActor{UserID: "user-2", Username: "second"}, "a valid reason", 80, 24); err != nil {
		t.Fatalf("Start by another operator: %v", err)
	}
}

func TestRemoteShellConsentOrder(t *testing.T) {
	order := []string{models.RemoteShellConsentSilent, models.RemoteShellConsentNotify, models.RemoteShellConsentApproval, models.RemoteShellConsentApprovalPassword}
	for i, a := range order {
		for j, b := range order {
			want := a
			if j > i {
				want = b
			}
			if got := models.StricterRemoteShellConsent(a, b); got != want {
				t.Errorf("stricter(%s, %s) = %s, want %s", a, b, got, want)
			}
		}
		if RemoteShellConsentFromProto(consentToProto(a)) != a {
			t.Errorf("consent %s does not survive the wire mapping", a)
		}
		if models.RemoteShellNeedsApproval(a) != (i >= 2) {
			t.Errorf("needs approval(%s) is wrong", a)
		}
	}
	if got := models.StricterRemoteShellConsent("notify", ""); got != "notify" {
		t.Errorf("an empty minimum changed the consent to %q", got)
	}
}

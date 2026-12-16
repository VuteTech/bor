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

	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/models"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

type shellStore struct {
	mu       sync.Mutex
	sessions map[string]*models.RemoteShellSession
	ended    chan string
	requests []*models.RemoteShellRequest
	groups   []models.RemoteShellGroupConsent
	records  map[string]*database.RemoteShellRecording
}

func (s *shellStore) DecideAdmin(_ context.Context, id, adminState, approver, note string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.requests {
		if r.ID == id && r.State == models.RemoteShellRequestPending && r.AdminState == models.RemoteShellAdminPending {
			r.AdminState, r.AdminApprover, r.AdminNote = adminState, approver, note
			return true, nil
		}
	}
	return false, nil
}

func (s *shellStore) RecentSessions(context.Context, time.Time, int) ([]*models.RemoteShellSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*models.RemoteShellSession
	for _, v := range s.sessions {
		cp := *v
		out = append(out, &cp)
	}
	return out, nil
}

func (s *shellStore) RecentRequests(context.Context, time.Time, int) ([]*models.RemoteShellRequest, error) {
	return s.filterRequests(func(*models.RemoteShellRequest) bool { return true }), nil
}

func (s *shellStore) SaveRecording(_ context.Context, sessionID string, rec *database.RemoteShellRecording) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.records == nil {
		s.records = map[string]*database.RemoteShellRecording{}
	}
	s.records[sessionID] = rec
	return nil
}

func (s *shellStore) GetRecording(_ context.Context, sessionID string) (*database.RemoteShellRecording, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.records[sessionID], nil
}

func (s *shellStore) PurgeRecordings(context.Context, time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := int64(len(s.records))
	s.records = nil
	return n, nil
}

// shellSealer stands in for the key-encryption key: it flips every byte
// and remembers the binding it was given.
type shellSealer struct{ off bool }

func (k shellSealer) Configured() bool { return !k.off }
func (k shellSealer) Seal(plaintext []byte, a, b, c string) (wrapped, ciphertext []byte, kekID string, err error) {
	out := make([]byte, len(plaintext))
	for i, v := range plaintext {
		out[i] = ^v
	}
	return []byte(a + "/" + b + "/" + c), out, "kek-1", nil
}
func (k shellSealer) Open(wrapped, ciphertext []byte, kekID, a, b, c string) ([]byte, error) {
	if string(wrapped) != a+"/"+b+"/"+c || kekID != "kek-1" {
		return nil, errors.New("wrong binding")
	}
	out := make([]byte, len(ciphertext))
	for i, v := range ciphertext {
		out[i] = ^v
	}
	return out, nil
}

func (s *shellStore) CreateRequest(_ context.Context, req *models.RemoteShellRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	req.State = models.RemoteShellRequestPending
	req.CreatedAt = time.Now().Add(time.Duration(len(s.requests)) * time.Millisecond)
	cp := *req
	s.requests = append(s.requests, &cp)
	return nil
}

func (s *shellStore) GetRequest(_ context.Context, id string) (*models.RemoteShellRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.requests {
		if r.ID == id {
			cp := *r
			return &cp, nil
		}
	}
	return nil, nil
}

func (s *shellStore) DecideRequest(_ context.Context, id string, from []string, state, approver string, grantUntil *time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.requests {
		if r.ID != id {
			continue
		}
		for _, f := range from {
			if r.State != f {
				continue
			}
			now := time.Now()
			r.State, r.DecidedAt, r.Waiting, r.WaitingUser = state, &now, "", ""
			if approver != "" {
				r.Approver = approver
			}
			if grantUntil != nil {
				r.GrantUntil = grantUntil
			}
			return true, nil
		}
	}
	return false, nil
}

func (s *shellStore) ReopenRequest(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.requests {
		if r.ID == id && r.State == models.RemoteShellRequestApproved {
			r.State, r.Approver, r.DecidedAt, r.GrantUntil = models.RemoteShellRequestPending, "", nil, nil
		}
	}
	return nil
}

func (s *shellStore) SetRequestWaiting(_ context.Context, id, waiting, user string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.requests {
		if r.ID == id && r.State == models.RemoteShellRequestPending {
			r.Waiting, r.WaitingUser = waiting, user
		}
	}
	return nil
}

func (s *shellStore) filterRequests(keep func(r *models.RemoteShellRequest) bool) []*models.RemoteShellRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*models.RemoteShellRequest
	for _, r := range s.requests {
		if keep(r) {
			cp := *r
			out = append(out, &cp)
		}
	}
	return out
}

func shellRequestOpen(r *models.RemoteShellRequest) bool {
	return r.State == models.RemoteShellRequestPending || r.State == models.RemoteShellRequestApproved
}

func (s *shellStore) OpenRequestsForNode(_ context.Context, nodeID string) ([]*models.RemoteShellRequest, error) {
	return s.filterRequests(func(r *models.RemoteShellRequest) bool { return r.NodeID == nodeID && shellRequestOpen(r) }), nil
}

func testKind(kind string) string {
	if kind == "" {
		return models.RemoteAccessShell
	}
	return kind
}

func (s *shellStore) LatestRequest(_ context.Context, nodeID, userID, kind string) (*models.RemoteShellRequest, error) {
	list := s.filterRequests(func(r *models.RemoteShellRequest) bool {
		return r.NodeID == nodeID && r.UserID == userID && testKind(r.Kind) == testKind(kind)
	})
	if len(list) == 0 {
		return nil, nil
	}
	return list[len(list)-1], nil
}

func (s *shellStore) RequestsOfUser(_ context.Context, userID string, since time.Time) ([]*models.RemoteShellRequest, error) {
	return s.filterRequests(func(r *models.RemoteShellRequest) bool {
		return r.UserID == userID && (shellRequestOpen(r) || r.CreatedAt.After(since))
	}), nil
}

func (s *shellStore) LapsedRequests(_ context.Context, now time.Time) ([]*models.RemoteShellRequest, error) {
	return s.filterRequests(func(r *models.RemoteShellRequest) bool {
		return (r.State == models.RemoteShellRequestPending && !r.ExpiresAt.After(now)) ||
			(r.State == models.RemoteShellRequestApproved && r.GrantUntil != nil && !r.GrantUntil.After(now))
	}), nil
}

func (s *shellStore) GroupConsent(context.Context) ([]models.RemoteShellGroupConsent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]models.RemoteShellGroupConsent{}, s.groups...), nil
}

func (s *shellStore) SetGroupConsent(_ context.Context, list []models.RemoteShellGroupConsent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.groups = list
	return nil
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

func (s *shellStore) MarkControl(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.sessions[id]; ok {
		v.Control = true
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

func (s *shellStore) EndOpen(context.Context, string, []string) ([]*models.RemoteShellSession, error) {
	return nil, nil
}

func (s *shellStore) OpenForNode(_ context.Context, nodeID, kind string) (*models.RemoteShellSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range s.sessions {
		if v.NodeID == nodeID && v.State != models.RemoteShellStateEnded && testKind(v.Kind) == testKind(kind) {
			cp := *v
			return &cp, nil
		}
	}
	return nil, nil
}

func (s *shellStore) ListForNode(_ context.Context, nodeID, userID, kind string, _ int) ([]*models.RemoteShellSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*models.RemoteShellSession
	for _, v := range s.sessions {
		if v.NodeID == nodeID && (userID == "" || v.UserID == userID) && testKind(v.Kind) == testKind(kind) {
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

type shellFacts struct {
	capability *models.RemoteShellCapability
	// screen is what the node reported about desktop assistance.
	screen *models.RemoteDesktopCapability
}

func (f shellFacts) GetNodeFact(_ context.Context, _, kind string, dest any) (*models.NodeFact, error) {
	var body any
	switch {
	case kind == models.FactRemoteDesktop && f.screen != nil:
		body = f.screen
	case kind == models.FactRemoteShell && f.capability != nil:
		body = f.capability
	default:
		return nil, nil
	}
	raw, _ := json.Marshal(body)
	_ = json.Unmarshal(raw, dest)
	return &models.NodeFact{Kind: kind}, nil
}

type shellSender struct {
	mu        sync.Mutex
	connected bool
	sent      []*pb.RemoteShellStart
	access    []*pb.RemoteShellAccess
	screens   []*pb.RemoteDesktopStart
}

func (s *shellSender) SendRemoteDesktopStart(_ string, start *pb.RemoteDesktopStart) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.connected {
		return false
	}
	s.screens = append(s.screens, start)
	return true
}

func (s *shellSender) SendRemoteShellAccess(_ string, access *pb.RemoteShellAccess) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.connected {
		return false
	}
	s.access = append(s.access, access)
	return true
}

func (s *shellSender) accessSent() []*pb.RemoteShellAccess {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*pb.RemoteShellAccess{}, s.access...)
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
	f.svc = NewRemoteShellService(f.store, f.settings, shellFacts{capability: capability}, f.sender, nil, false)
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
		{name: "approval needs a request", consent: "approval", capability: enabled, wantCode: "approval_required", wantMode: "approval", wantMax: 3600},
		{name: "the node tightens the consent", consent: "silent",
			capability: &models.RemoteShellCapability{Enabled: true, MinConsent: "notify"}, wantMode: "notify", wantMax: 3600},
		{name: "the node demands approval", consent: "silent",
			capability: &models.RemoteShellCapability{Enabled: true, MinConsent: "approval_password"}, wantCode: "approval_required", wantMode: "approval_password", wantMax: 3600},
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
			st, err := f.svc.Status(context.Background(), f.node, f.actor.UserID)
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
	st, err := f.svc.Status(context.Background(), f.node, f.actor.UserID)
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

const (
	shellAllowed   = pb.RemoteShellDecision_REMOTE_SHELL_DECISION_ALLOWED
	shellDenied    = pb.RemoteShellDecision_REMOTE_SHELL_DECISION_DENIED
	shellWithdrawn = pb.RemoteShellDecision_REMOTE_SHELL_DECISION_WITHDRAWN
)

func TestRemoteShellRequestLifecycle(t *testing.T) {
	ctx := context.Background()
	f := newShellFixture(t, "approval", &models.RemoteShellCapability{Enabled: true})

	if _, err := f.svc.Start(ctx, f.node, f.actor, "a valid reason", 80, 24); shellCode(err) != "approval_required" {
		t.Fatalf("Start without a request = %v, want approval_required", err)
	}
	req, err := f.svc.Request(ctx, f.node, f.actor, "ticket 4711, printer")
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	sent := f.sender.accessSent()
	if len(sent) != 1 || sent[0].GetRequestId() != req.ID || sent[0].GetCancelled() ||
		sent[0].GetConsent() != pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_APPROVAL || sent[0].GetGrantWindowSeconds() != 14400 {
		t.Fatalf("access sent = %v", sent)
	}
	if _, err = f.svc.Request(ctx, f.node, f.actor, "a second request"); shellCode(err) != "request_open" {
		t.Fatalf("second Request = %v, want request_open", err)
	}

	// The agent reports why there is no answer yet.
	open, err := f.svc.Decision(ctx, f.node.ID, req.ID, pb.RemoteShellDecision_REMOTE_SHELL_DECISION_WAITING_FOR_USER, "")
	if err != nil || !open {
		t.Fatalf("Decision(waiting) = %v, %v", open, err)
	}
	st, _ := f.svc.Status(ctx, f.node, f.actor.UserID)
	if st.Code != "approval_required" || st.Request == nil || st.Request.Waiting != models.RemoteShellWaitingForUser {
		t.Fatalf("status while waiting = %+v", st)
	}

	// Another node cannot answer the request.
	if open, _ = f.svc.Decision(ctx, "node-2", req.ID, shellAllowed, "mallory"); open {
		t.Fatal("a foreign node's decision was accepted")
	}
	if open, err = f.svc.Decision(ctx, f.node.ID, req.ID, shellAllowed, "alice"); err != nil || !open {
		t.Fatalf("Decision(allowed) = %v, %v", open, err)
	}
	st, _ = f.svc.Status(ctx, f.node, f.actor.UserID)
	if !st.Available || st.Request.Approver != "alice" || st.Request.GrantUntil == nil {
		t.Fatalf("status after approval = %+v request %+v", st, st.Request)
	}
	// Another operator has no approval.
	if other, _ := f.svc.Status(ctx, f.node, "user-2"); other.Available {
		t.Fatal("the approval was usable by another operator")
	}

	session, err := f.svc.Start(ctx, f.node, f.actor, "", 80, 24)
	if err != nil {
		t.Fatalf("Start under the approval: %v", err)
	}
	if session.RequestID != req.ID || session.Reason != "ticket 4711, printer" {
		t.Fatalf("session = %+v", session)
	}
	if start := f.sender.sent[0]; start.GetRequestId() != req.ID {
		t.Fatalf("start = %v", start)
	}

	// The user takes the approval back: the session ends.
	if open, err = f.svc.Decision(ctx, f.node.ID, req.ID, shellWithdrawn, "alice"); err != nil || open {
		t.Fatalf("Decision(withdrawn) = %v, %v", open, err)
	}
	if reason := f.store.waitEnd(t); reason != "revoked" {
		t.Fatalf("end reason = %q, want revoked", reason)
	}
	got, _ := f.store.GetRequest(ctx, req.ID)
	if got.State != models.RemoteShellRequestWithdrawn {
		t.Fatalf("state = %q, want withdrawn", got.State)
	}
}

func TestRemoteShellRequestDeniedAndCancelled(t *testing.T) {
	ctx := context.Background()
	f := newShellFixture(t, "approval_password", &models.RemoteShellCapability{Enabled: true})
	req, err := f.svc.Request(ctx, f.node, f.actor, "a valid reason")
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	if open, derr := f.svc.Decision(ctx, f.node.ID, req.ID, shellDenied, "alice"); derr != nil || open {
		t.Fatalf("Decision(denied) = %v, %v", open, derr)
	}
	// A late Allow does not revive a denied request.
	if _, derr := f.svc.Decision(ctx, f.node.ID, req.ID, shellAllowed, "alice"); derr != nil {
		t.Fatal(derr)
	}
	st, _ := f.svc.Status(ctx, f.node, f.actor.UserID)
	if st.Available || st.Request.State != models.RemoteShellRequestDenied || st.RetryAfter == nil {
		t.Fatalf("status after denial = %+v request %+v", st, st.Request)
	}
	if _, err = f.svc.Request(ctx, f.node, f.actor, "asking once more"); shellCode(err) != "denied_recently" {
		t.Fatalf("Request after denial = %v, want denied_recently", err)
	}

	// Another operator asks and cancels.
	other := RemoteShellActor{UserID: "user-2", Username: "second"}
	req2, err := f.svc.Request(ctx, f.node, other, "a valid reason")
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	if err = f.svc.CancelRequest(ctx, req2.ID, f.actor); shellCode(err) != "not_found" {
		t.Fatalf("cancel of a foreign request = %v, want not_found", err)
	}
	if err = f.svc.CancelRequest(ctx, req2.ID, other); err != nil {
		t.Fatalf("CancelRequest: %v", err)
	}
	sent := f.sender.accessSent()
	if last := sent[len(sent)-1]; last.GetRequestId() != req2.ID || !last.GetCancelled() {
		t.Fatalf("last access = %v, want a cancellation", last)
	}
}

func TestRemoteShellRequestExpiryAndResend(t *testing.T) {
	ctx := context.Background()
	f := newShellFixture(t, "approval", &models.RemoteShellCapability{Enabled: true})
	f.sender.connected = false
	f.node.StatusCached = models.NodeStatusOffline
	now := time.Now()
	f.svc.now = func() time.Time { return now }

	// A request for a node that is off waits for it.
	req, err := f.svc.Request(ctx, f.node, f.actor, "a valid reason")
	if err != nil {
		t.Fatalf("Request for an offline node: %v", err)
	}
	f.sender.connected = true
	f.svc.NodeConnected(ctx, f.node)
	if sent := f.sender.accessSent(); len(sent) != 1 || sent[0].GetRequestId() != req.ID {
		t.Fatalf("access after connect = %v", sent)
	}

	// Approved, then the grant window passes.
	if _, err = f.svc.Decision(ctx, f.node.ID, req.ID, shellAllowed, "alice"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(5 * time.Hour)
	f.svc.Sweep(ctx)
	got, _ := f.store.GetRequest(ctx, req.ID)
	if got.State != models.RemoteShellRequestExpired {
		t.Fatalf("state after the grant window = %q, want expired", got.State)
	}

	// An unanswered request lapses after its lifetime.
	req2, err := f.svc.Request(ctx, f.node, f.actor, "a valid reason")
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	now = now.Add(25 * time.Hour)
	f.svc.Sweep(ctx)
	got, _ = f.store.GetRequest(ctx, req2.ID)
	if got.State != models.RemoteShellRequestExpired {
		t.Fatalf("state after the lifetime = %q, want expired", got.State)
	}
	sent := f.sender.accessSent()
	if last := sent[len(sent)-1]; last.GetRequestId() != req2.ID || !last.GetCancelled() {
		t.Fatalf("last access = %v, want a cancellation", last)
	}
}

func TestRemoteShellGroupConsent(t *testing.T) {
	ctx := context.Background()
	f := newShellFixture(t, "approval", &models.RemoteShellCapability{Enabled: true})
	f.node.NodeGroupIDs = []string{"g1", "g2"}
	in := &models.RemoteShellSettings{
		Enabled: true, Consent: "approval", MaxSessionSeconds: 3600, IdleTimeoutSeconds: 900,
		GroupConsent: []models.RemoteShellGroupConsent{{NodeGroupID: "g1", Consent: "silent"}},
	}
	if err := f.svc.UpdateSettings(ctx, in); err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}
	st, _ := f.svc.Status(ctx, f.node, f.actor.UserID)
	if st.Consent != "silent" || !st.Available {
		t.Fatalf("status = %+v, want silent and available", st)
	}
	// Two groups with a mode: the most restrictive applies.
	in.GroupConsent = append(in.GroupConsent, models.RemoteShellGroupConsent{NodeGroupID: "g2", Consent: "notify"})
	if err := f.svc.UpdateSettings(ctx, in); err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}
	if st, _ = f.svc.Status(ctx, f.node, f.actor.UserID); st.Consent != "notify" {
		t.Fatalf("consent = %q, want notify", st.Consent)
	}
	in.GroupConsent = append(in.GroupConsent, models.RemoteShellGroupConsent{NodeGroupID: "g2", Consent: "bogus"})
	if err := f.svc.UpdateSettings(ctx, in); shellCode(err) != "invalid" {
		t.Fatalf("UpdateSettings with a bad mode = %v, want invalid", err)
	}
}

func TestRemoteShellFourEyes(t *testing.T) {
	ctx := context.Background()
	second := RemoteShellActor{UserID: "user-2", Username: "second"}

	// With a mode that asks the user of the node: the administrator
	// first, the user after.
	f := newShellFixture(t, "approval", &models.RemoteShellCapability{Enabled: true})
	f.settings.kv[remoteShellKeyFourEyes] = "true"
	req, err := f.svc.Request(ctx, f.node, f.actor, "a valid reason")
	if err != nil || req.AdminState != models.RemoteShellAdminPending {
		t.Fatalf("Request = %+v, %v", req, err)
	}
	if sent := f.sender.accessSent(); len(sent) != 0 {
		t.Fatalf("the node was asked before the administrator approved: %v", sent)
	}
	f.svc.NodeConnected(ctx, f.node)
	if sent := f.sender.accessSent(); len(sent) != 0 {
		t.Fatalf("a reconnect sent the unapproved request: %v", sent)
	}
	// The node cannot answer what it was never asked.
	if _, err = f.svc.Decision(ctx, f.node.ID, req.ID, shellAllowed, "alice"); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.store.GetRequest(ctx, req.ID); got.State != models.RemoteShellRequestPending {
		t.Fatalf("state = %q, want pending", got.State)
	}
	if _, err = f.svc.AdminDecision(ctx, req.ID, f.actor, true, ""); shellCode(err) != "own_request" {
		t.Fatalf("own approval = %v, want own_request", err)
	}
	decided, err := f.svc.AdminDecision(ctx, req.ID, second, true, "ok for the ticket")
	if err != nil || decided.AdminState != models.RemoteShellAdminApproved || decided.AdminApprover != "second" || decided.State != models.RemoteShellRequestPending {
		t.Fatalf("AdminDecision = %+v, %v", decided, err)
	}
	if sent := f.sender.accessSent(); len(sent) != 1 || sent[0].GetRequestId() != req.ID {
		t.Fatalf("access after the approval = %v", sent)
	}
	if _, err = f.svc.AdminDecision(ctx, req.ID, second, true, ""); shellCode(err) != "not_pending" {
		t.Fatalf("second decision = %v, want not_pending", err)
	}
	if _, err = f.svc.Decision(ctx, f.node.ID, req.ID, shellAllowed, "alice"); err != nil {
		t.Fatal(err)
	}
	if st, _ := f.svc.Status(ctx, f.node, f.actor.UserID); !st.Available {
		t.Fatalf("status after both approvals = %+v", st)
	}

	// With a mode that starts at once: the administrator's approval
	// alone makes the request usable, and the node is not asked.
	f = newShellFixture(t, "notify", &models.RemoteShellCapability{Enabled: true})
	f.settings.kv[remoteShellKeyFourEyes] = "true"
	st, _ := f.svc.Status(ctx, f.node, f.actor.UserID)
	if st.Available || !st.NeedsApproval || !st.FourEyes || st.Code != "approval_required" {
		t.Fatalf("status = %+v, want approval_required", st)
	}
	if _, err = f.svc.Start(ctx, f.node, f.actor, "a valid reason", 80, 24); shellCode(err) != "approval_required" {
		t.Fatalf("Start = %v, want approval_required", err)
	}
	req, err = f.svc.Request(ctx, f.node, f.actor, "a valid reason")
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	if _, err = f.svc.AdminDecision(ctx, req.ID, second, true, ""); err != nil {
		t.Fatalf("AdminDecision: %v", err)
	}
	if sent := f.sender.accessSent(); len(sent) != 0 {
		t.Fatalf("the node was asked in a mode that starts at once: %v", sent)
	}
	session, err := f.svc.Start(ctx, f.node, f.actor, "", 80, 24)
	if err != nil || session.RequestID != req.ID {
		t.Fatalf("Start = %+v, %v", session, err)
	}

	// A denial closes the request.
	f = newShellFixture(t, "silent", &models.RemoteShellCapability{Enabled: true})
	f.settings.kv[remoteShellKeyFourEyes] = "true"
	req, _ = f.svc.Request(ctx, f.node, f.actor, "a valid reason")
	decided, err = f.svc.AdminDecision(ctx, req.ID, second, false, "not now")
	if err != nil || decided.State != models.RemoteShellRequestDenied || decided.AdminNote != "not now" {
		t.Fatalf("denial = %+v, %v", decided, err)
	}
}

func TestRemoteShellRecordingAndTerminate(t *testing.T) {
	ctx := context.Background()
	f := newShellFixture(t, "silent", &models.RemoteShellCapability{Enabled: true})
	f.svc.WithRecordingSealer(shellSealer{})
	f.settings.kv[remoteShellKeyRecording] = "true"

	session, err := f.svc.Start(ctx, f.node, f.actor, "a valid reason", 100, 30)
	if err != nil || !session.Recorded {
		t.Fatalf("Start = %+v, %v", session, err)
	}
	if !f.sender.sent[0].GetRecorded() {
		t.Fatal("the node was not told that the session is recorded")
	}
	agent, err := f.svc.AttachAgent(session.ID, f.node.Name)
	if err != nil {
		t.Fatalf("AttachAgent: %v", err)
	}
	browser, err := f.svc.AttachBrowser(session.ID, f.actor.UserID)
	if err != nil {
		t.Fatalf("AttachBrowser: %v", err)
	}
	go func() {
		for range browser.ToBrowser() { //nolint:revive // drain
		}
	}()
	agent.Started(ctx, "/bin/bash", "silent")
	// A character split between two chunks stays whole.
	euro := []byte("price: \xe2\x82\xac\r\n")
	agent.Output(ctx, euro[:8])
	agent.Output(ctx, euro[8:])
	browser.Input(ctx, []byte("secret-typed\n"))
	browser.Resize(ctx, 120, 40)

	admin := RemoteShellActor{UserID: "user-9", Username: "auditor"}
	if err = f.svc.Terminate(ctx, session.ID, admin); err != nil {
		t.Fatalf("Terminate: %v", err)
	}
	if reason := f.store.waitEnd(t); reason != "terminated" {
		t.Fatalf("end reason = %q, want terminated", reason)
	}
	<-agent.Finished()
	if err = f.svc.Terminate(ctx, session.ID, admin); shellCode(err) != "not_found" {
		t.Fatalf("second Terminate = %v, want not_found", err)
	}

	stored, _ := f.store.GetRecording(ctx, session.ID)
	if stored == nil {
		t.Fatal("no recording was stored")
	}
	if strings.Contains(string(stored.Ciphertext), "price") {
		t.Fatal("the recording is stored in the clear")
	}
	got, _ := f.store.Get(ctx, session.ID)
	plain, err := f.svc.Recording(ctx, got, admin)
	if err != nil {
		t.Fatalf("Recording: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(plain)), "\n")
	if len(lines) != 4 {
		t.Fatalf("recording has %d lines, want header, two outputs and a resize:\n%s", len(lines), plain)
	}
	var header struct {
		Version, Width, Height int
	}
	if jerr := json.Unmarshal([]byte(lines[0]), &header); jerr != nil || header.Version != 2 || header.Width != 100 || header.Height != 30 {
		t.Fatalf("header = %q (%v)", lines[0], jerr)
	}
	var event []any
	if jerr := json.Unmarshal([]byte(lines[2]), &event); jerr != nil || event[1] != "o" || event[2] != "\u20ac\r\n" {
		t.Fatalf("second output event = %q (%v)", lines[2], jerr)
	}
	if !strings.Contains(lines[3], `"r", "120x40"`) {
		t.Fatalf("resize event = %q", lines[3])
	}
	if strings.Contains(string(plain), "secret-typed") {
		t.Fatal("what the operator typed is in the recording")
	}

	// Recording cannot be switched on without a key.
	f.svc.WithRecordingSealer(shellSealer{off: true})
	err = f.svc.UpdateSettings(ctx, &models.RemoteShellSettings{Enabled: true, Consent: "silent", MaxSessionSeconds: 600, IdleTimeoutSeconds: 60, Recording: true})
	if shellCode(err) != "recording_unavailable" {
		t.Fatalf("UpdateSettings = %v, want recording_unavailable", err)
	}
	if st, _ := f.svc.Status(ctx, f.node, f.actor.UserID); st.Recorded {
		t.Fatal("status promises a recording without a key")
	}
}

func TestShellRecorderLimit(t *testing.T) {
	now := time.Now()
	r := newShellRecorder("t", 80, 24, now)
	r.limit = 400
	for i := 0; i < 20; i++ {
		r.output(now.Add(time.Duration(i)*time.Second), []byte(strings.Repeat("x", 50)))
	}
	data, truncated, some := r.result()
	if !truncated || !some || !strings.Contains(string(data), "the recording ends here") {
		t.Fatalf("truncated = %v some = %v\n%s", truncated, some, data)
	}
	if len(data) > 600 {
		t.Fatalf("the recording grew to %d bytes past its limit", len(data))
	}
}

// TestRemoteShellApprovalTakenBackElsewhere covers an approval the user
// of the node takes back on another server than the one of the session.
func TestRemoteShellApprovalTakenBackElsewhere(t *testing.T) {
	ctx := context.Background()
	f := newShellFixture(t, "approval_password", &models.RemoteShellCapability{Enabled: true})
	req, err := f.svc.Request(ctx, f.node, f.actor, "a valid reason")
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	if _, err = f.svc.Decision(ctx, f.node.ID, req.ID, shellAllowed, "alice"); err != nil {
		t.Fatal(err)
	}
	session, err := f.svc.Start(ctx, f.node, f.actor, "", 80, 24)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	f.svc.mu.Lock()
	relay := f.svc.relays[session.ID]
	f.svc.mu.Unlock()
	if !relay.stillAllowed() {
		t.Fatal("an approved session is not allowed")
	}
	if changed, derr := f.store.DecideRequest(ctx, req.ID, []string{models.RemoteShellRequestApproved},
		models.RemoteShellRequestWithdrawn, "alice", nil); derr != nil || !changed {
		t.Fatalf("DecideRequest = %v, %v", changed, derr)
	}
	if relay.stillAllowed() {
		t.Error("the session goes on without the approval")
	}
	relay.End("closed", "")
}

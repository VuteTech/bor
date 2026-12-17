// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/VuteTech/Bor/server/internal/authz"
	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/internal/services"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

type shellTestStore struct {
	mu       sync.Mutex
	sessions []*models.RemoteShellSession
}

func (s *shellTestStore) Create(_ context.Context, in *models.RemoteShellSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	in.State = models.RemoteShellStateStarting
	cp := *in
	s.sessions = append(s.sessions, &cp)
	return nil
}
func (s *shellTestStore) Get(context.Context, string) (*models.RemoteShellSession, error) {
	return nil, nil
}
func (s *shellTestStore) MarkActive(context.Context, string, string, string) error { return nil }
func (s *shellTestStore) MarkControl(context.Context, string) error                { return nil }
func (s *shellTestStore) End(_ context.Context, id, reason, _ string, _, _ int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range s.sessions {
		if v.ID == id {
			v.State, v.EndReason = models.RemoteShellStateEnded, reason
		}
	}
	return nil
}
func (s *shellTestStore) EndOpen(context.Context, string, []string) ([]*models.RemoteShellSession, error) {
	return nil, nil
}
func (s *shellTestStore) OpenForNode(context.Context, string, string) (*models.RemoteShellSession, error) {
	return nil, nil
}
func (s *shellTestStore) ListForNode(_ context.Context, _, userID, _ string, _ int) ([]*models.RemoteShellSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*models.RemoteShellSession
	for _, v := range s.sessions {
		if userID == "" || v.UserID == userID {
			cp := *v
			out = append(out, &cp)
		}
	}
	return out, nil
}

func (s *shellTestStore) CreateRequest(context.Context, *models.RemoteShellRequest) error { return nil }
func (s *shellTestStore) GetRequest(context.Context, string) (*models.RemoteShellRequest, error) {
	return nil, nil
}
func (s *shellTestStore) DecideRequest(context.Context, string, []string, string, string, *time.Time) (bool, error) {
	return false, nil
}
func (s *shellTestStore) ReopenRequest(context.Context, string) error { return nil }
func (s *shellTestStore) SetRequestWaiting(context.Context, string, string, string) error {
	return nil
}
func (s *shellTestStore) OpenRequestsForNode(context.Context, string) ([]*models.RemoteShellRequest, error) {
	return nil, nil
}
func (s *shellTestStore) LatestRequest(context.Context, string, string, string) (*models.RemoteShellRequest, error) {
	return nil, nil
}
func (s *shellTestStore) RequestsOfUser(context.Context, string, time.Time) ([]*models.RemoteShellRequest, error) {
	return nil, nil
}
func (s *shellTestStore) LapsedRequests(context.Context, time.Time) ([]*models.RemoteShellRequest, error) {
	return nil, nil
}
func (s *shellTestStore) GroupConsent(context.Context) ([]models.RemoteShellGroupConsent, error) {
	return nil, nil
}
func (s *shellTestStore) SetGroupConsent(context.Context, []models.RemoteShellGroupConsent) error {
	return nil
}

func (s *shellTestStore) DecideAdmin(context.Context, string, string, string, string) (bool, error) {
	return false, nil
}
func (s *shellTestStore) RecentSessions(context.Context, time.Time, int) ([]*models.RemoteShellSession, error) {
	return nil, nil
}
func (s *shellTestStore) RecentRequests(context.Context, time.Time, int) ([]*models.RemoteShellRequest, error) {
	return nil, nil
}
func (s *shellTestStore) SaveRecording(context.Context, string, *database.RemoteShellRecording) error {
	return nil
}
func (s *shellTestStore) GetRecording(context.Context, string) (*database.RemoteShellRecording, error) {
	return nil, nil
}
func (s *shellTestStore) PurgeRecordings(context.Context, time.Time) (int64, error) { return 0, nil }

type shellTestSettings map[string]string

func (s shellTestSettings) Get(_ context.Context, key string) (string, error) { return s[key], nil }
func (s shellTestSettings) Set(_ context.Context, key, value string) error {
	s[key] = value
	return nil
}

type shellTestFacts struct{}

func (shellTestFacts) GetNodeFact(_ context.Context, _, _ string, dest any) (*models.NodeFact, error) {
	*(dest.(*models.RemoteShellCapability)) = models.RemoteShellCapability{Enabled: true}
	return &models.NodeFact{}, nil
}

type shellTestSender struct{}

func (shellTestSender) SendRemoteShellStart(string, *pb.RemoteShellStart) bool   { return true }
func (shellTestSender) SendRemoteShellAccess(string, *pb.RemoteShellAccess) bool { return true }

func (shellTestSender) SendRemoteDesktopStart(string, *pb.RemoteDesktopStart) bool { return true }

type shellTestStepUp struct{ valid string }

func (s shellTestStepUp) Consume(_ context.Context, token, _, purpose string) error {
	if token != s.valid || purpose != services.StepUpPurposeRemoteShell {
		return errors.New("invalid")
	}
	return nil
}

func newShellTestHandler() (*RemoteShellHandler, *services.RemoteShellService, *shellTestStore) {
	store := &shellTestStore{}
	settings := shellTestSettings{"remote_shell.enabled": "true", "remote_shell.consent": "notify"}
	svc := services.NewRemoteShellService(store, settings, shellTestFacts{}, shellTestSender{}, nil, false)
	node := &models.Node{ID: "n1", Name: "alpha", StatusCached: models.NodeStatusOnline, NodeGroupIDs: []string{"g1", "g2"}}
	return NewRemoteShellHandler(fakeNodeLookup{node: node}, svc, shellTestStepUp{valid: "good"}, false), svc, store
}

func shellRequest(method, body, user string, grants map[string]authz.Scope) *http.Request {
	r := systemdNodeRequest(method, "/api/v1/nodes/n1/remote-shell/sessions", body, grants)
	if user == "" {
		return r
	}
	return r.WithContext(context.WithValue(r.Context(), userContextKey, &services.Claims{UserID: user, Username: user}))
}

func TestRemoteShellHandler_Start(t *testing.T) {
	const body = `{"reason":"repair the printer","cols":100,"rows":30}`
	all := map[string]authz.Scope{"node:view": authz.GlobalScope(), "remote_shell:connect": authz.GlobalScope()}
	tests := []struct {
		name     string
		body     string
		token    string
		grants   map[string]authz.Scope
		wantCode int
		wantErr  string
	}{
		{name: "opens a session", body: body, token: "good", grants: all, wantCode: http.StatusCreated},
		{name: "without step-up", body: body, grants: all, wantCode: http.StatusForbidden, wantErr: "step_up_required"},
		{name: "with a wrong step-up token", body: body, token: "bad", grants: all, wantCode: http.StatusForbidden, wantErr: "step_up_required"},
		{name: "reason missing", body: `{"reason":" "}`, token: "good", grants: all, wantCode: http.StatusBadRequest, wantErr: "invalid_reason"},
		{name: "node not visible", body: body, token: "good",
			grants: map[string]authz.Scope{"remote_shell:connect": authz.GlobalScope()}, wantCode: http.StatusNotFound},
		{name: "permission for one of the node's two groups", body: body, token: "good",
			grants:   map[string]authz.Scope{"node:view": authz.GlobalScope(), "remote_shell:connect": authz.GroupScope("g1")},
			wantCode: http.StatusForbidden},
		{name: "permission for both groups", body: body, token: "good",
			grants:   map[string]authz.Scope{"node:view": authz.GroupScope("g1"), "remote_shell:connect": authz.GroupScope("g1", "g2")},
			wantCode: http.StatusCreated},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, _, store := newShellTestHandler()
			req := shellRequest(http.MethodPost, tt.body, "u1", tt.grants)
			if tt.token != "" {
				req.Header.Set(StepUpHeader, tt.token)
			}
			w := httptest.NewRecorder()
			h.Start(w, req)
			if w.Code != tt.wantCode {
				t.Fatalf("status = %d, want %d (%s)", w.Code, tt.wantCode, w.Body.String())
			}
			var resp map[string]any
			_ = json.Unmarshal(w.Body.Bytes(), &resp)
			if tt.wantErr != "" && resp["code"] != tt.wantErr {
				t.Errorf("code = %v, want %s", resp["code"], tt.wantErr)
			}
			if created := len(store.sessions) == 1; created != (tt.wantCode == http.StatusCreated) {
				t.Errorf("session recorded = %v for status %d", created, w.Code)
			}
		})
	}
}

func TestRemoteShellHandler_HistoryIsOwnWithoutAudit(t *testing.T) {
	h, _, store := newShellTestHandler()
	store.sessions = []*models.RemoteShellSession{
		{ID: "a", NodeID: "n1", UserID: "u1", Username: "u1"},
		{ID: "b", NodeID: "n1", UserID: "u2", Username: "u2"},
	}
	base := map[string]authz.Scope{"node:view": authz.GlobalScope(), "remote_shell:connect": authz.GlobalScope()}
	withAudit := map[string]authz.Scope{"node:view": authz.GlobalScope(), "remote_shell:connect": authz.GlobalScope(), "remote_shell:audit": authz.GlobalScope()}
	for name, tc := range map[string]struct {
		grants map[string]authz.Scope
		want   int
	}{"own sessions": {base, 1}, "every operator with remote_shell:audit": {withAudit, 2}} {
		t.Run(name, func(t *testing.T) {
			w := httptest.NewRecorder()
			h.History(w, shellRequest(http.MethodGet, "", "u1", tc.grants))
			var resp struct {
				Sessions     []models.RemoteShellSession `json:"sessions"`
				AllOperators bool                        `json:"all_operators"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || w.Code != http.StatusOK {
				t.Fatalf("status %d, %v: %s", w.Code, err, w.Body.String())
			}
			if len(resp.Sessions) != tc.want || resp.AllOperators != (tc.want == 2) {
				t.Errorf("sessions = %d all = %v, want %d", len(resp.Sessions), resp.AllOperators, tc.want)
			}
		})
	}
}

// TestRemoteShellHandler_Attach runs a session over a real WebSocket: the
// browser side through the handler, the agent side on the relay.
func TestRemoteShellHandler_Attach(t *testing.T) {
	h, svc, _ := newShellTestHandler()
	grants := map[string]authz.Scope{"node:view": authz.GlobalScope(), "remote_shell:connect": authz.GlobalScope()}
	w := httptest.NewRecorder()
	startReq := shellRequest(http.MethodPost, `{"reason":"repair the printer"}`, "u1", grants)
	startReq.Header.Set(StepUpHeader, "good")
	h.Start(w, startReq)
	var session models.RemoteShellSession
	if err := json.Unmarshal(w.Body.Bytes(), &session); err != nil || session.ID == "" {
		t.Fatalf("start: %d %s", w.Code, w.Body.String())
	}

	user := "u1"
	// The handler is wrapped as the audit middleware wraps handlers, so
	// the upgrade has to work through a wrapped response writer.
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		r.SetPathValue("sid", strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/s/"), "/attach"))
		ctx := context.WithValue(r.Context(), userContextKey, &services.Claims{UserID: user, Username: user})
		h.Attach(&statusRecorder{ResponseWriter: rw, statusCode: http.StatusOK}, r.WithContext(ctx))
	}))
	defer srv.Close()
	url := "ws" + strings.TrimPrefix(srv.URL, "http") + "/s/" + session.ID + "/attach"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// A page of another origin is refused.
	if _, resp, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: http.Header{"Origin": {"https://evil.example"}}}); err == nil {
		t.Fatal("a cross-origin page attached")
	} else if resp != nil {
		_ = resp.Body.Close()
	}
	// Another user gets a connection that is closed at once.
	user = "u2"
	other, resp, err := websocket.Dial(ctx, url, nil)
	if err != nil {
		t.Fatalf("dial as another user: %v", err)
	}
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if _, _, rerr := other.Read(ctx); websocket.CloseStatus(rerr) != websocket.StatusPolicyViolation {
		t.Fatalf("another user's connection: %v, want a policy violation close", rerr)
	}
	user = "u1"

	conn, resp, err := websocket.Dial(ctx, url, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	defer func() { _ = conn.CloseNow() }()

	readState := func() services.ShellStateEvent {
		t.Helper()
		for {
			typ, data, rerr := conn.Read(ctx)
			if rerr != nil {
				t.Fatalf("read: %v", rerr)
			}
			if typ == websocket.MessageText {
				var ev services.ShellStateEvent
				if jerr := json.Unmarshal(data, &ev); jerr != nil {
					t.Fatalf("state event: %v", jerr)
				}
				return ev
			}
		}
	}
	if ev := readState(); ev.State != models.RemoteShellStateStarting {
		t.Fatalf("first event = %+v", ev)
	}

	agent, err := svc.AttachAgent(session.ID, "alpha")
	if err != nil {
		t.Fatalf("AttachAgent: %v", err)
	}
	agent.Started(ctx, "/bin/bash", "notify")
	if ev := readState(); ev.State != models.RemoteShellStateActive {
		t.Fatalf("second event = %+v", ev)
	}

	if werr := conn.Write(ctx, websocket.MessageText, []byte(`{"type":"resize","cols":132,"rows":43}`)); werr != nil {
		t.Fatalf("write: %v", werr)
	}
	if werr := conn.Write(ctx, websocket.MessageBinary, []byte("whoami\n")); werr != nil {
		t.Fatalf("write: %v", werr)
	}
	if got := (<-agent.ToAgent()).GetResize(); got.GetCols() != 132 || got.GetRows() != 43 {
		t.Fatalf("resize = %+v", got)
	}
	if got := (<-agent.ToAgent()).GetInput(); string(got) != "whoami\n" {
		t.Fatalf("input = %q", got)
	}
	agent.Output(ctx, []byte("root\n"))
	typ, data, err := conn.Read(ctx)
	if err != nil || typ != websocket.MessageBinary || string(data) != "root\n" {
		t.Fatalf("output = %v %q %v", typ, data, err)
	}

	// The last output reaches the browser before the end does.
	agent.Output(ctx, []byte("logout\n"))
	agent.End("shell_exited", "")
	typ, data, err = conn.Read(ctx)
	if err != nil || typ != websocket.MessageBinary || string(data) != "logout\n" {
		t.Fatalf("last output = %v %q %v", typ, data, err)
	}
	if ev := readState(); ev.State != models.RemoteShellStateEnded || ev.Reason != "shell_exited" {
		t.Fatalf("final event = %+v", ev)
	}
}

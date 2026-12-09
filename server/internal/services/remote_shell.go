// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/VuteTech/Bor/server/internal/models"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// Limits of the remote shell.
const (
	// RemoteShellMaxSessionCap is the longest session an administrator
	// can allow.
	RemoteShellMaxSessionCap = 8 * time.Hour
	// remoteShellMaxOpen bounds the sessions the server relays at once.
	remoteShellMaxOpen = 20
	// remoteShellRequestsPerWindow bounds the sessions one operator may
	// request per remoteShellRequestWindow.
	remoteShellRequestsPerWindow = 10
	remoteShellRequestWindow     = 10 * time.Minute
	// remoteShellRecheck is how often an active session is checked
	// against the settings and the operator's permission.
	remoteShellRecheck = 30 * time.Second

	remoteShellReasonMin = 5
	remoteShellReasonMax = 200

	remoteShellQueue = 256
)

// Setting keys in agent_settings.
const (
	remoteShellKeyEnabled = "remote_shell.enabled"
	remoteShellKeyConsent = "remote_shell.consent"
	remoteShellKeyMax     = "remote_shell.max_session_seconds"
	remoteShellKeyIdle    = "remote_shell.idle_timeout_seconds"
)

// RemoteShellError is a refusal with a machine-readable code the console
// maps to its own wording.
type RemoteShellError struct {
	Code    string
	Message string
}

func (e *RemoteShellError) Error() string { return e.Message }

func shellError(code, format string, args ...any) *RemoteShellError {
	return &RemoteShellError{Code: code, Message: fmt.Sprintf(format, args...)}
}

// RemoteShellStore persists sessions (database.RemoteShellRepository).
type RemoteShellStore interface {
	Create(ctx context.Context, s *models.RemoteShellSession) error
	Get(ctx context.Context, id string) (*models.RemoteShellSession, error)
	MarkActive(ctx context.Context, id, appliedConsent, shell string) error
	End(ctx context.Context, id, reason, message string, bytesIn, bytesOut int64) error
	EndOpen(ctx context.Context, reason string) ([]*models.RemoteShellSession, error)
	OpenForNode(ctx context.Context, nodeID string) (*models.RemoteShellSession, error)
	ListForNode(ctx context.Context, nodeID, userID string, limit int) ([]*models.RemoteShellSession, error)
}

// RemoteShellSettingsStore reads and writes single settings
// (database.SettingsRepository).
type RemoteShellSettingsStore interface {
	Get(ctx context.Context, key string) (string, error)
	Set(ctx context.Context, key, value string) error
}

// RemoteShellFacts reads what a node reported
// (database.NodeFactsRepository).
type RemoteShellFacts interface {
	GetNodeFact(ctx context.Context, nodeID, kind string, dest any) (*models.NodeFact, error)
}

// RemoteShellSender pushes the start command to a connected agent
// (grpc.PolicyHub).
type RemoteShellSender interface {
	SendRemoteShellStart(clientID string, start *pb.RemoteShellStart) bool
}

// RemoteShellActor is the operator behind a request.
type RemoteShellActor struct {
	UserID   string
	Username string
	// IP is the address for the audit log, already anonymized when the
	// deployment asks for that.
	IP string
}

// RemoteShellService decides whether a terminal may be opened on a node,
// keeps the record of every session and relays the terminal between the
// operator's browser and the node's agent. A session lives in the memory
// of one server process.
type RemoteShellService struct {
	store    RemoteShellStore
	settings RemoteShellSettingsStore
	facts    RemoteShellFacts
	sender   RemoteShellSender
	audit    *AuditService
	// disabledByConfig switches the feature off whatever the settings say.
	disabledByConfig bool
	// access re-checks an operator's permission while a session runs.
	access func(ctx context.Context, userID string, nodeGroupIDs []string) bool

	startTimeout  time.Duration
	attachTimeout time.Duration
	tick          time.Duration
	now           func() time.Time

	mu       sync.Mutex
	relays   map[string]*ShellRelay
	requests map[string][]time.Time
}

// NewRemoteShellService creates the service. disabledByConfig is the
// server configuration's kill switch.
func NewRemoteShellService(store RemoteShellStore, settings RemoteShellSettingsStore, facts RemoteShellFacts, sender RemoteShellSender, audit *AuditService, disabledByConfig bool) *RemoteShellService {
	return &RemoteShellService{
		store:            store,
		settings:         settings,
		facts:            facts,
		sender:           sender,
		audit:            audit,
		disabledByConfig: disabledByConfig,
		startTimeout:     30 * time.Second,
		attachTimeout:    30 * time.Second,
		tick:             time.Second,
		now:              time.Now,
		relays:           map[string]*ShellRelay{},
		requests:         map[string][]time.Time{},
	}
}

// WithAccessCheck sets the check that an operator still holds
// remote_shell:connect for a node's groups; it runs while a session is
// active.
func (s *RemoteShellService) WithAccessCheck(check func(ctx context.Context, userID string, nodeGroupIDs []string) bool) *RemoteShellService {
	s.access = check
	return s
}

// DisabledByConfig reports whether the server configuration switches the
// feature off.
func (s *RemoteShellService) DisabledByConfig() bool { return s.disabledByConfig }

// ── Settings ────────────────────────────────────────────────────────────

// Settings returns the server-wide settings.
func (s *RemoteShellService) Settings(ctx context.Context) (*models.RemoteShellSettings, error) {
	out := &models.RemoteShellSettings{
		Consent:            models.RemoteShellConsentApproval,
		MaxSessionSeconds:  3600,
		IdleTimeoutSeconds: 900,
		DisabledByConfig:   s.disabledByConfig,
	}
	enabled, err := s.settings.Get(ctx, remoteShellKeyEnabled)
	if err != nil {
		return nil, err
	}
	out.Enabled = enabled == "true" && !s.disabledByConfig
	consent, err := s.settings.Get(ctx, remoteShellKeyConsent)
	if err != nil {
		return nil, err
	}
	if models.RemoteShellConsentRank(consent) > 0 {
		out.Consent = consent
	}
	for key, dest := range map[string]*int{remoteShellKeyMax: &out.MaxSessionSeconds, remoteShellKeyIdle: &out.IdleTimeoutSeconds} {
		raw, err := s.settings.Get(ctx, key)
		if err != nil {
			return nil, err
		}
		if n, perr := strconv.Atoi(raw); perr == nil && n > 0 {
			*dest = n
		}
	}
	return out, nil
}

// UpdateSettings validates and stores the settings. Switching the feature
// off ends the sessions that are open.
func (s *RemoteShellService) UpdateSettings(ctx context.Context, in *models.RemoteShellSettings) error {
	if s.disabledByConfig {
		return shellError("disabled_by_config", "the remote shell is disabled in the server configuration")
	}
	if models.RemoteShellConsentRank(in.Consent) == 0 {
		return shellError("invalid", "consent must be one of approval, approval_password, notify, silent")
	}
	if in.MaxSessionSeconds < 60 || in.MaxSessionSeconds > int(RemoteShellMaxSessionCap.Seconds()) {
		return shellError("invalid", "the maximum session length must be between 1 minute and 8 hours")
	}
	if in.IdleTimeoutSeconds < 60 || in.IdleTimeoutSeconds > in.MaxSessionSeconds {
		return shellError("invalid", "the idle timeout must be between 1 minute and the maximum session length")
	}
	values := map[string]string{
		remoteShellKeyEnabled: strconv.FormatBool(in.Enabled),
		remoteShellKeyConsent: in.Consent,
		remoteShellKeyMax:     strconv.Itoa(in.MaxSessionSeconds),
		remoteShellKeyIdle:    strconv.Itoa(in.IdleTimeoutSeconds),
	}
	for key, value := range values {
		if err := s.settings.Set(ctx, key, value); err != nil {
			return err
		}
	}
	if !in.Enabled {
		s.endAll("revoked", "the remote shell was switched off")
	}
	return nil
}

// ── Status ──────────────────────────────────────────────────────────────

// Status tells whether a terminal can be opened on node now.
func (s *RemoteShellService) Status(ctx context.Context, node *models.Node) (*models.RemoteShellStatus, error) {
	settings, err := s.Settings(ctx)
	if err != nil {
		return nil, err
	}
	st := &models.RemoteShellStatus{
		Consent:            settings.Consent,
		MaxSessionSeconds:  settings.MaxSessionSeconds,
		IdleTimeoutSeconds: settings.IdleTimeoutSeconds,
	}
	refuse := func(code, message string) (*models.RemoteShellStatus, error) {
		st.Code, st.Message = code, message
		return st, nil
	}
	if s.disabledByConfig {
		return refuse("disabled_by_config", "The remote shell is disabled in the server configuration.")
	}
	if !settings.Enabled {
		return refuse("disabled", "The remote shell is switched off in Settings.")
	}
	var capability models.RemoteShellCapability
	fact, err := s.facts.GetNodeFact(ctx, node.ID, models.FactRemoteShell, &capability)
	if err != nil {
		return nil, err
	}
	if fact == nil {
		return refuse("unsupported", "The agent on this node has not reported remote shell support. It may be older than this feature.")
	}
	if !capability.Enabled {
		return refuse("disabled_on_node", "The remote shell is disabled in the agent's configuration on this node.")
	}
	st.Consent = models.StricterRemoteShellConsent(settings.Consent, capability.MinConsent)
	if capability.MaxDurationSeconds > 0 && capability.MaxDurationSeconds < st.MaxSessionSeconds {
		st.MaxSessionSeconds = capability.MaxDurationSeconds
	}
	if st.IdleTimeoutSeconds > st.MaxSessionSeconds {
		st.IdleTimeoutSeconds = st.MaxSessionSeconds
	}
	open, err := s.store.OpenForNode(ctx, node.ID)
	if err != nil {
		return nil, err
	}
	if open != nil {
		st.ActiveSession = open
		return refuse("busy", "Another remote shell session is open on this node.")
	}
	if models.RemoteShellNeedsApproval(st.Consent) {
		return refuse("approval_unavailable", "This node asks for the user's approval, which this server cannot request yet. Use the notify or silent mode.")
	}
	if node.StatusCached == models.NodeStatusOffline {
		return refuse("offline", "The node is not connected.")
	}
	st.Available = true
	return st, nil
}

// ── Sessions ────────────────────────────────────────────────────────────

// Start records a session, asks the node's agent to open it and returns
// it in the starting state. The caller attaches the operator's browser
// with AttachBrowser.
func (s *RemoteShellService) Start(ctx context.Context, node *models.Node, actor RemoteShellActor, reason string, cols, rows uint32) (*models.RemoteShellSession, error) {
	reason = strings.TrimSpace(reason)
	if n := utf8.RuneCountInString(reason); n < remoteShellReasonMin || n > remoteShellReasonMax || strings.ContainsAny(reason, "\x00\r\n") {
		return nil, shellError("invalid_reason", "the reason must be one line of %d to %d characters", remoteShellReasonMin, remoteShellReasonMax)
	}
	st, err := s.Status(ctx, node)
	if err != nil {
		return nil, err
	}
	if !st.Available {
		return nil, &RemoteShellError{Code: st.Code, Message: st.Message}
	}
	id, err := newRemoteShellID()
	if err != nil {
		return nil, err
	}
	session := &models.RemoteShellSession{
		ID: id, NodeID: node.ID, NodeName: node.Name, UserID: actor.UserID, Username: actor.Username,
		Reason: reason, Consent: st.Consent,
	}
	relay := &ShellRelay{
		svc:          s,
		session:      *session,
		groupIDs:     append([]string(nil), node.NodeGroupIDs...),
		actorIP:      actor.IP,
		toAgent:      make(chan *pb.RemoteShellServerFrame, remoteShellQueue),
		toBrowser:    make(chan ShellEvent, remoteShellQueue),
		done:         make(chan struct{}),
		finished:     make(chan struct{}),
		created:      s.now(),
		maxDuration:  time.Duration(st.MaxSessionSeconds) * time.Second,
		idleDuration: time.Duration(st.IdleTimeoutSeconds) * time.Second,
	}

	s.mu.Lock()
	if len(s.relays) >= remoteShellMaxOpen {
		s.mu.Unlock()
		return nil, shellError("too_many_sessions", "too many remote shell sessions are open on this server")
	}
	for _, other := range s.relays {
		if other.session.NodeID == node.ID {
			s.mu.Unlock()
			return nil, shellError("busy", "Another remote shell session is open on this node.")
		}
	}
	if !s.allowRequestLocked(actor.UserID) {
		s.mu.Unlock()
		return nil, shellError("rate_limited", "too many remote shell requests; try again in a few minutes")
	}
	s.relays[id] = relay
	s.mu.Unlock()

	if err := s.store.Create(ctx, session); err != nil {
		s.forget(id)
		return nil, err
	}
	relay.session = *session
	s.auditEvent(ctx, relay, "remote_shell.requested", map[string]string{"consent": st.Consent})

	if cols == 0 || cols > 500 {
		cols = 80
	}
	if rows == 0 || rows > 200 {
		rows = 24
	}
	sent := s.sender != nil && s.sender.SendRemoteShellStart(node.Name, &pb.RemoteShellStart{
		SessionId:          id,
		RequestedBy:        actor.Username,
		Reason:             reason,
		Consent:            consentToProto(st.Consent),
		MaxDurationSeconds: int32(st.MaxSessionSeconds),  //nolint:gosec // bounded by UpdateSettings
		IdleTimeoutSeconds: int32(st.IdleTimeoutSeconds), //nolint:gosec // bounded by UpdateSettings
		Cols:               cols,
		Rows:               rows,
	})
	if !sent {
		relay.End("not_connected", "the agent is not connected")
		return nil, shellError("offline", "The node is not connected.")
	}
	go relay.watch()
	return session, nil
}

// allowRequestLocked applies the per-operator rate limit; s.mu is held.
func (s *RemoteShellService) allowRequestLocked(userID string) bool {
	now := s.now()
	recent := s.requests[userID][:0]
	for _, t := range s.requests[userID] {
		if now.Sub(t) < remoteShellRequestWindow {
			recent = append(recent, t)
		}
	}
	if len(recent) >= remoteShellRequestsPerWindow {
		s.requests[userID] = recent
		return false
	}
	s.requests[userID] = append(recent, now)
	return true
}

// AttachBrowser hands the relay of a session to the operator who
// requested it. It succeeds once per session.
func (s *RemoteShellService) AttachBrowser(sessionID, userID string) (*ShellRelay, error) {
	s.mu.Lock()
	relay := s.relays[sessionID]
	s.mu.Unlock()
	if relay == nil || relay.session.UserID != userID {
		return nil, shellError("not_found", "no such session")
	}
	relay.mu.Lock()
	defer relay.mu.Unlock()
	if relay.browserAttached || relay.ended {
		return nil, shellError("not_found", "no such session")
	}
	relay.browserAttached = true
	return relay, nil
}

// AttachAgent hands the relay of a session to the agent of its node. It
// succeeds once per session.
func (s *RemoteShellService) AttachAgent(sessionID, nodeName string) (*ShellRelay, error) {
	s.mu.Lock()
	relay := s.relays[sessionID]
	s.mu.Unlock()
	if relay == nil || relay.session.NodeName != nodeName {
		return nil, shellError("not_found", "no such session")
	}
	relay.mu.Lock()
	defer relay.mu.Unlock()
	if relay.agentAttached || relay.ended {
		return nil, shellError("not_found", "no such session")
	}
	relay.agentAttached = true
	return relay, nil
}

// History returns the latest sessions of a node. A non-empty onlyUserID
// keeps that operator's sessions only.
func (s *RemoteShellService) History(ctx context.Context, nodeID, onlyUserID string) ([]*models.RemoteShellSession, error) {
	list, err := s.store.ListForNode(ctx, nodeID, onlyUserID, 50)
	if err != nil {
		return nil, err
	}
	if list == nil {
		list = []*models.RemoteShellSession{}
	}
	return list, nil
}

// CloseStale ends the sessions a previous server process left open. Call
// it once at start: a session does not survive the process that relays it.
func (s *RemoteShellService) CloseStale(ctx context.Context) {
	stale, err := s.store.EndOpen(ctx, "server_restart")
	if err != nil {
		log.Printf("remote shell: closing stale sessions: %v", err)
		return
	}
	for _, session := range stale {
		log.Printf("remote shell: session %s on %s ended by the server restart", session.ID, session.NodeName)
		s.logAudit(ctx, session, "", "remote_shell.ended", map[string]string{"end_reason": "server_restart"})
	}
}

// OpenSessions returns how many sessions this process relays.
func (s *RemoteShellService) OpenSessions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.relays)
}

func (s *RemoteShellService) endAll(reason, message string) {
	s.mu.Lock()
	relays := make([]*ShellRelay, 0, len(s.relays))
	for _, r := range s.relays {
		relays = append(relays, r)
	}
	s.mu.Unlock()
	for _, r := range relays {
		r.End(reason, message)
	}
}

func (s *RemoteShellService) forget(id string) {
	s.mu.Lock()
	delete(s.relays, id)
	s.mu.Unlock()
}

// finish records the end of a session; it runs once per relay.
func (s *RemoteShellService) finish(r *ShellRelay) {
	defer close(r.finished)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	reason, message := r.EndInfo()
	in, out := r.bytesIn.Load(), r.bytesOut.Load()
	if err := s.store.End(ctx, r.session.ID, reason, message, in, out); err != nil {
		log.Printf("remote shell: %v", err)
	}
	s.forget(r.session.ID)
	details := map[string]string{
		"end_reason": reason,
		"bytes_in":   strconv.FormatInt(in, 10),
		"bytes_out":  strconv.FormatInt(out, 10),
	}
	if message != "" {
		details["message"] = message
	}
	if started := r.startedAt(); !started.IsZero() {
		details["duration_seconds"] = strconv.Itoa(int(s.now().Sub(started).Seconds()))
	}
	s.auditEvent(ctx, r, "remote_shell.ended", details)
	log.Printf("remote shell: session %s on %s by %s ended: %s", r.session.ID, r.session.NodeName, r.session.Username, reason)
}

func (s *RemoteShellService) auditEvent(ctx context.Context, r *ShellRelay, action string, extra map[string]string) {
	s.logAudit(ctx, &r.session, r.actorIP, action, extra)
}

func (s *RemoteShellService) logAudit(ctx context.Context, session *models.RemoteShellSession, ip, action string, extra map[string]string) {
	if s.audit == nil {
		return
	}
	details := map[string]string{
		"node":       session.NodeName,
		"session_id": session.ID,
		"reason":     session.Reason,
	}
	for k, v := range extra {
		details[k] = v
	}
	raw, _ := json.Marshal(details)
	var userID *string
	if session.UserID != "" {
		id := session.UserID
		userID = &id
	}
	s.audit.LogEvent(ctx, &models.AuditLog{
		UserID:       userID,
		Username:     session.Username,
		Action:       action,
		ResourceType: "node",
		ResourceID:   session.NodeID,
		Details:      string(raw),
		IPAddress:    ip,
	})
}

func newRemoteShellID() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("remote shell: session id: %w", err)
	}
	return hex.EncodeToString(raw), nil
}

func consentToProto(consent string) pb.RemoteShellConsent {
	switch consent {
	case models.RemoteShellConsentSilent:
		return pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_SILENT
	case models.RemoteShellConsentNotify:
		return pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_NOTIFY
	case models.RemoteShellConsentApprovalPassword:
		return pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_APPROVAL_PASSWORD
	}
	return pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_APPROVAL
}

// RemoteShellConsentFromProto maps the wire value to the stored name; ""
// for an unknown value.
func RemoteShellConsentFromProto(c pb.RemoteShellConsent) string {
	switch c {
	case pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_SILENT:
		return models.RemoteShellConsentSilent
	case pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_NOTIFY:
		return models.RemoteShellConsentNotify
	case pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_APPROVAL:
		return models.RemoteShellConsentApproval
	case pb.RemoteShellConsent_REMOTE_SHELL_CONSENT_APPROVAL_PASSWORD:
		return models.RemoteShellConsentApprovalPassword
	}
	return ""
}

// ── Relay ───────────────────────────────────────────────────────────────

// ShellStateEvent tells the operator's browser what state a session is in.
type ShellStateEvent struct {
	Type    string `json:"type"` // always "state"
	State   string `json:"state"`
	Reason  string `json:"reason,omitempty"`
	Message string `json:"message,omitempty"`
	Consent string `json:"consent,omitempty"`
	Shell   string `json:"shell,omitempty"`
	// Seconds the session may still run, and may stay without input.
	MaxSeconds  int `json:"max_seconds,omitempty"`
	IdleSeconds int `json:"idle_seconds,omitempty"`
}

// ShellEvent is one message for the operator's browser: terminal output
// or a state change.
type ShellEvent struct {
	Output []byte
	State  *ShellStateEvent
}

// ShellRelay carries one session between the handler that serves the
// operator's browser and the handler that serves the agent's stream.
// Nothing is dropped: a full queue blocks the sender, so a flood slows the
// shell down instead of growing memory.
type ShellRelay struct {
	svc      *RemoteShellService
	session  models.RemoteShellSession
	groupIDs []string
	actorIP  string

	toAgent   chan *pb.RemoteShellServerFrame
	toBrowser chan ShellEvent
	done      chan struct{}
	// finished is closed once the end of the session is recorded.
	finished chan struct{}

	created      time.Time
	maxDuration  time.Duration
	idleDuration time.Duration

	bytesIn   atomic.Int64
	bytesOut  atomic.Int64
	lastInput atomic.Int64 // unix nanoseconds

	mu              sync.Mutex
	agentAttached   bool
	browserAttached bool
	started         time.Time
	ended           bool
	endReason       string
	endMessage      string
}

// SessionID returns the id of the relayed session.
func (r *ShellRelay) SessionID() string { return r.session.ID }

// Done is closed when the session has ended.
func (r *ShellRelay) Done() <-chan struct{} { return r.done }

// Finished is closed once the end of the session is recorded and the
// node is free for another one.
func (r *ShellRelay) Finished() <-chan struct{} { return r.finished }

// ToAgent yields the frames for the agent.
func (r *ShellRelay) ToAgent() <-chan *pb.RemoteShellServerFrame { return r.toAgent }

// ToBrowser yields the events for the operator's browser.
func (r *ShellRelay) ToBrowser() <-chan ShellEvent { return r.toBrowser }

func (r *ShellRelay) isDone() bool {
	select {
	case <-r.done:
		return true
	default:
		return false
	}
}

// EndInfo returns why the session ended; empty while it runs.
func (r *ShellRelay) EndInfo() (reason, message string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.endReason, r.endMessage
}

func (r *ShellRelay) startedAt() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.started
}

// Snapshot is the state event a browser gets when it attaches.
func (r *ShellRelay) Snapshot() ShellStateEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	ev := ShellStateEvent{Type: "state", State: models.RemoteShellStateStarting, Consent: r.session.Consent}
	switch {
	case r.ended:
		ev.State, ev.Reason, ev.Message = models.RemoteShellStateEnded, r.endReason, r.endMessage
	case !r.started.IsZero():
		ev.State, ev.Consent, ev.Shell = models.RemoteShellStateActive, r.session.AppliedConsent, r.session.Shell
		ev.MaxSeconds = int((r.maxDuration - r.svc.now().Sub(r.started)).Seconds())
		ev.IdleSeconds = int(r.idleDuration.Seconds())
	}
	return ev
}

// Input queues terminal input from the operator. It reports false when
// the session has ended or ctx is done.
func (r *ShellRelay) Input(ctx context.Context, data []byte) bool {
	if len(data) == 0 {
		return true
	}
	if r.isDone() {
		return false
	}
	r.bytesIn.Add(int64(len(data)))
	r.lastInput.Store(r.svc.now().UnixNano())
	return r.queueAgent(ctx, &pb.RemoteShellServerFrame{Frame: &pb.RemoteShellServerFrame_Input{Input: data}})
}

// Resize queues a new terminal size.
func (r *ShellRelay) Resize(ctx context.Context, cols, rows uint32) bool {
	if cols == 0 || rows == 0 || cols > 500 || rows > 200 {
		return true
	}
	return r.queueAgent(ctx, &pb.RemoteShellServerFrame{Frame: &pb.RemoteShellServerFrame_Resize{
		Resize: &pb.RemoteShellResize{Cols: cols, Rows: rows},
	}})
}

func (r *ShellRelay) queueAgent(ctx context.Context, frame *pb.RemoteShellServerFrame) bool {
	select {
	case r.toAgent <- frame:
		return true
	case <-r.done:
		return false
	case <-ctx.Done():
		return false
	}
}

// Output queues terminal output from the agent. It reports false when the
// session has ended or ctx is done.
func (r *ShellRelay) Output(ctx context.Context, data []byte) bool {
	if len(data) == 0 {
		return true
	}
	if r.isDone() {
		return false
	}
	r.bytesOut.Add(int64(len(data)))
	return r.queueBrowser(ctx, ShellEvent{Output: data})
}

func (r *ShellRelay) queueBrowser(ctx context.Context, ev ShellEvent) bool {
	select {
	case r.toBrowser <- ev:
		return true
	case <-r.done:
		return false
	case <-ctx.Done():
		return false
	}
}

// Started records that the agent runs the shell, with the consent the
// node applied.
func (r *ShellRelay) Started(ctx context.Context, shell, appliedConsent string) {
	if appliedConsent == "" {
		appliedConsent = r.session.Consent
	}
	shell = truncateRunes(shell, 128)
	r.mu.Lock()
	if r.ended || !r.started.IsZero() {
		r.mu.Unlock()
		return
	}
	r.started = r.svc.now()
	r.session.AppliedConsent, r.session.Shell = appliedConsent, shell
	r.mu.Unlock()
	r.lastInput.Store(r.svc.now().UnixNano())

	if err := r.svc.store.MarkActive(ctx, r.session.ID, appliedConsent, shell); err != nil {
		log.Printf("remote shell: %v", err)
	}
	r.svc.auditEvent(ctx, r, "remote_shell.started", map[string]string{"consent": appliedConsent, "shell": shell})
	log.Printf("remote shell: session %s on %s by %s started (%s)", r.session.ID, r.session.NodeName, r.session.Username, appliedConsent)
	snapshot := r.Snapshot()
	r.queueBrowser(ctx, ShellEvent{State: &snapshot})
}

// End closes the session with a machine-readable reason. Only the first
// call counts.
func (r *ShellRelay) End(reason, message string) {
	r.mu.Lock()
	if r.ended {
		r.mu.Unlock()
		return
	}
	r.ended = true
	r.endReason, r.endMessage = reason, truncateRunes(message, 300)
	r.mu.Unlock()
	close(r.done)
	go r.svc.finish(r)
}

// watch enforces the time limits and the periodic checks of a session.
func (r *ShellRelay) watch() {
	ticker := time.NewTicker(r.svc.tick)
	defer ticker.Stop()
	lastCheck := r.svc.now()
	for {
		select {
		case <-r.done:
			return
		case <-ticker.C:
		}
		now := r.svc.now()
		r.mu.Lock()
		started, browser := r.started, r.browserAttached
		r.mu.Unlock()
		switch {
		case started.IsZero() && now.Sub(r.created) > r.svc.startTimeout:
			r.End("agent_timeout", "the agent did not start the session in time")
			return
		case !browser && now.Sub(r.created) > r.svc.attachTimeout:
			r.End("abandoned", "the console did not attach to the session")
			return
		case !started.IsZero() && now.Sub(started) > r.maxDuration:
			r.End("max_duration", "")
			return
		case !started.IsZero() && now.Sub(time.Unix(0, r.lastInput.Load())) > r.idleDuration:
			r.End("idle_timeout", "")
			return
		}
		if now.Sub(lastCheck) >= remoteShellRecheck {
			lastCheck = now
			if !r.stillAllowed() {
				r.End("revoked", "the session is no longer allowed")
				return
			}
		}
	}
}

func (r *ShellRelay) stillAllowed() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	settings, err := r.svc.Settings(ctx)
	if err != nil {
		// A failing database must not end sessions that were allowed.
		log.Printf("remote shell: re-check of session %s: %v", r.session.ID, err)
		return true
	}
	if !settings.Enabled {
		return false
	}
	return r.svc.access == nil || r.svc.access(ctx, r.session.UserID, r.groupIDs)
}

func truncateRunes(s string, limit int) string {
	if utf8.RuneCountInString(s) <= limit {
		return s
	}
	return string([]rune(s)[:limit])
}

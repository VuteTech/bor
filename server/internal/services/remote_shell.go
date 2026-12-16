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

	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/models"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
	"google.golang.org/protobuf/types/known/timestamppb"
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

	// remoteShellDenyCooldown is how long an operator waits before asking
	// again after a user of the node denied a request.
	remoteShellDenyCooldown = 15 * time.Minute
	// remoteShellOpenRequestsPerNode bounds the requests waiting on one
	// node.
	remoteShellOpenRequestsPerNode = 5
	// remoteShellRequestHistory is how far back an operator's decided
	// requests are listed.
	remoteShellRequestHistory = 24 * time.Hour
)

// Setting keys in agent_settings.
const (
	remoteShellKeyEnabled   = "remote_shell.enabled"
	remoteShellKeyConsent   = "remote_shell.consent"
	remoteShellKeyMax       = "remote_shell.max_session_seconds"
	remoteShellKeyIdle      = "remote_shell.idle_timeout_seconds"
	remoteShellKeyRequest   = "remote_shell.request_lifetime_seconds"
	remoteShellKeyGrant     = "remote_shell.grant_window_seconds"
	remoteShellKeyFourEyes  = "remote_shell.four_eyes"
	remoteShellKeyRecording = "remote_shell.recording"
	remoteShellKeyRetention = "remote_shell.recording_retention_days"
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
	MarkControl(ctx context.Context, id string) error
	End(ctx context.Context, id, reason, message string, bytesIn, bytesOut int64) error
	EndOpen(ctx context.Context, reason string, running []string) ([]*models.RemoteShellSession, error)
	OpenForNode(ctx context.Context, nodeID, kind string) (*models.RemoteShellSession, error)
	ListForNode(ctx context.Context, nodeID, userID, kind string, limit int) ([]*models.RemoteShellSession, error)

	CreateRequest(ctx context.Context, req *models.RemoteShellRequest) error
	GetRequest(ctx context.Context, id string) (*models.RemoteShellRequest, error)
	DecideRequest(ctx context.Context, id string, from []string, state, approver string, grantUntil *time.Time) (bool, error)
	ReopenRequest(ctx context.Context, id string) error
	SetRequestWaiting(ctx context.Context, id, waiting, user string) error
	OpenRequestsForNode(ctx context.Context, nodeID string) ([]*models.RemoteShellRequest, error)
	LatestRequest(ctx context.Context, nodeID, userID, kind string) (*models.RemoteShellRequest, error)
	RequestsOfUser(ctx context.Context, userID string, since time.Time) ([]*models.RemoteShellRequest, error)
	LapsedRequests(ctx context.Context, now time.Time) ([]*models.RemoteShellRequest, error)

	DecideAdmin(ctx context.Context, id, adminState, approver, note string) (bool, error)
	RecentSessions(ctx context.Context, since time.Time, limit int) ([]*models.RemoteShellSession, error)
	RecentRequests(ctx context.Context, since time.Time, limit int) ([]*models.RemoteShellRequest, error)
	SaveRecording(ctx context.Context, sessionID string, rec *database.RemoteShellRecording) error
	GetRecording(ctx context.Context, sessionID string) (*database.RemoteShellRecording, error)
	PurgeRecordings(ctx context.Context, before time.Time) (int64, error)

	GroupConsent(ctx context.Context) ([]models.RemoteShellGroupConsent, error)
	SetGroupConsent(ctx context.Context, list []models.RemoteShellGroupConsent) error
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
	SendRemoteShellAccess(clientID string, access *pb.RemoteShellAccess) bool
	SendRemoteDesktopStart(clientID string, start *pb.RemoteDesktopStart) bool
}

// RemoteShellActor is the operator behind a request.
type RemoteShellActor struct {
	UserID   string
	Username string
	// IP is the address for the audit log, already anonymized when the
	// deployment asks for that.
	IP string
}

// RemoteShellService decides whether a terminal may be opened on a node
// or its screen be shown, keeps the record of every session and relays
// it between the operator's browser and the node's agent. A session
// lives in the memory of one server process.
type RemoteShellService struct {
	store    RemoteShellStore
	settings RemoteShellSettingsStore
	facts    RemoteShellFacts
	sender   RemoteShellSender
	audit    *AuditService
	// disabledByConfig switches the feature off whatever the settings say.
	disabledByConfig bool
	// desktopDisabledByConfig is the same switch for desktop assistance.
	desktopDisabledByConfig bool
	// access re-checks an operator's permission while a session runs;
	// desktopAccess does it for a desktop session.
	access        func(ctx context.Context, userID string, nodeGroupIDs []string) bool
	desktopAccess func(ctx context.Context, userID string, nodeGroupIDs []string, control bool) bool
	// sealer encrypts recordings; nil or unconfigured switches recording
	// off.
	sealer RecordingSealer

	startTimeout  time.Duration
	attachTimeout time.Duration
	tick          time.Duration
	now           func() time.Time

	mu       sync.Mutex
	relays   map[string]*ShellRelay
	desktops map[string]*DesktopRelay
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
		desktops:         map[string]*DesktopRelay{},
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

// WithRecordingSealer sets the key recordings are encrypted with.
// Without one, recording cannot be switched on.
func (s *RemoteShellService) WithRecordingSealer(sealer RecordingSealer) *RemoteShellService {
	s.sealer = sealer
	return s
}

func (s *RemoteShellService) canRecord() bool {
	return s.sealer != nil && s.sealer.Configured()
}

// DisabledByConfig reports whether the server configuration switches the
// feature off.
func (s *RemoteShellService) DisabledByConfig() bool { return s.disabledByConfig }

// ── Settings ────────────────────────────────────────────────────────────

// Settings returns the server-wide settings.
func (s *RemoteShellService) Settings(ctx context.Context) (*models.RemoteShellSettings, error) {
	out := &models.RemoteShellSettings{
		Consent:                models.RemoteShellConsentApproval,
		MaxSessionSeconds:      3600,
		IdleTimeoutSeconds:     900,
		RequestLifetimeSeconds: 86400,
		GrantWindowSeconds:     14400,
		RecordingRetentionDays: 90,
		RecordingAvailable:     s.canRecord(),
		DisabledByConfig:       s.disabledByConfig,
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
	for key, dest := range map[string]*int{
		remoteShellKeyMax: &out.MaxSessionSeconds, remoteShellKeyIdle: &out.IdleTimeoutSeconds,
		remoteShellKeyRequest: &out.RequestLifetimeSeconds, remoteShellKeyGrant: &out.GrantWindowSeconds,
		remoteShellKeyRetention: &out.RecordingRetentionDays,
	} {
		raw, gerr := s.settings.Get(ctx, key)
		if gerr != nil {
			return nil, gerr
		}
		if n, perr := strconv.Atoi(raw); perr == nil && n > 0 {
			*dest = n
		}
	}
	for key, dest := range map[string]*bool{remoteShellKeyFourEyes: &out.FourEyes, remoteShellKeyRecording: &out.Recording} {
		raw, gerr := s.settings.Get(ctx, key)
		if gerr != nil {
			return nil, gerr
		}
		*dest = raw == "true"
	}
	// A recording that cannot be encrypted is not made.
	out.Recording = out.Recording && out.RecordingAvailable
	if out.GroupConsent, err = s.store.GroupConsent(ctx); err != nil {
		return nil, err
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
	// Settings saved by a console that predates the two request times
	// keep the stored values.
	current, err := s.Settings(ctx)
	if err != nil {
		return err
	}
	if in.RequestLifetimeSeconds == 0 {
		in.RequestLifetimeSeconds = current.RequestLifetimeSeconds
	}
	if in.GrantWindowSeconds == 0 {
		in.GrantWindowSeconds = current.GrantWindowSeconds
	}
	if in.RequestLifetimeSeconds < 600 || in.RequestLifetimeSeconds > 7*86400 {
		return shellError("invalid", "a request must wait between 10 minutes and 7 days")
	}
	if in.GrantWindowSeconds < 300 || in.GrantWindowSeconds > 86400 {
		return shellError("invalid", "an approval must be usable for between 5 minutes and 24 hours")
	}
	if in.RecordingRetentionDays == 0 {
		in.RecordingRetentionDays = current.RecordingRetentionDays
	}
	if in.RecordingRetentionDays < 1 || in.RecordingRetentionDays > 3650 {
		return shellError("invalid", "recordings must be kept between 1 day and 10 years")
	}
	if in.Recording && !s.canRecord() {
		return shellError("recording_unavailable", "session recording needs the escrow key-encryption key (escrow_kek_file), which this server does not have")
	}
	seen := map[string]bool{}
	for _, gc := range in.GroupConsent {
		if gc.NodeGroupID == "" || seen[gc.NodeGroupID] || models.RemoteShellConsentRank(gc.Consent) == 0 {
			return shellError("invalid", "every node group mode needs a node group, once, and a valid mode")
		}
		seen[gc.NodeGroupID] = true
	}
	values := map[string]string{
		remoteShellKeyEnabled:   strconv.FormatBool(in.Enabled),
		remoteShellKeyConsent:   in.Consent,
		remoteShellKeyMax:       strconv.Itoa(in.MaxSessionSeconds),
		remoteShellKeyIdle:      strconv.Itoa(in.IdleTimeoutSeconds),
		remoteShellKeyRequest:   strconv.Itoa(in.RequestLifetimeSeconds),
		remoteShellKeyGrant:     strconv.Itoa(in.GrantWindowSeconds),
		remoteShellKeyFourEyes:  strconv.FormatBool(in.FourEyes),
		remoteShellKeyRecording: strconv.FormatBool(in.Recording),
		remoteShellKeyRetention: strconv.Itoa(in.RecordingRetentionDays),
	}
	for key, value := range values {
		if err := s.settings.Set(ctx, key, value); err != nil {
			return err
		}
	}
	if in.GroupConsent != nil {
		if err := s.store.SetGroupConsent(ctx, in.GroupConsent); err != nil {
			return err
		}
	}
	if !in.Enabled {
		s.endAll("revoked", "the remote shell was switched off")
	}
	return nil
}

// consentFor returns the mode the server asks for on a node: the most
// restrictive mode of the node's groups that have one, otherwise the
// server-wide mode.
func consentFor(settings *models.RemoteShellSettings, node *models.Node) string {
	consent := ""
	for _, gc := range settings.GroupConsent {
		for _, id := range node.NodeGroupIDs {
			if id == gc.NodeGroupID {
				consent = models.StricterRemoteShellConsent(consent, gc.Consent)
			}
		}
	}
	if consent == "" {
		return settings.Consent
	}
	return consent
}

// ── Status ──────────────────────────────────────────────────────────────

// Status tells whether the operator userID can open a terminal on node
// now, and where their access request stands when the node's mode asks
// its user.
func (s *RemoteShellService) Status(ctx context.Context, node *models.Node, userID string) (*models.RemoteShellStatus, error) {
	return s.status(ctx, node, userID, models.RemoteAccessShell)
}

// status is Status for either kind of access.
func (s *RemoteShellService) status(ctx context.Context, node *models.Node, userID, kind string) (*models.RemoteShellStatus, error) {
	settings, err := s.Settings(ctx)
	if err != nil {
		return nil, err
	}
	st := &models.RemoteShellStatus{
		Consent:            consentFor(settings, node),
		MaxSessionSeconds:  settings.MaxSessionSeconds,
		IdleTimeoutSeconds: settings.IdleTimeoutSeconds,
		FourEyes:           settings.FourEyes,
		Recorded:           settings.Recording,
	}
	refuse := func(code, message string) (*models.RemoteShellStatus, error) {
		st.Code, st.Message = code, message
		return st, nil
	}
	desktop := kind == models.RemoteAccessDesktop
	feature, enabled, disabledByConfig := "The remote shell", settings.Enabled, s.disabledByConfig
	desktopControl := false
	if desktop {
		ds, derr := s.DesktopSettings(ctx)
		if derr != nil {
			return nil, derr
		}
		desktopControl = ds.AllowControl
		feature, enabled, disabledByConfig = "Desktop assistance", ds.Enabled, s.desktopDisabledByConfig
		// The screen of a user is never shown without asking them, it is
		// not recorded, and a session that only shows has no idle time.
		st.Consent = models.StricterRemoteShellConsent(st.Consent, models.RemoteShellConsentApproval)
		st.MaxSessionSeconds, st.IdleTimeoutSeconds, st.Recorded = ds.MaxSessionSeconds, 0, false
	}
	if disabledByConfig {
		return refuse("disabled_by_config", feature+" is disabled in the server configuration.")
	}
	if !enabled {
		return refuse("disabled", feature+" is switched off in Settings.")
	}
	// The node's own floor and cap are those of its remote shell
	// configuration, for both kinds.
	var capability models.RemoteShellCapability
	fact, err := s.facts.GetNodeFact(ctx, node.ID, models.FactRemoteShell, &capability)
	if err != nil {
		return nil, err
	}
	if desktop {
		var screen models.RemoteDesktopCapability
		screenFact, ferr := s.facts.GetNodeFact(ctx, node.ID, models.FactRemoteDesktop, &screen)
		switch {
		case ferr != nil:
			return nil, ferr
		case screenFact == nil:
			return refuse("unsupported", "The agent on this node has not reported desktop assistance support. It may be older than this feature.")
		case !screen.Enabled:
			return refuse("disabled_on_node", "Desktop assistance is disabled in the agent's configuration on this node.")
		case !screen.Available && screen.Reason == "no_pipewire":
			return refuse("unavailable", "This node has no PipeWire library, which a desktop that can share its screen brings along.")
		case !screen.Available:
			return refuse("unavailable", "This node has no desktop login service to reach a user through.")
		}
		st.Control = desktopControl && screen.Control
	} else {
		if fact == nil {
			return refuse("unsupported", "The agent on this node has not reported remote shell support. It may be older than this feature.")
		}
		if !capability.Enabled {
			return refuse("disabled_on_node", "The remote shell is disabled in the agent's configuration on this node.")
		}
	}
	st.Consent = models.StricterRemoteShellConsent(st.Consent, capability.MinConsent)
	st.NeedsApproval = models.RemoteShellNeedsApproval(st.Consent) || st.FourEyes
	if capability.MaxDurationSeconds > 0 && capability.MaxDurationSeconds < st.MaxSessionSeconds {
		st.MaxSessionSeconds = capability.MaxDurationSeconds
	}
	if st.IdleTimeoutSeconds > st.MaxSessionSeconds {
		st.IdleTimeoutSeconds = st.MaxSessionSeconds
	}
	usable := !st.NeedsApproval
	if st.NeedsApproval && userID != "" {
		latest, lerr := s.store.LatestRequest(ctx, node.ID, userID, kind)
		if lerr != nil {
			return nil, lerr
		}
		now := s.now()
		if latest != nil && (latest.State == models.RemoteShellRequestPending || latest.State == models.RemoteShellRequestApproved ||
			now.Sub(latest.CreatedAt) < remoteShellRequestHistory) {
			st.Request = latest
			usable = latest.Usable(now)
			if latest.State == models.RemoteShellRequestDenied && latest.DecidedAt != nil {
				if until := latest.DecidedAt.Add(remoteShellDenyCooldown); until.After(now) {
					st.RetryAfter = &until
				}
			}
		}
	}
	open, err := s.store.OpenForNode(ctx, node.ID, kind)
	if err != nil {
		return nil, err
	}
	if open != nil {
		st.ActiveSession = open
		if desktop {
			return refuse("busy", "Another desktop session is open on this node.")
		}
		return refuse("busy", "Another remote shell session is open on this node.")
	}
	if !usable {
		if !models.RemoteShellNeedsApproval(st.Consent) {
			return refuse("approval_required", "Another administrator has to approve your request.")
		}
		return refuse("approval_required", "A user of this node has to allow the session.")
	}
	if node.StatusCached == models.NodeStatusOffline {
		return refuse("offline", "The node is not connected.")
	}
	st.Available = true
	return st, nil
}

// ── Access requests ─────────────────────────────────────────────────────

func validShellReason(reason string) (string, error) {
	reason = strings.TrimSpace(reason)
	if n := utf8.RuneCountInString(reason); n < remoteShellReasonMin || n > remoteShellReasonMax || strings.ContainsAny(reason, "\x00\r\n") {
		return "", shellError("invalid_reason", "the reason must be one line of %d to %d characters", remoteShellReasonMin, remoteShellReasonMax)
	}
	return reason, nil
}

// Request files an access request for a node whose mode asks its user.
// The request waits until a user of the node answers, the operator
// cancels it or it expires; the node need not be connected.
func (s *RemoteShellService) Request(ctx context.Context, node *models.Node, actor RemoteShellActor, reason string) (*models.RemoteShellRequest, error) {
	return s.request(ctx, node, actor, reason, models.RemoteAccessShell, false)
}

// request is Request for either kind of access.
func (s *RemoteShellService) request(ctx context.Context, node *models.Node, actor RemoteShellActor, reason, kind string, control bool) (*models.RemoteShellRequest, error) {
	reason, err := validShellReason(reason)
	if err != nil {
		return nil, err
	}
	st, err := s.status(ctx, node, actor.UserID, kind)
	if err != nil {
		return nil, err
	}
	if !st.NeedsApproval {
		if st.Available {
			return nil, shellError("no_approval_needed", "this node needs no approval; open the terminal directly")
		}
		return nil, &RemoteShellError{Code: st.Code, Message: st.Message}
	}
	if st.Code != "approval_required" && st.Code != "busy" && st.Code != "offline" && st.Code != "" {
		return nil, &RemoteShellError{Code: st.Code, Message: st.Message}
	}
	if control && !st.Control {
		return nil, shellError("control_unavailable", "control of the screen is not allowed on this node; ask to view it")
	}
	now := s.now()
	if r := st.Request; r != nil && (r.State == models.RemoteShellRequestPending || r.Usable(now)) {
		return nil, shellError("request_open", "you already have a request for this node")
	}
	if st.RetryAfter != nil {
		return nil, shellError("denied_recently", "a user of this node denied your request; you can ask again at %s", st.RetryAfter.Format("15:04"))
	}
	open, err := s.store.OpenRequestsForNode(ctx, node.ID)
	if err != nil {
		return nil, err
	}
	if len(open) >= remoteShellOpenRequestsPerNode {
		return nil, shellError("too_many_requests", "too many requests are waiting on this node")
	}
	s.mu.Lock()
	allowed := s.allowRequestLocked(actor.UserID)
	s.mu.Unlock()
	if !allowed {
		return nil, shellError("rate_limited", "too many remote shell requests; try again in a few minutes")
	}
	settings, err := s.Settings(ctx)
	if err != nil {
		return nil, err
	}
	id, err := newRemoteShellID()
	if err != nil {
		return nil, err
	}
	req := &models.RemoteShellRequest{
		ID: id, Kind: kind, Control: control, NodeID: node.ID, NodeName: node.Name, UserID: actor.UserID, Username: actor.Username,
		Reason: reason, Consent: st.Consent,
		ExpiresAt: now.Add(time.Duration(settings.RequestLifetimeSeconds) * time.Second),
	}
	if st.FourEyes {
		req.AdminState = models.RemoteShellAdminPending
	}
	if err := s.store.CreateRequest(ctx, req); err != nil {
		return nil, err
	}
	s.auditRequest(ctx, req, actor.IP, "remote_shell.access_requested",
		requestDetails(req, st.FourEyes))
	if req.AdminState == "" {
		// A node that is not connected gets the request when it connects.
		s.sendAccess(req, settings, false)
	}
	return req, nil
}

func requestDetails(req *models.RemoteShellRequest, fourEyes bool) map[string]string {
	details := map[string]string{"consent": req.Consent, "four_eyes": strconv.FormatBool(fourEyes)}
	if req.Kind == models.RemoteAccessDesktop {
		details["access"] = "view"
		if req.Control {
			details["access"] = "control"
		}
	}
	return details
}

// CancelRequest withdraws an operator's own open request and ends the
// sessions opened under it.
func (s *RemoteShellService) CancelRequest(ctx context.Context, id string, actor RemoteShellActor) error {
	req, err := s.store.GetRequest(ctx, id)
	if err != nil {
		return err
	}
	if req == nil || req.UserID != actor.UserID {
		return shellError("not_found", "no such request")
	}
	changed, err := s.store.DecideRequest(ctx, id,
		[]string{models.RemoteShellRequestPending, models.RemoteShellRequestApproved}, models.RemoteShellRequestCancelled, "", nil)
	if err != nil {
		return err
	}
	if !changed {
		return shellError("not_found", "the request is no longer open")
	}
	s.auditRequest(ctx, req, actor.IP, "remote_shell.access_cancelled", nil)
	s.sendAccess(req, nil, true)
	s.endSessionsOf(id, "revoked", "the request was cancelled")
	return nil
}

// AdminDecision records the decision of a second administrator on a
// request that waits for one. The administrator cannot be the operator
// who asked. An approved request goes on to the user of the node where
// the mode asks them, and can be used at once otherwise.
func (s *RemoteShellService) AdminDecision(ctx context.Context, id string, actor RemoteShellActor, approve bool, note string) (*models.RemoteShellRequest, error) {
	req, err := s.store.GetRequest(ctx, id)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, shellError("not_found", "no such request")
	}
	if req.State != models.RemoteShellRequestPending || req.AdminState != models.RemoteShellAdminPending {
		return nil, shellError("not_pending", "the request does not wait for an administrator's approval")
	}
	if req.UserID == actor.UserID {
		return nil, shellError("own_request", "another administrator has to decide on your request")
	}
	note = truncateRunes(strings.TrimSpace(note), 300)
	adminState := models.RemoteShellAdminDenied
	if approve {
		adminState = models.RemoteShellAdminApproved
	}
	changed, err := s.store.DecideAdmin(ctx, id, adminState, actor.Username, note)
	if err != nil {
		return nil, err
	}
	if !changed {
		return nil, shellError("not_pending", "the request was decided or withdrawn in the meantime")
	}
	details := map[string]string{"administrator": actor.Username, "requested_by": req.Username}
	if note != "" {
		details["note"] = note
	}
	// The event belongs to the administrator who decided.
	decided := *req
	decided.UserID, decided.Username = actor.UserID, actor.Username
	switch {
	case !approve:
		if _, err = s.store.DecideRequest(ctx, id, []string{models.RemoteShellRequestPending}, models.RemoteShellRequestDenied, "", nil); err != nil {
			return nil, err
		}
		s.auditRequest(ctx, &decided, actor.IP, "remote_shell.access_admin_denied", details)
	case models.RemoteShellNeedsApproval(req.Consent):
		s.auditRequest(ctx, &decided, actor.IP, "remote_shell.access_admin_approved", details)
		settings, serr := s.Settings(ctx)
		if serr != nil {
			return nil, serr
		}
		req.AdminState = adminState
		s.sendAccess(req, settings, false)
	default:
		// Nobody on the node is asked in this mode: the request can be
		// used from now on.
		settings, serr := s.Settings(ctx)
		if serr != nil {
			return nil, serr
		}
		until := s.now().Add(time.Duration(settings.GrantWindowSeconds) * time.Second)
		if _, err = s.store.DecideRequest(ctx, id, []string{models.RemoteShellRequestPending}, models.RemoteShellRequestApproved, "", &until); err != nil {
			return nil, err
		}
		details["usable_until"] = until.UTC().Format(time.RFC3339)
		s.auditRequest(ctx, &decided, actor.IP, "remote_shell.access_admin_approved", details)
	}
	return s.store.GetRequest(ctx, id)
}

// Overview returns the sessions and requests of the last week, and
// everything that is still open, for the fleet view. The caller filters
// them to the nodes it may see.
func (s *RemoteShellService) Overview(ctx context.Context) (*models.RemoteShellOverview, error) {
	since := s.now().Add(-7 * 24 * time.Hour)
	sessions, err := s.store.RecentSessions(ctx, since, 200)
	if err != nil {
		return nil, err
	}
	requests, err := s.store.RecentRequests(ctx, since, 200)
	if err != nil {
		return nil, err
	}
	return &models.RemoteShellOverview{Sessions: sessions, Requests: requests}, nil
}

// Session returns a session, or nil.
func (s *RemoteShellService) Session(ctx context.Context, id string) (*models.RemoteShellSession, error) {
	return s.store.Get(ctx, id)
}

// GetRequest returns a request, or nil.
func (s *RemoteShellService) GetRequest(ctx context.Context, id string) (*models.RemoteShellRequest, error) {
	return s.store.GetRequest(ctx, id)
}

// Terminate ends a running session on behalf of an administrator.
func (s *RemoteShellService) Terminate(ctx context.Context, sessionID string, actor RemoteShellActor) error {
	s.mu.Lock()
	relay, screen := s.relays[sessionID], s.desktops[sessionID]
	s.mu.Unlock()
	if screen != nil {
		terminated := screen.session
		terminated.UserID, terminated.Username = actor.UserID, actor.Username
		s.logAudit(ctx, &terminated, actor.IP, "remote_shell.terminated",
			map[string]string{"operator": screen.session.Username, "administrator": actor.Username})
		screen.End("terminated", "ended by administrator "+actor.Username)
		return nil
	}
	if relay == nil {
		return shellError("not_found", "the session is not running")
	}
	terminated := relay.session
	terminated.UserID, terminated.Username = actor.UserID, actor.Username
	s.logAudit(ctx, &terminated, actor.IP, "remote_shell.terminated",
		map[string]string{"operator": relay.session.Username, "administrator": actor.Username})
	relay.End("terminated", "ended by administrator "+actor.Username)
	return nil
}

// Recording returns the recorded terminal output of a session in the
// asciicast v2 format, and records that actor looked at it.
func (s *RemoteShellService) Recording(ctx context.Context, session *models.RemoteShellSession, actor RemoteShellActor) ([]byte, error) {
	rec, err := s.store.GetRecording(ctx, session.ID)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return nil, shellError("not_found", "the session has no recording")
	}
	if s.sealer == nil {
		return nil, shellError("recording_unavailable", "this server has no key to read recordings with")
	}
	plain, err := s.sealer.Open(rec.WrappedDEK, rec.Ciphertext, rec.KEKID, recordingScope, session.ID, session.ID)
	if err != nil {
		return nil, fmt.Errorf("remote shell: open recording: %w", err)
	}
	viewed := *session
	viewed.UserID, viewed.Username = actor.UserID, actor.Username
	s.logAudit(ctx, &viewed, actor.IP, "remote_shell.recording_viewed", map[string]string{"operator": session.Username})
	return plain, nil
}

// Decision records what the agent of nodeID reported about a request and
// tells whether the request is still open.
func (s *RemoteShellService) Decision(ctx context.Context, nodeID, requestID string, decision pb.RemoteShellDecision, user string) (bool, error) {
	req, err := s.store.GetRequest(ctx, requestID)
	if err != nil {
		return false, err
	}
	if req == nil || req.NodeID != nodeID {
		return false, nil
	}
	isOpen := req.State == models.RemoteShellRequestPending || req.State == models.RemoteShellRequestApproved
	if req.AdminState == models.RemoteShellAdminPending {
		// The node was never asked about this request.
		return isOpen, nil
	}
	details := map[string]string{"node_user": user}
	switch decision {
	case pb.RemoteShellDecision_REMOTE_SHELL_DECISION_ALLOWED:
		settings, serr := s.Settings(ctx)
		if serr != nil {
			return isOpen, serr
		}
		until := s.now().Add(time.Duration(settings.GrantWindowSeconds) * time.Second)
		changed, derr := s.store.DecideRequest(ctx, requestID, []string{models.RemoteShellRequestPending},
			models.RemoteShellRequestApproved, user, &until)
		if derr != nil {
			return isOpen, derr
		}
		if changed {
			details["usable_until"] = until.UTC().Format(time.RFC3339)
			s.auditRequest(ctx, req, "", "remote_shell.access_approved", details)
			log.Printf("remote shell: request %s on %s by %s approved by %s", req.ID, req.NodeName, req.Username, user)
		}
		return isOpen, nil
	case pb.RemoteShellDecision_REMOTE_SHELL_DECISION_DENIED, pb.RemoteShellDecision_REMOTE_SHELL_DECISION_WITHDRAWN:
		state, action, message := models.RemoteShellRequestDenied, "remote_shell.access_denied", "a user of the node denied the request"
		from := []string{models.RemoteShellRequestPending, models.RemoteShellRequestApproved}
		if decision == pb.RemoteShellDecision_REMOTE_SHELL_DECISION_WITHDRAWN {
			state, action, message = models.RemoteShellRequestWithdrawn, "remote_shell.access_withdrawn", "the user of the node withdrew the approval"
			from = []string{models.RemoteShellRequestApproved}
		}
		changed, derr := s.store.DecideRequest(ctx, requestID, from, state, user, nil)
		if derr != nil {
			return isOpen, derr
		}
		if changed {
			s.auditRequest(ctx, req, "", action, details)
			log.Printf("remote shell: request %s on %s by %s: %s (%s)", req.ID, req.NodeName, req.Username, state, user)
			s.endSessionsOf(requestID, "revoked", message)
		}
		return false, nil
	case pb.RemoteShellDecision_REMOTE_SHELL_DECISION_WAITING_FOR_USER:
		return isOpen, s.store.SetRequestWaiting(ctx, requestID, models.RemoteShellWaitingForUser, "")
	case pb.RemoteShellDecision_REMOTE_SHELL_DECISION_CANNOT_ASK:
		return isOpen, s.store.SetRequestWaiting(ctx, requestID, models.RemoteShellWaitingCannot, user)
	case pb.RemoteShellDecision_REMOTE_SHELL_DECISION_SHOWN:
		return isOpen, s.store.SetRequestWaiting(ctx, requestID, models.RemoteShellWaitingShown, user)
	}
	return isOpen, nil
}

// NodeConnected sends the open requests of a node to its agent, which
// keeps them in memory only. Call it when the agent opens its policy
// stream.
func (s *RemoteShellService) NodeConnected(ctx context.Context, node *models.Node) {
	open, err := s.store.OpenRequestsForNode(ctx, node.ID)
	if err != nil {
		log.Printf("remote shell: requests of %s: %v", node.Name, err)
		return
	}
	if len(open) == 0 {
		return
	}
	settings, err := s.Settings(ctx)
	if err != nil {
		log.Printf("remote shell: %v", err)
		return
	}
	for _, req := range open {
		if req.AdminState != models.RemoteShellAdminPending {
			s.sendAccess(req, settings, false)
		}
	}
}

// MyRequests returns an operator's open requests and those decided in
// the last day, newest first.
func (s *RemoteShellService) MyRequests(ctx context.Context, userID string) ([]*models.RemoteShellRequest, error) {
	list, err := s.store.RequestsOfUser(ctx, userID, s.now().Add(-remoteShellRequestHistory))
	if err != nil {
		return nil, err
	}
	if list == nil {
		list = []*models.RemoteShellRequest{}
	}
	return list, nil
}

// Sweep closes the requests whose time is up: unanswered ones past
// their lifetime and approved ones past their grant.
func (s *RemoteShellService) Sweep(ctx context.Context) {
	lapsed, err := s.store.LapsedRequests(ctx, s.now())
	if err != nil {
		log.Printf("remote shell: expiring requests: %v", err)
		return
	}
	for _, req := range lapsed {
		wasPending := req.State == models.RemoteShellRequestPending
		changed, derr := s.store.DecideRequest(ctx, req.ID, []string{req.State}, models.RemoteShellRequestExpired, "", nil)
		if derr != nil {
			log.Printf("remote shell: %v", derr)
			continue
		}
		if !changed {
			continue
		}
		if wasPending {
			s.auditRequest(ctx, req, "", "remote_shell.access_expired", nil)
		}
		s.sendAccess(req, nil, true)
	}
	if settings, serr := s.Settings(ctx); serr == nil {
		before := s.now().Add(-time.Duration(settings.RecordingRetentionDays) * 24 * time.Hour)
		if n, perr := s.store.PurgeRecordings(ctx, before); perr != nil {
			log.Printf("remote shell: %v", perr)
		} else if n > 0 {
			log.Printf("remote shell: removed %d recordings older than %d days", n, settings.RecordingRetentionDays)
		}
	}
}

// RunSweeper calls Sweep every interval until ctx is done.
func (s *RemoteShellService) RunSweeper(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.Sweep(ctx)
		}
	}
}

// sendAccess pushes a request, or its cancellation, to the node's agent.
func (s *RemoteShellService) sendAccess(req *models.RemoteShellRequest, settings *models.RemoteShellSettings, cancelled bool) {
	// Only the modes that ask the user of the node involve the agent.
	if s.sender == nil || !models.RemoteShellNeedsApproval(req.Consent) {
		return
	}
	access := &pb.RemoteShellAccess{RequestId: req.ID, Cancelled: cancelled}
	desktop := req.Kind == models.RemoteAccessDesktop
	if desktop {
		access.Kind = pb.RemoteAccessKind_REMOTE_ACCESS_KIND_DESKTOP
		access.Control = req.Control
	}
	if !cancelled {
		access.RequestedBy, access.Reason = req.Username, req.Reason
		access.Consent = consentToProto(req.Consent)
		access.ExpiresAt = timestamppb.New(req.ExpiresAt)
		if settings != nil {
			access.GrantWindowSeconds = int32(settings.GrantWindowSeconds) //nolint:gosec // bounded by UpdateSettings
			access.Recorded = settings.Recording && !desktop
		}
	}
	s.sender.SendRemoteShellAccess(req.NodeName, access)
}

func (s *RemoteShellService) endSessionsOf(requestID, reason, message string) {
	s.mu.Lock()
	var relays []*ShellRelay
	for _, r := range s.relays {
		if r.session.RequestID == requestID {
			relays = append(relays, r)
		}
	}
	var screens []*DesktopRelay
	for _, r := range s.desktops {
		if r.session.RequestID == requestID {
			screens = append(screens, r)
		}
	}
	s.mu.Unlock()
	for _, r := range relays {
		r.End(reason, message)
	}
	for _, r := range screens {
		r.End(reason, message)
	}
}

func (s *RemoteShellService) auditRequest(ctx context.Context, req *models.RemoteShellRequest, ip, action string, extra map[string]string) {
	session := &models.RemoteShellSession{
		ID: "", Kind: req.Kind, NodeID: req.NodeID, NodeName: req.NodeName, UserID: req.UserID, Username: req.Username, Reason: req.Reason,
	}
	details := map[string]string{"request_id": req.ID}
	for k, v := range extra {
		details[k] = v
	}
	s.logAudit(ctx, session, ip, action, details)
}

// ── Sessions ────────────────────────────────────────────────────────────

// Start records a session, asks the node's agent to open it and returns
// it in the starting state. The caller attaches the operator's browser
// with AttachBrowser.
func (s *RemoteShellService) Start(ctx context.Context, node *models.Node, actor RemoteShellActor, reason string, cols, rows uint32) (*models.RemoteShellSession, error) {
	st, err := s.Status(ctx, node, actor.UserID)
	if err != nil {
		return nil, err
	}
	if !st.Available {
		return nil, &RemoteShellError{Code: st.Code, Message: st.Message}
	}
	requestID := ""
	if st.NeedsApproval {
		// The session runs under the request the user of the node
		// allowed, with the reason that user was shown.
		requestID, reason = st.Request.ID, st.Request.Reason
	} else if reason, err = validShellReason(reason); err != nil {
		return nil, err
	}
	id, err := newRemoteShellID()
	if err != nil {
		return nil, err
	}
	session := &models.RemoteShellSession{
		ID: id, Kind: models.RemoteAccessShell, NodeID: node.ID, NodeName: node.Name, UserID: actor.UserID, Username: actor.Username,
		Reason: reason, Consent: st.Consent, RequestID: requestID, Recorded: st.Recorded,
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
	if len(s.relays)+len(s.desktops) >= remoteShellMaxOpen {
		s.mu.Unlock()
		return nil, shellError("too_many_sessions", "too many remote access sessions are open on this server")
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
	if st.Recorded {
		relay.recorder = newShellRecorder(node.Name+" - "+actor.Username, cols, rows, s.now())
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
		RequestId:          requestID,
		Recorded:           st.Recorded,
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

// History returns the latest sessions of the given kind on a node. A
// non-empty onlyUserID keeps that operator's sessions only.
func (s *RemoteShellService) History(ctx context.Context, nodeID, onlyUserID, kind string) ([]*models.RemoteShellSession, error) {
	list, err := s.store.ListForNode(ctx, nodeID, onlyUserID, kind, 50)
	if err != nil {
		return nil, err
	}
	if list == nil {
		list = []*models.RemoteShellSession{}
	}
	return list, nil
}

// CloseStale ends the sessions a previous server process left open. Call
// it at startup, before the server accepts connections. Next to other
// servers, running are the ids of all that run, and only the sessions of
// servers that are gone end.
func (s *RemoteShellService) CloseStale(ctx context.Context, running ...string) {
	stale, err := s.store.EndOpen(ctx, "server_restart", running)
	if err != nil {
		log.Printf("remote shell: closing stale sessions: %v", err)
		return
	}
	for _, session := range stale {
		log.Printf("remote shell: session %s on %s ended with the server that relayed it", session.ID, session.NodeName)
		s.logAudit(ctx, session, "", "remote_shell.ended", map[string]string{"end_reason": "server_restart"})
	}
}

// OpenSessions returns how many sessions this process relays.
func (s *RemoteShellService) OpenSessions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.relays) + len(s.desktops)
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
	recorded := s.saveRecording(ctx, r)
	if r.session.RequestID != "" && reason == "refused:not_approved" {
		// The agent no longer remembers the approval (it restarted); its
		// user is asked again.
		s.reopenRequest(ctx, r.session.RequestID)
	}
	details := map[string]string{
		"end_reason": reason,
		"recorded":   strconv.FormatBool(recorded),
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

// saveRecording encrypts and stores what the session printed, and
// reports whether there is a recording now.
func (s *RemoteShellService) saveRecording(ctx context.Context, r *ShellRelay) bool {
	if r.recorder == nil || s.sealer == nil {
		return false
	}
	data, truncated, some := r.recorder.result()
	if !some {
		return false
	}
	wrapped, ciphertext, kekID, err := s.sealer.Seal(data, recordingScope, r.session.ID, r.session.ID)
	if err == nil {
		err = s.store.SaveRecording(ctx, r.session.ID, &database.RemoteShellRecording{
			WrappedDEK: wrapped, Ciphertext: ciphertext, KEKID: kekID, Bytes: int64(len(data)), Truncated: truncated,
		})
	}
	if err != nil {
		log.Printf("remote shell: recording of session %s: %v", r.session.ID, err)
		return false
	}
	return true
}

func (s *RemoteShellService) reopenRequest(ctx context.Context, id string) {
	if err := s.store.ReopenRequest(ctx, id); err != nil {
		log.Printf("remote shell: %v", err)
		return
	}
	req, err := s.store.GetRequest(ctx, id)
	if err != nil || req == nil || req.State != models.RemoteShellRequestPending {
		return
	}
	settings, err := s.Settings(ctx)
	if err != nil {
		return
	}
	s.sendAccess(req, settings, false)
}

func (s *RemoteShellService) auditEvent(ctx context.Context, r *ShellRelay, action string, extra map[string]string) {
	s.logAudit(ctx, &r.session, r.actorIP, action, extra)
}

func (s *RemoteShellService) logAudit(ctx context.Context, session *models.RemoteShellSession, ip, action string, extra map[string]string) {
	if s.audit == nil {
		return
	}
	if session.Kind == models.RemoteAccessDesktop {
		// The events of a desktop session carry its own prefix.
		action = "remote_desktop." + strings.TrimPrefix(action, "remote_shell.")
	}
	details := map[string]string{
		"node":   session.NodeName,
		"reason": session.Reason,
	}
	if session.ID != "" {
		details["session_id"] = session.ID
	}
	if session.RequestID != "" {
		details["request_id"] = session.RequestID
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

	// recorder keeps the terminal output; nil when the session is not
	// recorded.
	recorder *shellRecorder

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
	if r.recorder != nil {
		r.recorder.resize(r.svc.now(), cols, rows)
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
	if r.recorder != nil {
		r.recorder.output(r.svc.now(), data)
	}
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
	if r.recorder != nil {
		r.recorder.start(r.started)
	}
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

// requestRevoked tells whether the request a session runs under was taken
// back. The session usually ends at once, see endSessionsOf; this catches
// a decision that another server recorded.
func (s *RemoteShellService) requestRevoked(ctx context.Context, requestID string) bool {
	if requestID == "" {
		return false
	}
	req, err := s.store.GetRequest(ctx, requestID)
	if err != nil {
		log.Printf("remote shell: re-check of request %s: %v", requestID, err)
		return false
	}
	if req == nil {
		return false
	}
	switch req.State {
	case models.RemoteShellRequestDenied, models.RemoteShellRequestWithdrawn, models.RemoteShellRequestCancelled:
		return true
	}
	return false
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
	if !settings.Enabled || r.svc.requestRevoked(ctx, r.session.RequestID) {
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

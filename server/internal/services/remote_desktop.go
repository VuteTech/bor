// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"context"
	"encoding/binary"
	"errors"
	"log"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/VuteTech/Bor/server/internal/models"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// Desktop assistance shows the screen of the user who is logged in to a
// node. It shares the access requests, the approvals and the session
// records of the remote shell; this file holds what differs: its
// settings, the start of a session and the relay of the picture.

// Limits of desktop assistance.
const (
	// RemoteDesktopMaxFrameBytes bounds one picture frame of an agent.
	RemoteDesktopMaxFrameBytes = 1 << 20
	// remoteDesktopMaxSide is the longest side of a picture; the agent
	// scales larger screens down.
	remoteDesktopMaxSide = 1920
	// remoteDesktopMaxDimension bounds what an agent may claim as the
	// size of a picture.
	remoteDesktopMaxDimension = 8192
	remoteDesktopMaxRects     = 4096
	// remoteDesktopQueue bounds the frames waiting for a browser. The
	// agent sends a new picture only after the last ones were
	// acknowledged, so the queue holds a few frames at most; a full one
	// slows the agent down.
	remoteDesktopQueue = 32
	// remoteDesktopDialogTime is how long the user of the node has to
	// answer the desktop's own question once a session was asked for.
	remoteDesktopDialogTime = 150 * time.Second
)

// Setting keys in agent_settings.
const (
	remoteDesktopKeyEnabled = "remote_desktop.enabled"
	remoteDesktopKeyMax     = "remote_desktop.max_session_seconds"
	remoteDesktopKeyFPS     = "remote_desktop.max_fps"
	remoteDesktopKeyQuality = "remote_desktop.quality"
	remoteDesktopKeyControl = "remote_desktop.allow_control"
)

// WithDesktopAssistance sets the server configuration's switch for
// desktop assistance and the check that an operator still holds
// remote_desktop:view, or with control remote_desktop:control as well,
// for a node's groups. The check runs while a session is active.
func (s *RemoteShellService) WithDesktopAssistance(disabledByConfig bool, check func(ctx context.Context, userID string, nodeGroupIDs []string, control bool) bool) *RemoteShellService {
	s.desktopDisabledByConfig = disabledByConfig
	s.desktopAccess = check
	return s
}

// DesktopSettings returns the server-wide settings of desktop
// assistance.
func (s *RemoteShellService) DesktopSettings(ctx context.Context) (*models.RemoteDesktopSettings, error) {
	out := &models.RemoteDesktopSettings{
		MaxSessionSeconds: 3600, MaxFPS: 15, Quality: 70, AllowControl: true,
		DisabledByConfig: s.desktopDisabledByConfig,
	}
	control, err := s.settings.Get(ctx, remoteDesktopKeyControl)
	if err != nil {
		return nil, err
	}
	out.AllowControl = control != "false"
	enabled, err := s.settings.Get(ctx, remoteDesktopKeyEnabled)
	if err != nil {
		return nil, err
	}
	out.Enabled = enabled == "true" && !s.desktopDisabledByConfig
	for key, dest := range map[string]*int{
		remoteDesktopKeyMax: &out.MaxSessionSeconds, remoteDesktopKeyFPS: &out.MaxFPS, remoteDesktopKeyQuality: &out.Quality,
	} {
		raw, gerr := s.settings.Get(ctx, key)
		if gerr != nil {
			return nil, gerr
		}
		if n, perr := strconv.Atoi(raw); perr == nil && n > 0 {
			*dest = n
		}
	}
	return out, nil
}

// UpdateDesktopSettings validates and stores the settings. Switching the
// feature off ends the sessions that are open.
func (s *RemoteShellService) UpdateDesktopSettings(ctx context.Context, in *models.RemoteDesktopSettings) error {
	if s.desktopDisabledByConfig {
		return shellError("disabled_by_config", "desktop assistance is disabled in the server configuration")
	}
	if in.MaxSessionSeconds < 60 || in.MaxSessionSeconds > int(RemoteShellMaxSessionCap.Seconds()) {
		return shellError("invalid", "the maximum session length must be between 1 minute and 8 hours")
	}
	if in.MaxFPS < 1 || in.MaxFPS > 30 {
		return shellError("invalid", "the picture can be updated between 1 and 30 times per second")
	}
	if in.Quality < 30 || in.Quality > 90 {
		return shellError("invalid", "the picture quality must be between 30 and 90")
	}
	for key, value := range map[string]string{
		remoteDesktopKeyEnabled: strconv.FormatBool(in.Enabled),
		remoteDesktopKeyMax:     strconv.Itoa(in.MaxSessionSeconds),
		remoteDesktopKeyFPS:     strconv.Itoa(in.MaxFPS),
		remoteDesktopKeyQuality: strconv.Itoa(in.Quality),
		remoteDesktopKeyControl: strconv.FormatBool(in.AllowControl),
	} {
		if err := s.settings.Set(ctx, key, value); err != nil {
			return err
		}
	}
	switch {
	case !in.Enabled:
		s.endDesktops(false, "revoked", "desktop assistance was switched off")
	case !in.AllowControl:
		s.endDesktops(true, "revoked", "control of the screen was switched off")
	}
	return nil
}

// DesktopStatus tells whether the operator userID can see the screen of
// node now, and where their access request stands. The user of the node
// is always asked.
func (s *RemoteShellService) DesktopStatus(ctx context.Context, node *models.Node, userID string) (*models.RemoteShellStatus, error) {
	return s.status(ctx, node, userID, models.RemoteAccessDesktop)
}

// RequestDesktop files the request a user of the node answers before
// their screen is shown. With control it also asks for the pointer and
// the keyboard; the caller has checked that the operator may ask.
func (s *RemoteShellService) RequestDesktop(ctx context.Context, node *models.Node, actor RemoteShellActor, reason string, control bool) (*models.RemoteShellRequest, error) {
	return s.request(ctx, node, actor, reason, models.RemoteAccessDesktop, control)
}

// StartDesktop records a desktop session under the request the user of
// the node allowed, asks the node's agent to open it and returns it in
// the starting state. The desktop of the node then asks its user which
// screen to share. The caller attaches the operator's browser with
// AttachDesktopBrowser. mayControl tells whether the operator holds the
// permission to control: a request that asked for control starts a view
// session when they lost it, or when control was switched off since.
func (s *RemoteShellService) StartDesktop(ctx context.Context, node *models.Node, actor RemoteShellActor, mayControl bool) (*models.RemoteShellSession, error) {
	st, err := s.status(ctx, node, actor.UserID, models.RemoteAccessDesktop)
	if err != nil {
		return nil, err
	}
	if !st.Available {
		return nil, &RemoteShellError{Code: st.Code, Message: st.Message}
	}
	if st.Request == nil {
		// Unreachable while a desktop session always needs an approval;
		// a session without one must not start.
		return nil, shellError("approval_required", "A user of this node has to allow the session.")
	}
	settings, err := s.DesktopSettings(ctx)
	if err != nil {
		return nil, err
	}
	id, err := newRemoteShellID()
	if err != nil {
		return nil, err
	}
	session := &models.RemoteShellSession{
		ID: id, Kind: models.RemoteAccessDesktop, NodeID: node.ID, NodeName: node.Name,
		UserID: actor.UserID, Username: actor.Username,
		Reason: st.Request.Reason, Consent: st.Consent, RequestID: st.Request.ID,
	}
	relay := &DesktopRelay{
		svc:          s,
		session:      *session,
		groupIDs:     append([]string(nil), node.NodeGroupIDs...),
		actorIP:      actor.IP,
		toAgent:      make(chan *pb.RemoteDesktopServerFrame, remoteDesktopQueue),
		toBrowser:    make(chan DesktopEvent, remoteDesktopQueue),
		done:         make(chan struct{}),
		finished:     make(chan struct{}),
		created:      s.now(),
		maxDuration:  time.Duration(st.MaxSessionSeconds) * time.Second,
		controlAsked: st.Request.Control && st.Control && mayControl,
	}

	s.mu.Lock()
	if len(s.relays)+len(s.desktops) >= remoteShellMaxOpen {
		s.mu.Unlock()
		return nil, shellError("too_many_sessions", "too many remote access sessions are open on this server")
	}
	for _, other := range s.desktops {
		if other.session.NodeID == node.ID {
			s.mu.Unlock()
			return nil, shellError("busy", "Another desktop session is open on this node.")
		}
	}
	if !s.allowRequestLocked(actor.UserID) {
		s.mu.Unlock()
		return nil, shellError("rate_limited", "too many remote access requests; try again in a few minutes")
	}
	s.desktops[id] = relay
	s.mu.Unlock()

	if err := s.store.Create(ctx, session); err != nil {
		s.forgetDesktop(id)
		return nil, err
	}
	relay.session = *session
	s.logAudit(ctx, &relay.session, relay.actorIP, "remote_shell.requested",
		map[string]string{"consent": st.Consent, "access": desktopAccessName(relay.controlAsked)})

	sent := s.sender != nil && s.sender.SendRemoteDesktopStart(node.Name, &pb.RemoteDesktopStart{
		SessionId:          id,
		RequestedBy:        actor.Username,
		Reason:             session.Reason,
		Consent:            consentToProto(st.Consent),
		MaxDurationSeconds: int32(st.MaxSessionSeconds), //nolint:gosec // bounded by UpdateDesktopSettings
		RequestId:          session.RequestID,
		MaxFps:             uint32(settings.MaxFPS),  //nolint:gosec // bounded by UpdateDesktopSettings
		Quality:            uint32(settings.Quality), //nolint:gosec // bounded by UpdateDesktopSettings
		MaxSide:            remoteDesktopMaxSide,
		Control:            relay.controlAsked,
	})
	if !sent {
		relay.End("not_connected", "the agent is not connected")
		return nil, shellError("offline", "The node is not connected.")
	}
	go relay.watch()
	return session, nil
}

// AttachDesktopBrowser hands the relay of a desktop session to the
// operator who requested it. It succeeds once per session.
func (s *RemoteShellService) AttachDesktopBrowser(sessionID, userID string) (*DesktopRelay, error) {
	s.mu.Lock()
	relay := s.desktops[sessionID]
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

// AttachDesktopAgent hands the relay of a desktop session to the agent
// of its node. It succeeds once per session.
func (s *RemoteShellService) AttachDesktopAgent(sessionID, nodeName string) (*DesktopRelay, error) {
	s.mu.Lock()
	relay := s.desktops[sessionID]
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

// endDesktops ends the desktop sessions that are open; with
// onlyControlled those in which the operator has control.
func (s *RemoteShellService) endDesktops(onlyControlled bool, reason, message string) {
	s.mu.Lock()
	relays := make([]*DesktopRelay, 0, len(s.desktops))
	for _, r := range s.desktops {
		relays = append(relays, r)
	}
	s.mu.Unlock()
	for _, r := range relays {
		r.mu.Lock()
		controlled := r.control
		r.mu.Unlock()
		if controlled || !onlyControlled {
			r.End(reason, message)
		}
	}
}

func (s *RemoteShellService) forgetDesktop(id string) {
	s.mu.Lock()
	delete(s.desktops, id)
	s.mu.Unlock()
}

// finishDesktop records the end of a desktop session; it runs once per
// relay.
func (s *RemoteShellService) finishDesktop(r *DesktopRelay) {
	defer close(r.finished)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	reason, message := r.EndInfo()
	out := r.bytesOut.Load()
	if err := s.store.End(ctx, r.session.ID, reason, message, 0, out); err != nil {
		log.Printf("remote desktop: %v", err)
	}
	s.forgetDesktop(r.session.ID)
	if reason == "refused:not_approved" {
		// The agent no longer remembers the approval (it restarted); its
		// user is asked again.
		s.reopenRequest(ctx, r.session.RequestID)
	}
	details := map[string]string{
		"end_reason": reason,
		"frames":     strconv.FormatInt(r.frames.Load(), 10),
		"inputs":     strconv.FormatInt(r.inputs.Load(), 10),
		"bytes_out":  strconv.FormatInt(out, 10),
	}
	if message != "" {
		details["message"] = message
	}
	if started := r.startedAt(); !started.IsZero() {
		details["duration_seconds"] = strconv.Itoa(int(s.now().Sub(started).Seconds()))
	}
	s.logAudit(ctx, &r.session, r.actorIP, "remote_shell.ended", details)
	log.Printf("remote desktop: session %s on %s by %s ended: %s", r.session.ID, r.session.NodeName, r.session.Username, reason)
}

// ── Relay ───────────────────────────────────────────────────────────────

// DesktopStateEvent tells the operator's browser what state a desktop
// session is in.
type DesktopStateEvent struct {
	Type    string `json:"type"` // always "state"
	State   string `json:"state"`
	Reason  string `json:"reason,omitempty"`
	Message string `json:"message,omitempty"`
	// Size of the picture and the name of the desktop that is shown.
	Width   int    `json:"width,omitempty"`
	Height  int    `json:"height,omitempty"`
	Desktop string `json:"desktop,omitempty"`
	// Seconds the session may still run.
	MaxSeconds int `json:"max_seconds,omitempty"`
	// Control: the operator drives the pointer and the keyboard.
	// ControlDeclined: they asked to, and the user of the node allowed
	// viewing only.
	Control         bool `json:"control,omitempty"`
	ControlDeclined bool `json:"control_declined,omitempty"`
}

// DesktopEvent is one message for the operator's browser: a picture
// frame in the layout of EncodeDesktopFrame, or a state change.
type DesktopEvent struct {
	Frame []byte
	State *DesktopStateEvent
}

// DesktopRelay carries one desktop session between the handler that
// serves the operator's browser and the handler that serves the agent's
// stream. The server passes the pictures on without looking into them.
type DesktopRelay struct {
	svc      *RemoteShellService
	session  models.RemoteShellSession
	groupIDs []string
	actorIP  string

	toAgent   chan *pb.RemoteDesktopServerFrame
	toBrowser chan DesktopEvent
	done      chan struct{}
	// finished is closed once the end of the session is recorded.
	finished chan struct{}

	created     time.Time
	maxDuration time.Duration
	// controlAsked: the session asks the user of the node for the
	// pointer and the keyboard.
	controlAsked bool

	frames   atomic.Int64
	inputs   atomic.Int64
	bytesOut atomic.Int64
	// lastSequence is the newest frame passed to the browser and acked
	// the newest one the browser confirmed.
	lastSequence atomic.Uint64
	acked        atomic.Uint64

	mu              sync.Mutex
	agentAttached   bool
	browserAttached bool
	started         time.Time
	width, height   int
	control         bool
	ended           bool
	endReason       string
	endMessage      string
}

// SessionID returns the id of the relayed session.
func (r *DesktopRelay) SessionID() string { return r.session.ID }

// Done is closed when the session has ended.
func (r *DesktopRelay) Done() <-chan struct{} { return r.done }

// Finished is closed once the end of the session is recorded and the
// node is free for another one.
func (r *DesktopRelay) Finished() <-chan struct{} { return r.finished }

// ToAgent yields the frames for the agent.
func (r *DesktopRelay) ToAgent() <-chan *pb.RemoteDesktopServerFrame { return r.toAgent }

// ToBrowser yields the events for the operator's browser.
func (r *DesktopRelay) ToBrowser() <-chan DesktopEvent { return r.toBrowser }

func (r *DesktopRelay) isDone() bool {
	select {
	case <-r.done:
		return true
	default:
		return false
	}
}

// EndInfo returns why the session ended; empty while it runs.
func (r *DesktopRelay) EndInfo() (reason, message string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.endReason, r.endMessage
}

func (r *DesktopRelay) startedAt() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.started
}

// Snapshot is the state event a browser gets when it attaches.
func (r *DesktopRelay) Snapshot() DesktopStateEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	ev := DesktopStateEvent{Type: "state", State: models.RemoteShellStateStarting}
	switch {
	case r.ended:
		ev.State, ev.Reason, ev.Message = models.RemoteShellStateEnded, r.endReason, r.endMessage
	case !r.started.IsZero():
		ev.State, ev.Width, ev.Height, ev.Desktop = models.RemoteShellStateActive, r.width, r.height, r.session.Shell
		ev.MaxSeconds = int((r.maxDuration - r.svc.now().Sub(r.started)).Seconds())
		ev.Control, ev.ControlDeclined = r.control, r.controlAsked && !r.control
	}
	return ev
}

func (r *DesktopRelay) queueBrowser(ctx context.Context, ev DesktopEvent) bool {
	select {
	case r.toBrowser <- ev:
		return true
	case <-r.done:
		return false
	case <-ctx.Done():
		return false
	}
}

// Started records that the user of the node shares a screen, and
// whether they gave the operator control of it. An agent that claims
// control the session did not ask for is not believed.
func (r *DesktopRelay) Started(ctx context.Context, width, height int, desktop, appliedConsent string, control bool) {
	control = control && r.controlAsked
	if appliedConsent == "" {
		appliedConsent = r.session.Consent
	}
	if width < 1 || height < 1 || width > remoteDesktopMaxDimension || height > remoteDesktopMaxDimension {
		r.End("protocol_error", "the agent announced an impossible picture size")
		return
	}
	desktop = truncateRunes(desktop, 32)
	r.mu.Lock()
	if r.ended || !r.started.IsZero() {
		r.mu.Unlock()
		return
	}
	r.started = r.svc.now()
	r.width, r.height, r.control = width, height, control
	r.session.AppliedConsent, r.session.Shell, r.session.Control = appliedConsent, desktop, control
	r.mu.Unlock()

	if err := r.svc.store.MarkActive(ctx, r.session.ID, appliedConsent, desktop); err != nil {
		log.Printf("remote desktop: %v", err)
	}
	if control {
		if err := r.svc.store.MarkControl(ctx, r.session.ID); err != nil {
			log.Printf("remote desktop: %v", err)
		}
	}
	r.svc.logAudit(ctx, &r.session, r.actorIP, "remote_shell.started", map[string]string{
		"consent": appliedConsent, "desktop": desktop, "size": strconv.Itoa(width) + "x" + strconv.Itoa(height),
		"access": desktopAccessName(control), "control_asked": strconv.FormatBool(r.controlAsked),
	})
	if r.controlAsked && !control {
		r.svc.logAudit(ctx, &r.session, r.actorIP, "remote_shell.control_declined", map[string]string{"desktop": desktop})
	}
	log.Printf("remote desktop: session %s on %s by %s started (%s, %dx%d, %s)", r.session.ID, r.session.NodeName, r.session.Username, desktop, width, height, desktopAccessName(control))
	snapshot := r.Snapshot()
	r.queueBrowser(ctx, DesktopEvent{State: &snapshot})
}

// Picture passes a frame of the agent on to the browser. A frame that
// does not hold together ends the session. It reports false when the
// session has ended or ctx is done.
func (r *DesktopRelay) Picture(ctx context.Context, frame *pb.RemoteDesktopFrame) bool {
	if r.isDone() {
		return false
	}
	if r.startedAt().IsZero() {
		r.End("protocol_error", "the agent sent a picture before the session started")
		return false
	}
	encoded, err := EncodeDesktopFrame(frame)
	if err != nil {
		r.End("protocol_error", "the agent sent a malformed picture: "+err.Error())
		return false
	}
	if frame.GetSequence() <= r.lastSequence.Load() {
		r.End("protocol_error", "the agent sent pictures out of order")
		return false
	}
	r.lastSequence.Store(frame.GetSequence())
	r.frames.Add(1)
	r.bytesOut.Add(int64(len(encoded)))
	return r.queueBrowser(ctx, DesktopEvent{Frame: encoded})
}

// Ack records that the browser has drawn every frame up to sequence and
// tells the agent, which then sends the next picture.
func (r *DesktopRelay) Ack(sequence uint64) {
	if r.isDone() || sequence > r.lastSequence.Load() || sequence <= r.acked.Load() {
		return
	}
	r.acked.Store(sequence)
	select {
	case r.toAgent <- &pb.RemoteDesktopServerFrame{Frame: &pb.RemoteDesktopServerFrame_Ack{
		Ack: &pb.RemoteDesktopAck{Sequence: sequence},
	}}:
	default:
		// Acknowledgements are cumulative; the next one covers this one.
	}
}

// Input passes one pointer or keyboard event of the operator on to the
// agent. It is dropped unless the user of the node gave the operator
// control, and when it is not something a keyboard or mouse produces.
// Pointer positions and wheel steps are dropped when the agent is
// behind; presses and releases wait, so that no key stays down.
func (r *DesktopRelay) Input(ctx context.Context, in *pb.RemoteDesktopInput) {
	r.mu.Lock()
	allowed := r.control && !r.ended
	r.mu.Unlock()
	if !allowed || !ValidDesktopInput(in) {
		return
	}
	frame := &pb.RemoteDesktopServerFrame{Frame: &pb.RemoteDesktopServerFrame_Input{Input: in}}
	switch in.GetEvent().(type) {
	case *pb.RemoteDesktopInput_Pointer, *pb.RemoteDesktopInput_Scroll:
		select {
		case r.toAgent <- frame:
		default:
		}
	default:
		select {
		case r.toAgent <- frame:
		case <-r.done:
		case <-ctx.Done():
		}
	}
	r.inputs.Add(1)
}

// ValidDesktopInput tells whether an input event is one an operator's
// keyboard or mouse can produce: a position inside any picture, one of
// the five pointer buttons, a few wheel steps, a Linux key code or a
// key symbol.
func ValidDesktopInput(in *pb.RemoteDesktopInput) bool {
	switch e := in.GetEvent().(type) {
	case *pb.RemoteDesktopInput_Pointer:
		return e.Pointer.GetX() <= remoteDesktopMaxDimension && e.Pointer.GetY() <= remoteDesktopMaxDimension
	case *pb.RemoteDesktopInput_Button:
		return e.Button.GetButton() >= 0x110 && e.Button.GetButton() <= 0x114
	case *pb.RemoteDesktopInput_Scroll:
		dx, dy := e.Scroll.GetDx(), e.Scroll.GetDy()
		return (dx != 0 || dy != 0) && dx >= -10 && dx <= 10 && dy >= -10 && dy <= 10
	case *pb.RemoteDesktopInput_Key:
		switch k := e.Key.GetKey().(type) {
		case *pb.RemoteDesktopKey_Keycode:
			return k.Keycode >= 1 && k.Keycode <= 0x2ff
		case *pb.RemoteDesktopKey_Keysym:
			return k.Keysym >= 0x20 && k.Keysym <= 0x0110ffff
		}
	}
	return false
}

// desktopAccess names what a desktop session lets the operator do.
func desktopAccessName(control bool) string {
	if control {
		return "control"
	}
	return "view"
}

// End closes the session with a machine-readable reason. Only the first
// call counts.
func (r *DesktopRelay) End(reason, message string) {
	r.mu.Lock()
	if r.ended {
		r.mu.Unlock()
		return
	}
	r.ended = true
	r.endReason, r.endMessage = reason, truncateRunes(message, 300)
	r.mu.Unlock()
	close(r.done)
	go r.svc.finishDesktop(r)
}

// watch enforces the time limits and the periodic checks of a session.
func (r *DesktopRelay) watch() {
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
		started, browser, agent := r.started, r.browserAttached, r.agentAttached
		r.mu.Unlock()
		switch {
		case !agent && now.Sub(r.created) > r.svc.startTimeout:
			r.End("agent_timeout", "the agent did not start the session in time")
			return
		case started.IsZero() && now.Sub(r.created) > remoteDesktopDialogTime:
			r.End("agent_timeout", "the user of the node did not answer the desktop's question in time")
			return
		case !browser && now.Sub(r.created) > r.svc.attachTimeout:
			r.End("abandoned", "the console did not attach to the session")
			return
		case !started.IsZero() && now.Sub(started) > r.maxDuration:
			r.End("max_duration", "")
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

func (r *DesktopRelay) stillAllowed() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	settings, err := r.svc.DesktopSettings(ctx)
	if err != nil {
		// A failing database must not end sessions that were allowed.
		log.Printf("remote desktop: re-check of session %s: %v", r.session.ID, err)
		return true
	}
	if !settings.Enabled || r.svc.requestRevoked(ctx, r.session.RequestID) {
		return false
	}
	r.mu.Lock()
	control := r.control
	r.mu.Unlock()
	if control && !settings.AllowControl {
		return false
	}
	return r.svc.desktopAccess == nil || r.svc.desktopAccess(ctx, r.session.UserID, r.groupIDs, control)
}

// EncodeDesktopFrame checks a picture frame of an agent and lays it out
// for the browser as one binary message, big endian:
//
//	u32 sequence, u16 width, u16 height, u16 rectangles, u8 flags, u8 0
//	per rectangle: u16 x, u16 y, u16 width, u16 height, u32 length, JPEG
//
// Bit 0 of flags tells that the picture is consistent after this frame.
// The node is not trusted: a rectangle outside the picture, an image
// that is no JPEG or a frame over the size limit is an error.
func EncodeDesktopFrame(frame *pb.RemoteDesktopFrame) ([]byte, error) {
	w, h := frame.GetWidth(), frame.GetHeight()
	if w < 1 || h < 1 || w > remoteDesktopMaxDimension || h > remoteDesktopMaxDimension {
		return nil, errors.New("impossible picture size")
	}
	rects := frame.GetRects()
	if len(rects) > remoteDesktopMaxRects {
		return nil, errors.New("too many rectangles")
	}
	if frame.GetSequence() == 0 || frame.GetSequence() > 1<<32-1 {
		return nil, errors.New("sequence out of range")
	}
	size := 12
	for _, rect := range rects {
		if rect.GetWidth() < 1 || rect.GetHeight() < 1 ||
			rect.GetX() >= w || rect.GetY() >= h || rect.GetWidth() > w-rect.GetX() || rect.GetHeight() > h-rect.GetY() {
			return nil, errors.New("a rectangle lies outside the picture")
		}
		jpeg := rect.GetJpeg()
		if len(jpeg) < 4 || jpeg[0] != 0xff || jpeg[1] != 0xd8 {
			return nil, errors.New("an image is not a JPEG")
		}
		size += 12 + len(jpeg)
		if size > RemoteDesktopMaxFrameBytes+64<<10 {
			return nil, errors.New("the frame is over the size limit")
		}
	}
	out := make([]byte, 12, size)
	binary.BigEndian.PutUint32(out, uint32(frame.GetSequence())) //nolint:gosec // range checked above
	binary.BigEndian.PutUint16(out[4:], uint16(w))               //nolint:gosec // range checked above
	binary.BigEndian.PutUint16(out[6:], uint16(h))               //nolint:gosec // range checked above
	binary.BigEndian.PutUint16(out[8:], uint16(len(rects)))      //nolint:gosec // range checked above
	if frame.GetComplete() {
		out[10] = 1
	}
	var head [12]byte
	for _, rect := range rects {
		binary.BigEndian.PutUint16(head[0:], uint16(rect.GetX()))         //nolint:gosec // inside the picture
		binary.BigEndian.PutUint16(head[2:], uint16(rect.GetY()))         //nolint:gosec // inside the picture
		binary.BigEndian.PutUint16(head[4:], uint16(rect.GetWidth()))     //nolint:gosec // inside the picture
		binary.BigEndian.PutUint16(head[6:], uint16(rect.GetHeight()))    //nolint:gosec // inside the picture
		binary.BigEndian.PutUint32(head[8:], uint32(len(rect.GetJpeg()))) //nolint:gosec // bounded by the frame limit
		out = append(out, head[:]...)
		out = append(out, rect.GetJpeg()...)
	}
	return out, nil
}

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package api

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/coder/websocket"

	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/internal/services"
)

const (
	// remoteShellMaxMessage bounds one WebSocket message from the browser.
	remoteShellMaxMessage = 64 * 1024
	remoteShellPing       = 25 * time.Second
	remoteShellWrite      = 15 * time.Second
)

// remoteShellStepUp validates the single-use re-authentication token
// (services.StepUpService).
type remoteShellStepUp interface {
	Consume(ctx context.Context, tokenString, userID, purpose string) error
}

// RemoteShellHandler serves the remote shell of the node page: whether a
// terminal can be opened, the request for a session, the WebSocket the
// terminal runs over, the session history and the settings.
type RemoteShellHandler struct {
	nodes        nodeLookup
	svc          *services.RemoteShellService
	stepUp       remoteShellStepUp
	anonymizeIPs bool
}

// NewRemoteShellHandler creates a RemoteShellHandler.
func NewRemoteShellHandler(nodes nodeLookup, svc *services.RemoteShellService, stepUp remoteShellStepUp, anonymizeIPs bool) *RemoteShellHandler {
	return &RemoteShellHandler{nodes: nodes, svc: svc, stepUp: stepUp, anonymizeIPs: anonymizeIPs}
}

func remoteShellJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("remote shell: encode response: %v", err)
	}
}

// remoteShellError answers a service error: a refusal with its code, or
// 500 without detail.
func remoteShellError(w http.ResponseWriter, err error, op string) {
	var refusal *services.RemoteShellError
	if !errors.As(err, &refusal) {
		log.Printf("remote shell: %s: %v", op, err)
		writeJSONError(w, http.StatusInternalServerError, "the request failed")
		return
	}
	status := http.StatusConflict
	switch refusal.Code {
	case "invalid", "invalid_reason":
		status = http.StatusBadRequest
	case "rate_limited", "too_many_sessions", "too_many_requests", "denied_recently":
		status = http.StatusTooManyRequests
	case "offline":
		status = http.StatusServiceUnavailable
	case "not_found":
		status = http.StatusNotFound
	case "own_request":
		status = http.StatusForbidden
	}
	remoteShellJSON(w, status, map[string]string{"error": refusal.Message, "code": refusal.Code})
}

// loadNode fetches a node the caller may see and may open a terminal on:
// node:view in one of its groups and remote_shell:connect in all of them.
func (h *RemoteShellHandler) loadNode(w http.ResponseWriter, r *http.Request) (*models.Node, bool) {
	id := r.PathValue("id")
	if id == "" {
		writeJSONError(w, http.StatusNotFound, "node not found")
		return nil, false
	}
	node, err := h.nodes.GetNode(r.Context(), id)
	if err != nil || node == nil || !requestScope(r, "node", "view").AllowsAny(node.NodeGroupIDs) {
		writeJSONError(w, http.StatusNotFound, "node not found")
		return nil, false
	}
	if !requestScope(r, "remote_shell", "connect").AllowsAll(node.NodeGroupIDs) {
		denyOutOfScope(w, r, "remote_shell", "connect", node.ID)
		return nil, false
	}
	return node, true
}

// Status handles GET /api/v1/nodes/{id}/remote-shell.
func (h *RemoteShellHandler) Status(w http.ResponseWriter, r *http.Request) {
	node, ok := h.loadNode(w, r)
	if !ok {
		return
	}
	userID := ""
	if claims := GetUserFromContext(r.Context()); claims != nil {
		userID = claims.UserID
	}
	st, err := h.svc.Status(r.Context(), node, userID)
	if err != nil {
		remoteShellError(w, err, "status")
		return
	}
	remoteShellJSON(w, http.StatusOK, st)
}

type remoteShellStartRequest struct {
	Reason string `json:"reason"`
	Cols   uint32 `json:"cols"`
	Rows   uint32 `json:"rows"`
}

// Start handles POST /api/v1/nodes/{id}/remote-shell/sessions: it
// requests a terminal session on the node. On top of
// remote_shell:connect it needs a single-use step-up token
// (X-Bor-Step-Up), so a stolen console session alone does not open a
// root shell. The audit events are written by the service; the route
// bypasses the generic audit middleware.
func (h *RemoteShellHandler) Start(w http.ResponseWriter, r *http.Request) {
	claims := GetUserFromContext(r.Context())
	if claims == nil {
		writeJSONError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	node, ok := h.loadNode(w, r)
	if !ok {
		return
	}
	var req remoteShellStartRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := h.stepUp.Consume(r.Context(), r.Header.Get(StepUpHeader), claims.UserID, services.StepUpPurposeRemoteShell); err != nil {
		auditDenial(r, "remote_shell", "connect", node.ID, "step-up validation failed")
		remoteShellJSON(w, http.StatusForbidden, map[string]string{
			"error": "re-authentication is required to open a remote shell", "code": "step_up_required",
		})
		return
	}
	session, err := h.svc.Start(r.Context(), node, services.RemoteShellActor{
		UserID: claims.UserID, Username: claims.Username, IP: extractAuditIP(r, h.anonymizeIPs),
	}, req.Reason, req.Cols, req.Rows)
	if err != nil {
		remoteShellError(w, err, "start")
		return
	}
	remoteShellJSON(w, http.StatusCreated, session)
}

type remoteShellRequestBody struct {
	Reason string `json:"reason"`
}

func (h *RemoteShellHandler) actor(r *http.Request, claims *services.Claims) services.RemoteShellActor {
	return services.RemoteShellActor{UserID: claims.UserID, Username: claims.Username, IP: extractAuditIP(r, h.anonymizeIPs)}
}

// Request handles POST /api/v1/nodes/{id}/remote-shell/requests: on a
// node whose mode asks its user, it files the request that user answers.
// Filing shows a question on the node and opens nothing, so it needs the
// permission and a reason but no re-authentication; opening the terminal
// under the approved request does.
func (h *RemoteShellHandler) Request(w http.ResponseWriter, r *http.Request) {
	claims := GetUserFromContext(r.Context())
	if claims == nil {
		writeJSONError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	node, ok := h.loadNode(w, r)
	if !ok {
		return
	}
	var body remoteShellRequestBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	req, err := h.svc.Request(r.Context(), node, h.actor(r, claims), body.Reason)
	if err != nil {
		remoteShellError(w, err, "request")
		return
	}
	remoteShellJSON(w, http.StatusCreated, req)
}

// CancelRequest handles DELETE /api/v1/remote-shell/requests/{rid}: the
// operator withdraws their own request.
func (h *RemoteShellHandler) CancelRequest(w http.ResponseWriter, r *http.Request) {
	claims := GetUserFromContext(r.Context())
	if claims == nil {
		writeJSONError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if err := h.svc.CancelRequest(r.Context(), r.PathValue("rid"), h.actor(r, claims)); err != nil {
		remoteShellError(w, err, "cancel request")
		return
	}
	remoteShellJSON(w, http.StatusOK, map[string]bool{"cancelled": true})
}

// MyRequests handles GET /api/v1/remote-shell/requests: the caller's
// open requests and those decided in the last day.
func (h *RemoteShellHandler) MyRequests(w http.ResponseWriter, r *http.Request) {
	claims := GetUserFromContext(r.Context())
	if claims == nil {
		writeJSONError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	list, err := h.svc.MyRequests(r.Context(), claims.UserID)
	if err != nil {
		remoteShellError(w, err, "requests")
		return
	}
	remoteShellJSON(w, http.StatusOK, map[string]any{"requests": list})
}

// covers reports whether the caller holds remote_shell:<action> for
// every group of a node. A node that no longer exists is covered only by
// a grant for the whole fleet.
func (h *RemoteShellHandler) covers(r *http.Request, action, nodeID string, cache map[string][]string) bool {
	scope := requestGrants(r).Scope("remote_shell", action)
	if scope.IsEmpty() {
		return false
	}
	if scope.IsGlobal() {
		return true
	}
	if nodeID == "" {
		return false
	}
	groups, known := cache[nodeID]
	if !known {
		if node, err := h.nodes.GetNode(r.Context(), nodeID); err == nil && node != nil {
			groups = node.NodeGroupIDs
		} else {
			groups = nil
		}
		cache[nodeID] = groups
	}
	return groups != nil && scope.AllowsAll(groups)
}

// Overview handles GET /api/v1/remote-shell/overview: the sessions and
// requests of the fleet, for holders of remote_shell:audit (everything on
// the nodes they cover) and of remote_shell:approve (the requests that
// wait for a second administrator).
func (h *RemoteShellHandler) Overview(w http.ResponseWriter, r *http.Request) {
	grants := requestGrants(r)
	audit, approve := grants.Scope("remote_shell", "audit"), grants.Scope("remote_shell", "approve")
	if audit.IsEmpty() && approve.IsEmpty() {
		writeJSONError(w, http.StatusForbidden, "insufficient permissions")
		return
	}
	all, err := h.svc.Overview(r.Context())
	if err != nil {
		remoteShellError(w, err, "overview")
		return
	}
	cache := map[string][]string{}
	out := &models.RemoteShellOverview{
		Sessions: []*models.RemoteShellSession{}, Requests: []*models.RemoteShellRequest{},
		CanApprove: !approve.IsEmpty(), CanTerminate: !audit.IsEmpty(),
	}
	for _, session := range all.Sessions {
		if h.covers(r, "audit", session.NodeID, cache) {
			out.Sessions = append(out.Sessions, session)
		}
	}
	for _, req := range all.Requests {
		waits := req.State == models.RemoteShellRequestPending && req.AdminState == models.RemoteShellAdminPending
		if h.covers(r, "audit", req.NodeID, cache) || (waits && h.covers(r, "approve", req.NodeID, cache)) {
			out.Requests = append(out.Requests, req)
		}
	}
	remoteShellJSON(w, http.StatusOK, out)
}

type remoteShellDecisionBody struct {
	Approve bool   `json:"approve"`
	Note    string `json:"note"`
}

// AdminDecision handles POST /api/v1/remote-shell/requests/{rid}/decision:
// a second administrator approves or denies another operator's request.
func (h *RemoteShellHandler) AdminDecision(w http.ResponseWriter, r *http.Request) {
	claims := GetUserFromContext(r.Context())
	if claims == nil {
		writeJSONError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	req, err := h.svc.GetRequest(r.Context(), r.PathValue("rid"))
	if err != nil {
		remoteShellError(w, err, "decision")
		return
	}
	if req == nil {
		writeJSONError(w, http.StatusNotFound, "request not found")
		return
	}
	if !h.covers(r, "approve", req.NodeID, map[string][]string{}) {
		denyOutOfScope(w, r, "remote_shell", "approve", req.NodeID)
		return
	}
	var body remoteShellDecisionBody
	if derr := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); derr != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	decided, err := h.svc.AdminDecision(r.Context(), req.ID, h.actor(r, claims), body.Approve, body.Note)
	if err != nil {
		remoteShellError(w, err, "decision")
		return
	}
	remoteShellJSON(w, http.StatusOK, decided)
}

// auditedSession loads a session the caller may audit.
func (h *RemoteShellHandler) auditedSession(w http.ResponseWriter, r *http.Request) (*models.RemoteShellSession, bool) {
	session, err := h.svc.Session(r.Context(), r.PathValue("sid"))
	if err != nil {
		remoteShellError(w, err, "session")
		return nil, false
	}
	if session == nil {
		writeJSONError(w, http.StatusNotFound, "session not found")
		return nil, false
	}
	if !h.covers(r, "audit", session.NodeID, map[string][]string{}) {
		denyOutOfScope(w, r, "remote_shell", "audit", session.NodeID)
		return nil, false
	}
	return session, true
}

// Terminate handles POST /api/v1/remote-shell/sessions/{sid}/terminate:
// an administrator ends another operator's running session.
func (h *RemoteShellHandler) Terminate(w http.ResponseWriter, r *http.Request) {
	claims := GetUserFromContext(r.Context())
	if claims == nil {
		writeJSONError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	session, ok := h.auditedSession(w, r)
	if !ok {
		return
	}
	if err := h.svc.Terminate(r.Context(), session.ID, h.actor(r, claims)); err != nil {
		remoteShellError(w, err, "terminate")
		return
	}
	remoteShellJSON(w, http.StatusOK, map[string]bool{"terminated": true})
}

// Recording handles GET /api/v1/remote-shell/sessions/{sid}/recording:
// the recorded terminal output of a session in the asciicast v2 format.
// Every read is written to the audit log.
func (h *RemoteShellHandler) Recording(w http.ResponseWriter, r *http.Request) {
	claims := GetUserFromContext(r.Context())
	if claims == nil {
		writeJSONError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	session, ok := h.auditedSession(w, r)
	if !ok {
		return
	}
	data, err := h.svc.Recording(r.Context(), session, h.actor(r, claims))
	if err != nil {
		remoteShellError(w, err, "recording")
		return
	}
	w.Header().Set("Content-Type", "application/x-asciicast")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", `attachment; filename="session.cast"`)
	w.WriteHeader(http.StatusOK)
	// Terminal output is not markup here: it is served as a download of a
	// non-HTML type that browsers may not sniff.
	_, _ = w.Write(data) //nolint:gosec // G705: see above
}

// History handles GET /api/v1/nodes/{id}/remote-shell/sessions: the
// node's latest sessions. Callers without remote_shell:audit for the
// node see their own sessions only.
func (h *RemoteShellHandler) History(w http.ResponseWriter, r *http.Request) {
	claims := GetUserFromContext(r.Context())
	if claims == nil {
		writeJSONError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	node, ok := h.loadNode(w, r)
	if !ok {
		return
	}
	onlyUser := claims.UserID
	if requestGrants(r).Scope("remote_shell", "audit").AllowsAll(node.NodeGroupIDs) {
		onlyUser = ""
	}
	list, err := h.svc.History(r.Context(), node.ID, onlyUser, models.RemoteAccessShell)
	if err != nil {
		remoteShellError(w, err, "history")
		return
	}
	remoteShellJSON(w, http.StatusOK, map[string]any{"sessions": list, "all_operators": onlyUser == ""})
}

// Settings handles GET and PUT /api/v1/settings/remote-shell.
func (h *RemoteShellHandler) Settings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		settings, err := h.svc.Settings(r.Context())
		if err != nil {
			remoteShellError(w, err, "settings")
			return
		}
		remoteShellJSON(w, http.StatusOK, settings)
	case http.MethodPut:
		var in models.RemoteShellSettings
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		if err := h.svc.UpdateSettings(r.Context(), &in); err != nil {
			remoteShellError(w, err, "update settings")
			return
		}
		settings, err := h.svc.Settings(r.Context())
		if err != nil {
			remoteShellError(w, err, "settings")
			return
		}
		remoteShellJSON(w, http.StatusOK, settings)
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// remoteShellControl is a text message from the browser.
type remoteShellControl struct {
	Type string `json:"type"` // "resize" or "close"
	Cols uint32 `json:"cols"`
	Rows uint32 `json:"rows"`
}

// Attach handles GET /api/v1/remote-shell/sessions/{sid}/attach: the
// WebSocket a session's terminal runs over. Only the operator who
// requested the session can attach, once. Binary messages carry terminal
// input and output; text messages carry JSON: {"type":"resize"} and
// {"type":"close"} from the browser, {"type":"state"} from the server.
// The library refuses requests whose Origin is not the request host.
func (h *RemoteShellHandler) Attach(w http.ResponseWriter, r *http.Request) {
	claims := GetUserFromContext(r.Context())
	if claims == nil {
		writeJSONError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	// The upgrade comes first: it refuses foreign origins, and a refused
	// request must not use up the session's single attach.
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	relay, err := h.svc.AttachBrowser(r.PathValue("sid"), claims.UserID)
	if err != nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "no such session")
		return
	}
	conn.SetReadLimit(remoteShellMaxMessage)
	defer func() { _ = conn.CloseNow() }()

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	go h.readBrowser(ctx, conn, relay)

	writeState := func(ev services.ShellStateEvent) error {
		raw, merr := json.Marshal(ev)
		if merr != nil {
			return merr
		}
		wctx, wcancel := context.WithTimeout(ctx, remoteShellWrite)
		defer wcancel()
		return conn.Write(wctx, websocket.MessageText, raw)
	}
	if err := writeState(relay.Snapshot()); err != nil {
		relay.End("closed", "the console disconnected")
		return
	}
	ping := time.NewTicker(remoteShellPing)
	defer ping.Stop()
	for {
		select {
		case ev := <-relay.ToBrowser():
			var werr error
			if ev.State != nil {
				werr = writeState(*ev.State)
			} else {
				wctx, wcancel := context.WithTimeout(ctx, remoteShellWrite)
				werr = conn.Write(wctx, websocket.MessageBinary, ev.Output)
				wcancel()
			}
			if werr != nil {
				relay.End("closed", "the console disconnected")
				return
			}
		case <-ping.C:
			pctx, pcancel := context.WithTimeout(ctx, remoteShellWrite)
			perr := conn.Ping(pctx)
			pcancel()
			if perr != nil {
				relay.End("closed", "the console disconnected")
				return
			}
		case <-relay.Done():
			// Flush what the shell wrote before it ended.
			for drained := false; !drained; {
				select {
				case ev := <-relay.ToBrowser():
					if ev.State == nil {
						wctx, wcancel := context.WithTimeout(ctx, remoteShellWrite)
						_ = conn.Write(wctx, websocket.MessageBinary, ev.Output)
						wcancel()
					}
				default:
					drained = true
				}
			}
			// The console reloads the history when it sees the end; let
			// the record be written first.
			select {
			case <-relay.Finished():
			case <-time.After(remoteShellWrite):
			}
			_ = writeState(relay.Snapshot())
			_ = conn.Close(websocket.StatusNormalClosure, "session ended")
			return
		case <-ctx.Done():
			relay.End("closed", "the console disconnected")
			return
		}
	}
}

// readBrowser forwards the browser's messages until the connection or
// the session ends.
func (h *RemoteShellHandler) readBrowser(ctx context.Context, conn *websocket.Conn, relay *services.ShellRelay) {
	for {
		typ, data, err := conn.Read(ctx)
		if err != nil {
			relay.End("closed", "the console disconnected")
			return
		}
		if typ == websocket.MessageBinary {
			if !relay.Input(ctx, data) {
				return
			}
			continue
		}
		var msg remoteShellControl
		if json.Unmarshal(data, &msg) != nil {
			continue
		}
		switch msg.Type {
		case "resize":
			relay.Resize(ctx, msg.Cols, msg.Rows)
		case "close":
			relay.End("closed", "")
			return
		}
	}
}

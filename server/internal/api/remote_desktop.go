// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/coder/websocket"

	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/internal/services"
)

// remoteDesktopMaxMessage bounds one WebSocket message from the browser;
// it only sends short JSON.
const remoteDesktopMaxMessage = 1024

// RemoteDesktopHandler serves desktop assistance on the node page:
// whether the screen of a node can be shown, the request its user
// answers, the session, the WebSocket the picture travels over, the
// history and the settings. Access requests are withdrawn, approved by
// a second administrator and listed through the remote shell's routes,
// which cover both kinds.
type RemoteDesktopHandler struct {
	nodes        nodeLookup
	svc          *services.RemoteShellService
	stepUp       remoteShellStepUp
	anonymizeIPs bool
}

// NewRemoteDesktopHandler creates a RemoteDesktopHandler.
func NewRemoteDesktopHandler(nodes nodeLookup, svc *services.RemoteShellService, stepUp remoteShellStepUp, anonymizeIPs bool) *RemoteDesktopHandler {
	return &RemoteDesktopHandler{nodes: nodes, svc: svc, stepUp: stepUp, anonymizeIPs: anonymizeIPs}
}

// loadNode fetches a node the caller may see and may ask to view:
// node:view in one of its groups and remote_desktop:view in all of them.
func (h *RemoteDesktopHandler) loadNode(w http.ResponseWriter, r *http.Request) (*models.Node, bool) {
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
	if !requestScope(r, "remote_desktop", "view").AllowsAll(node.NodeGroupIDs) {
		denyOutOfScope(w, r, "remote_desktop", "view", node.ID)
		return nil, false
	}
	return node, true
}

func (h *RemoteDesktopHandler) actor(r *http.Request, claims *services.Claims) services.RemoteShellActor {
	return services.RemoteShellActor{UserID: claims.UserID, Username: claims.Username, IP: extractAuditIP(r, h.anonymizeIPs)}
}

// Status handles GET /api/v1/nodes/{id}/remote-desktop.
func (h *RemoteDesktopHandler) Status(w http.ResponseWriter, r *http.Request) {
	node, ok := h.loadNode(w, r)
	if !ok {
		return
	}
	userID := ""
	if claims := GetUserFromContext(r.Context()); claims != nil {
		userID = claims.UserID
	}
	st, err := h.svc.DesktopStatus(r.Context(), node, userID)
	if err != nil {
		remoteShellError(w, err, "desktop status")
		return
	}
	remoteShellJSON(w, http.StatusOK, st)
}

// Request handles POST /api/v1/nodes/{id}/remote-desktop/requests: it
// files the request the user of the node answers. Filing shows a
// question on the node and opens nothing, so it needs the permission
// and a reason but no re-authentication; opening the session does.
func (h *RemoteDesktopHandler) Request(w http.ResponseWriter, r *http.Request) {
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
	req, err := h.svc.RequestDesktop(r.Context(), node, h.actor(r, claims), body.Reason)
	if err != nil {
		remoteShellError(w, err, "desktop request")
		return
	}
	remoteShellJSON(w, http.StatusCreated, req)
}

// Start handles POST /api/v1/nodes/{id}/remote-desktop/sessions: it
// opens a desktop session under the request the user of the node
// allowed. On top of remote_desktop:view it needs a single-use step-up
// token (X-Bor-Step-Up), so a stolen console session alone shows no
// screen. The audit events are written by the service; the route
// bypasses the generic audit middleware.
func (h *RemoteDesktopHandler) Start(w http.ResponseWriter, r *http.Request) {
	claims := GetUserFromContext(r.Context())
	if claims == nil {
		writeJSONError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	node, ok := h.loadNode(w, r)
	if !ok {
		return
	}
	if err := h.stepUp.Consume(r.Header.Get(StepUpHeader), claims.UserID, services.StepUpPurposeRemoteDesktop); err != nil {
		auditDenial(r, "remote_desktop", "view", node.ID, "step-up validation failed")
		remoteShellJSON(w, http.StatusForbidden, map[string]string{
			"error": "re-authentication is required to open a desktop session", "code": "step_up_required",
		})
		return
	}
	session, err := h.svc.StartDesktop(r.Context(), node, h.actor(r, claims))
	if err != nil {
		remoteShellError(w, err, "desktop start")
		return
	}
	remoteShellJSON(w, http.StatusCreated, session)
}

// History handles GET /api/v1/nodes/{id}/remote-desktop/sessions: the
// node's latest desktop sessions. Callers without remote_shell:audit
// for the node see their own sessions only.
func (h *RemoteDesktopHandler) History(w http.ResponseWriter, r *http.Request) {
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
	list, err := h.svc.History(r.Context(), node.ID, onlyUser, models.RemoteAccessDesktop)
	if err != nil {
		remoteShellError(w, err, "desktop history")
		return
	}
	remoteShellJSON(w, http.StatusOK, map[string]any{"sessions": list, "all_operators": onlyUser == ""})
}

// Settings handles GET and PUT /api/v1/settings/remote-desktop.
func (h *RemoteDesktopHandler) Settings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
	case http.MethodPut:
		var in models.RemoteDesktopSettings
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		if err := h.svc.UpdateDesktopSettings(r.Context(), &in); err != nil {
			remoteShellError(w, err, "update desktop settings")
			return
		}
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	settings, err := h.svc.DesktopSettings(r.Context())
	if err != nil {
		remoteShellError(w, err, "desktop settings")
		return
	}
	remoteShellJSON(w, http.StatusOK, settings)
}

// remoteDesktopControl is a text message from the browser.
type remoteDesktopControl struct {
	Type     string `json:"type"` // "ack" or "close"
	Sequence uint64 `json:"sequence"`
}

// Attach handles GET /api/v1/remote-desktop/sessions/{sid}/attach: the
// WebSocket a session's picture travels over. Only the operator who
// requested the session can attach, once. Binary messages carry picture
// frames from the server (services.EncodeDesktopFrame); text messages
// carry JSON: {"type":"ack","sequence":n} and {"type":"close"} from the
// browser, {"type":"state"} from the server. The library refuses
// requests whose Origin is not the request host.
func (h *RemoteDesktopHandler) Attach(w http.ResponseWriter, r *http.Request) {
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
	relay, err := h.svc.AttachDesktopBrowser(r.PathValue("sid"), claims.UserID)
	if err != nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "no such session")
		return
	}
	conn.SetReadLimit(remoteDesktopMaxMessage)
	defer func() { _ = conn.CloseNow() }()

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	go readDesktopBrowser(ctx, conn, relay)

	write := func(typ websocket.MessageType, data []byte) error {
		wctx, wcancel := context.WithTimeout(ctx, remoteShellWrite)
		defer wcancel()
		return conn.Write(wctx, typ, data)
	}
	writeState := func(ev services.DesktopStateEvent) error {
		raw, merr := json.Marshal(ev)
		if merr != nil {
			return merr
		}
		return write(websocket.MessageText, raw)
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
				werr = write(websocket.MessageBinary, ev.Frame)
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

// readDesktopBrowser forwards the browser's messages until the
// connection or the session ends.
func readDesktopBrowser(ctx context.Context, conn *websocket.Conn, relay *services.DesktopRelay) {
	for {
		typ, data, err := conn.Read(ctx)
		if err != nil {
			relay.End("closed", "the console disconnected")
			return
		}
		if typ != websocket.MessageText {
			continue
		}
		var msg remoteDesktopControl
		if json.Unmarshal(data, &msg) != nil {
			continue
		}
		switch msg.Type {
		case "ack":
			relay.Ack(msg.Sequence)
		case "close":
			relay.End("closed", "")
			return
		}
	}
}

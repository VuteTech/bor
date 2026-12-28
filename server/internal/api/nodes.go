// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package api

import (
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/VuteTech/Bor/server/internal/authz"
	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/internal/services"
	"github.com/VuteTech/Bor/server/pkg/cryptoinventory"
)

// MetadataRequestSender can push a metadata refresh request to a named agent.
type MetadataRequestSender interface {
	SendMetadataRefreshRequest(clientID string) bool
}

// NodeHandler handles node API endpoints
type NodeHandler struct {
	nodeSvc    *services.NodeService
	enrollSvc  *services.EnrollmentService
	metaSender MetadataRequestSender // may be nil if hub not available

	// OnMembershipChange is called after a node was added to or removed
	// from a group, so the agent can be told to take a fresh policy
	// snapshot. May be nil.
	OnMembershipChange func(nodeID string)

	facts     NodeFactsReader        // may be nil
	cryptoInv *cryptoinventory.Store // may be nil
}

// NewNodeHandler creates a new NodeHandler
func NewNodeHandler(nodeSvc *services.NodeService, enrollSvc *services.EnrollmentService, hub MetadataRequestSender) *NodeHandler {
	return &NodeHandler{nodeSvc: nodeSvc, enrollSvc: enrollSvc, metaSender: hub}
}

// List handles GET /api/v1/nodes
func (h *NodeHandler) List(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	q := r.URL.Query()
	search := q.Get("search")
	if len(search) > 500 {
		http.Error(w, `{"error":"search term too long"}`, http.StatusBadRequest)
		return
	}

	req := &models.NodeListRequest{
		Search:       search,
		Status:       q.Get("status"),
		OS:           q.Get("os"),
		Desktop:      q.Get("desktop"),
		AgentVersion: q.Get("agent_version"),
		LSM:          q.Get("lsm"),
		Updates:      q.Get("updates"),
		RemoteShell:  q.Get("remote_shell"),
		Group:        q.Get("group"),
		ExcludeGroup: q.Get("exclude_group"),
		SortField:    q.Get("sort_field"),
		SortOrder:    q.Get("sort_order"),
		Page:         atoiDefault(q.Get("page"), 1),
		PerPage:      atoiDefault(q.Get("per_page"), 25),
		Scope:        authz.Filter(requestScope(r, "node", "view")),
	}

	resp, err := h.nodeSvc.ListNodesPaged(r.Context(), req)
	if err != nil {
		log.Printf("Failed to list nodes: %v", err)
		http.Error(w, `{"error":"failed to list nodes"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		log.Printf("Failed to encode nodes response: %v", err)
	}
}

// atoiDefault parses s as an int, returning def when empty or invalid.
func atoiDefault(s string, def int) int {
	if s == "" {
		return def
	}
	if v, err := strconv.Atoi(s); err == nil {
		return v
	}
	return def
}

// Get handles GET /api/v1/nodes/{id}
func (h *NodeHandler) Get(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	id, _, _ := parseNodePath(r.URL.Path)
	if id == "" {
		http.Error(w, `{"error":"node id required"}`, http.StatusBadRequest)
		return
	}

	node, ok := h.loadVisibleNode(w, r, id)
	if !ok {
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(node); err != nil {
		log.Printf("Failed to encode node response: %v", err)
	}
}

// loadVisibleNode fetches a node the caller may see (node:view for at least
// one of its groups). It answers 404 itself, for a missing node and for one
// outside the caller's scope alike, so the response does not reveal that an
// out-of-scope node exists.
func (h *NodeHandler) loadVisibleNode(w http.ResponseWriter, r *http.Request, id string) (*models.Node, bool) {
	node, err := h.nodeSvc.GetNode(r.Context(), id)
	if err != nil || node == nil || !requestScope(r, "node", "view").AllowsAny(node.NodeGroupIDs) {
		http.Error(w, `{"error":"node not found"}`, http.StatusNotFound)
		return nil, false
	}
	return node, true
}

// loadWritableNode fetches a node the caller may change with node:action:
// visible, and every one of its groups in scope for action. A node in no
// group needs a global grant. It answers 404 or 403 itself.
func (h *NodeHandler) loadWritableNode(w http.ResponseWriter, r *http.Request, id, action string) (*models.Node, bool) {
	node, ok := h.loadVisibleNode(w, r, id)
	if !ok {
		return nil, false
	}
	if !requestScope(r, "node", action).AllowsAll(node.NodeGroupIDs) {
		denyOutOfScope(w, r, "node", action, id)
		return nil, false
	}
	return node, true
}

// Update handles PUT /api/v1/nodes/{id}
func (h *NodeHandler) Update(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	id, _, _ := parseNodePath(r.URL.Path)
	if id == "" {
		http.Error(w, `{"error":"node id required"}`, http.StatusBadRequest)
		return
	}

	if _, ok := h.loadWritableNode(w, r, id, "edit"); !ok {
		return
	}

	var req models.UpdateNodeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	node, err := h.nodeSvc.UpdateNode(r.Context(), id, &req)
	if err != nil {
		log.Printf("Failed to update node: %v", err)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		errResp := map[string]string{"error": err.Error()}
		if encErr := json.NewEncoder(w).Encode(errResp); encErr != nil {
			log.Printf("Failed to encode error response: %v", encErr)
		}
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(node); err != nil {
		log.Printf("Failed to encode node response: %v", err)
	}
}

// CountByStatus handles GET /api/v1/nodes/status-counts
func (h *NodeHandler) CountByStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	counts, err := h.nodeSvc.CountByStatus(r.Context(), authz.Filter(requestScope(r, "node", "view")))
	if err != nil {
		log.Printf("Failed to count nodes by status: %v", err)
		http.Error(w, `{"error":"failed to count nodes"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(counts); err != nil {
		log.Printf("Failed to encode counts response: %v", err)
	}
}

// CryptoReadiness handles GET /api/v1/nodes/crypto-readiness: node counts
// by the cryptography of their latest policy port connection.
func (h *NodeHandler) CryptoReadiness(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	sum, err := h.nodeSvc.CryptoReadinessSummary(r.Context(), authz.Filter(requestScope(r, "node", "view")))
	if err != nil {
		log.Printf("Failed to summarize node connection cryptography: %v", err)
		http.Error(w, `{"error":"failed to summarize connection cryptography"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(sum); err != nil {
		log.Printf("Failed to encode crypto readiness response: %v", err)
	}
}

// FilterOptions handles GET /api/v1/nodes/filter-options
func (h *NodeHandler) FilterOptions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	opts, err := h.nodeSvc.GetNodeFilterOptions(r.Context(), authz.Filter(requestScope(r, "node", "view")))
	if err != nil {
		log.Printf("Failed to load node filter options: %v", err)
		http.Error(w, `{"error":"failed to load filter options"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(opts); err != nil {
		log.Printf("Failed to encode filter options response: %v", err)
	}
}

// Delete handles DELETE /api/v1/nodes/{id}.
// Deleting a node removes it from the database. Its mTLS certificate is no longer
// trusted at the application level — reconnection will be rejected until the agent
// re-enrolls with a new token.
func (h *NodeHandler) Delete(w http.ResponseWriter, r *http.Request) {
	id, _, _ := parseNodePath(r.URL.Path)
	if id == "" {
		http.Error(w, `{"error":"node id required"}`, http.StatusBadRequest)
		return
	}

	node, ok := h.loadWritableNode(w, r, id, "delete")
	if !ok {
		return
	}

	// Revoke the node's certificate before deleting the record so the cert
	// cannot be reused (the DB record that app-level checks rely on is gone,
	// but the cert remains cryptographically valid until its 90-day expiry).
	if h.enrollSvc != nil && node.CertSerial != nil && *node.CertSerial != "" {
		if _, err := h.enrollSvc.RevokeNode(r.Context(), id, "node deleted"); err != nil {
			log.Printf("Failed to revoke certificate for node %s before delete: %v", id, err) //nolint:gosec // id comes from URL path parameter
			http.Error(w, `{"error":"failed to revoke node certificate"}`, http.StatusInternalServerError)
			return
		}
	}

	if err := h.nodeSvc.DeleteNode(r.Context(), id); err != nil {
		log.Printf("Failed to delete node %s: %v", id, err) //nolint:gosec // id comes from URL path parameter
		http.Error(w, `{"error":"failed to delete node"}`, http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// RefreshMetadata handles POST /api/v1/nodes/{id}/refresh-metadata.
// It sends a METADATA_REQUEST event to the named agent's stream, asking it
// to collect fresh system info and report back via the Heartbeat RPC.
func (h *NodeHandler) RefreshMetadata(w http.ResponseWriter, r *http.Request, id string) {
	node, ok := h.loadWritableNode(w, r, id, "create")
	if !ok {
		return
	}

	if h.metaSender == nil {
		http.Error(w, `{"error":"metadata refresh not available"}`, http.StatusServiceUnavailable)
		return
	}

	if !h.metaSender.SendMetadataRefreshRequest(node.Name) {
		http.Error(w, `{"error":"agent not connected"}`, http.StatusServiceUnavailable)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}`))
}

// AddToGroup handles POST /api/v1/nodes/{id}/groups — adds node to a group.
func (h *NodeHandler) AddToGroup(w http.ResponseWriter, r *http.Request) {
	id, _, _ := parseNodePath(r.URL.Path)
	if id == "" {
		http.Error(w, `{"error":"node id required"}`, http.StatusBadRequest)
		return
	}
	var req struct {
		GroupID string `json:"group_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.GroupID == "" {
		http.Error(w, `{"error":"group_id is required"}`, http.StatusBadRequest)
		return
	}
	if _, ok := h.loadWritableNode(w, r, id, "create"); !ok {
		return
	}
	// The target group must be in scope too: a delegated administrator can
	// only move nodes between their own groups.
	if !requestScope(r, "node", "create").Allows(req.GroupID) {
		denyOutOfScope(w, r, "node_group", "create", req.GroupID)
		return
	}
	err := h.nodeSvc.AddNodeToGroup(r.Context(), id, req.GroupID)
	if err != nil {
		log.Printf("Failed to add node %s to group %s: %v", id, req.GroupID, err) //nolint:gosec // id comes from URL path parameter
		http.Error(w, `{"error":"failed to add node to group"}`, http.StatusInternalServerError)
		return
	}
	if h.OnMembershipChange != nil {
		h.OnMembershipChange(id)
	}
	// Return updated node
	updated, err := h.nodeSvc.GetNode(r.Context(), id)
	if err != nil || updated == nil {
		http.Error(w, `{"error":"failed to reload node"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(updated); err != nil {
		log.Printf("Failed to encode updated node response: %v", err)
	}
}

// RemoveFromGroup handles DELETE /api/v1/nodes/{id}/groups/{groupId}.
func (h *NodeHandler) RemoveFromGroup(w http.ResponseWriter, r *http.Request) {
	id, _, groupID := parseNodePath(r.URL.Path)
	if id == "" || groupID == "" {
		http.Error(w, `{"error":"node id and group id required"}`, http.StatusBadRequest)
		return
	}
	if _, ok := h.loadWritableNode(w, r, id, "delete"); !ok {
		return
	}
	if !requestScope(r, "node", "delete").Allows(groupID) {
		denyOutOfScope(w, r, "node_group", "delete", groupID)
		return
	}
	if err := h.nodeSvc.RemoveNodeFromGroup(r.Context(), id, groupID); err != nil {
		log.Printf("Failed to remove node %s from group %s: %v", id, groupID, err) //nolint:gosec // id comes from URL path parameter
		http.Error(w, `{"error":"failed to remove node from group"}`, http.StatusInternalServerError)
		return
	}
	if h.OnMembershipChange != nil {
		h.OnMembershipChange(id)
	}
	w.WriteHeader(http.StatusNoContent)
}

// ServeHTTP routes /api/v1/nodes and /api/v1/nodes/{id}[/action]
func (h *NodeHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id, action, _ := parseNodePath(r.URL.Path)

	if id == "" {
		switch r.Method {
		case http.MethodGet:
			h.List(w, r)
		default:
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		}
		return
	}

	if action == "refresh-metadata" {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		h.RefreshMetadata(w, r, id)
		return
	}

	if action == "crypto" {
		h.CryptoInventory(w, r, id)
		return
	}

	if action == "facts" {
		h.Facts(w, r, id)
		return
	}

	if action == "network" {
		h.Network(w, r, id)
		return
	}

	if action == "revoke" {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		h.RevokeNodeCertificate(w, r, id)
		return
	}

	if action == "groups" {
		switch r.Method {
		case http.MethodPost:
			h.AddToGroup(w, r)
		case http.MethodDelete:
			h.RemoveFromGroup(w, r)
		default:
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		}
		return
	}

	switch r.Method {
	case http.MethodGet:
		h.Get(w, r)
	case http.MethodPut:
		h.Update(w, r)
	case http.MethodDelete:
		h.Delete(w, r)
	default:
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
	}
}

// RevokeNodeCertificate handles POST /api/v1/nodes/{id}/revoke.
// It revokes the node's mTLS certificates, preventing it from connecting to
// the policy gRPC server until it is enrolled again.
func (h *NodeHandler) RevokeNodeCertificate(w http.ResponseWriter, r *http.Request, nodeID string) {
	// Revoking ends the access of the node like deleting it does: it
	// needs the same permission, not the one that enrolls nodes.
	node, ok := h.loadWritableNode(w, r, nodeID, "delete")
	if !ok {
		return
	}
	if node.CertSerial == nil || *node.CertSerial == "" {
		http.Error(w, `{"error":"node has no certificate to revoke"}`, http.StatusBadRequest)
		return
	}
	var req models.RevokeCertificateRequest
	if r.ContentLength > 0 {
		_ = json.NewDecoder(r.Body).Decode(&req)
	}
	reason := req.Reason
	if reason == "" {
		reason = "manually revoked"
	}
	// Revokes the current certificate and, shortly after a renewal, the one
	// it replaced. An open policy stream closes within a minute.
	if _, err := h.enrollSvc.RevokeNode(r.Context(), nodeID, reason); err != nil {
		log.Printf("Failed to revoke certificate for node %s: %v", nodeID, err) //nolint:gosec // nodeID comes from authenticated request
		http.Error(w, `{"error":"failed to revoke certificate"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]string{"status": "revoked"}); err != nil {
		log.Printf("Failed to encode revoke response: %v", err)
	}
}

// parseNodePath parses a node API URL path, returning the node ID,
// optional action sub-path, and optional sub-action. Examples:
//
//	/api/v1/nodes/abc123                       → ("abc123", "", "")
//	/api/v1/nodes/abc123/refresh-metadata      → ("abc123", "refresh-metadata", "")
//	/api/v1/nodes/abc123/groups                → ("abc123", "groups", "")
//	/api/v1/nodes/abc123/groups/{groupId}      → ("abc123", "groups", groupId)
func parseNodePath(path string) (id, action, subAction string) {
	const prefix = "/api/v1/nodes/"
	if !strings.HasPrefix(path, prefix) {
		return "", "", ""
	}
	rest := strings.TrimPrefix(path, prefix)
	rest = strings.TrimSuffix(rest, "/")
	if rest == "status-counts" || rest == "crypto-readiness" {
		return "", "", ""
	}
	parts := strings.SplitN(rest, "/", 3)
	id = parts[0]
	if len(parts) >= 2 {
		action = parts[1]
	}
	if len(parts) >= 3 {
		subAction = parts[2]
	}
	return id, action, subAction
}

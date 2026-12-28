// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package api

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"

	"github.com/VuteTech/Bor/server/internal/authz"
	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/internal/services"
)

// PolicyHandler handles policy endpoints
type PolicyHandler struct {
	policySvc *services.PolicyService
	// bindings resolves which node groups a policy is bound to, for
	// node-group-scoped callers. Without it, scoped callers see no policies.
	bindings policyGroupSource
	// az and auditSvc back the systemd:exec check: a Systemd policy that
	// deploys tasks or raw Exec* directives runs commands as root on every
	// node of its groups, so saving or releasing one needs that permission
	// on top of policy:create / policy:edit, and is audited. The route-level
	// gate cannot see the content, so the handler checks it.
	az       authz.Authorizer
	auditSvc *services.AuditService
	// OnPolicyChange is called after a mutation that may affect agents:
	// Update, SetState, Deprecate. It receives the policy ID so the
	// caller can scope notifications to the affected node groups.
	// Not called for Create (draft) or Delete (blocked when enabled bindings exist).
	OnPolicyChange func(policyID string)
}

// NewPolicyHandler creates a new PolicyHandler
func NewPolicyHandler(policySvc *services.PolicyService) *PolicyHandler {
	return &PolicyHandler{policySvc: policySvc}
}

// WithBindings attaches the policy-to-node-group lookup that delegated
// (node-group-scoped) administration needs.
func (h *PolicyHandler) WithBindings(bindings policyGroupSource) *PolicyHandler {
	h.bindings = bindings
	return h
}

// WithExecGate attaches the authorizer and audit service behind the
// systemd:exec check. Without an authorizer every command-running policy
// is refused (fail closed).
func (h *PolicyHandler) WithExecGate(az authz.Authorizer, auditSvc *services.AuditService) *PolicyHandler {
	h.az = az
	h.auditSvc = auditSvc
	return h
}

// systemdExecRequired reports whether a policy of the given type and
// content runs commands on nodes and therefore needs systemd:exec.
func systemdExecRequired(policyType, content string) bool {
	return policyType == "Systemd" && services.SystemdContentRunsCommands(content)
}

// macAuthorRequired reports whether an SELinux or AppArmor policy carries
// administrator-authored policy text (custom modules or profiles, local
// overrides, file contexts, login mappings, permissive domains) and
// therefore needs mac:author.
func macAuthorRequired(policyType, content string) bool {
	return services.MacContentHasCustom(policyType, content)
}

// MayUse reports whether the caller may see policy id and, when writeAction
// is set, change it with policy:writeAction. It answers the refusal itself.
// Other handlers that serve something of one policy use it.
func (h *PolicyHandler) MayUse(w http.ResponseWriter, r *http.Request, id, writeAction string) bool {
	_, ok := h.loadPolicy(w, r, id, writeAction)
	return ok
}

// groupsOf returns the node groups policyID is bound to. A policy that does
// not exist yet has none. When they cannot be resolved the answer is a
// group nobody holds anything for, so that the check fails closed.
func (h *PolicyHandler) groupsOf(r *http.Request, policyID string) []string {
	if policyID == "" || h.bindings == nil {
		return nil
	}
	groupIDs, err := h.bindings.GetGroupIDsForPolicy(r.Context(), policyID)
	if err != nil {
		log.Printf("Failed to resolve groups of policy %s: %v", policyID, err) //nolint:gosec // the ID comes from the URL path
		return []string{"unresolved"}
	}
	return groupIDs
}

// allowMacAuthor answers whether the caller may create, save, release or
// import a policy that carries custom SELinux or AppArmor policy text. On
// refusal it writes the 403 response and records an access_denied audit
// event, and returns false.
func (h *PolicyHandler) allowMacAuthor(w http.ResponseWriter, r *http.Request, policyID, verb string) bool {
	claims := GetUserFromContext(r.Context())
	allowed := false
	if claims != nil && h.az != nil {
		ok, err := h.az.HasPermission(r.Context(), claims.UserID, "mac", "author")
		if err != nil {
			log.Printf("Failed to check mac:author for %s: %v", claims.Username, err)
		}
		// Held for the node groups the policy reaches, not for any group.
		allowed = ok && err == nil && capabilityCovers(r, "mac", "author", h.groupsOf(r, policyID))
	}
	if allowed {
		return true
	}
	reason := "this policy carries custom SELinux or AppArmor policy text; the mac:author permission is required to " + verb + " it"
	auditDenial(r, "mac", "author", policyID, reason)
	writeJSONError(w, http.StatusForbidden, reason)
	return false
}

// allowSystemdExec answers whether the caller may create, save, release or
// import a command-running Systemd policy. On refusal it writes the 403
// response and records an access_denied audit event, and returns false.
func (h *PolicyHandler) allowSystemdExec(w http.ResponseWriter, r *http.Request, policyID, verb string) bool {
	claims := GetUserFromContext(r.Context())
	allowed := false
	if claims != nil && h.az != nil {
		ok, err := h.az.HasPermission(r.Context(), claims.UserID, "systemd", "exec")
		if err != nil {
			log.Printf("Failed to check systemd:exec for %s: %v", claims.Username, err)
		}
		// Held for the node groups the policy reaches, not for any group.
		allowed = ok && err == nil && capabilityCovers(r, "systemd", "exec", h.groupsOf(r, policyID))
	}
	if allowed {
		return true
	}
	reason := "this policy runs commands on nodes; the systemd:exec permission is required to " + verb + " it"
	auditDenial(r, "systemd", "exec", policyID, reason)
	writeJSONError(w, http.StatusForbidden, reason)
	return false
}

// auditSystemdExec records that a command-running Systemd policy was
// created, saved, released or imported, with the task names, the SHA-256
// of every script and the raw Exec* directives.
func (h *PolicyHandler) auditSystemdExec(r *http.Request, policyID, verb, content string) {
	if h.auditSvc == nil {
		return
	}
	username := ""
	if claims := GetUserFromContext(r.Context()); claims != nil {
		username = claims.Username
	}
	details, _ := json.Marshal(map[string]json.RawMessage{
		"verb":     json.RawMessage(`"` + verb + `"`),
		"commands": json.RawMessage(services.SystemdCommandSummary(content)),
	})
	h.auditSvc.LogEvent(r.Context(), &models.AuditLog{
		Username:     username,
		Action:       "policy.systemd_exec",
		ResourceType: "policy",
		ResourceID:   policyID,
		Details:      string(details),
		IPAddress:    auditSrcIP(r),
	})
}

// auditUpdatesHolds records that a Software updates policy holding
// packages back was created, saved, released or imported, with the
// patterns: a hold keeps a vulnerable package on every node of a group.
func (h *PolicyHandler) auditUpdatesHolds(r *http.Request, policyID, verb, policyType, content string) {
	if h.auditSvc == nil || !services.UpdatesContentHasHolds(policyType, content) {
		return
	}
	username := ""
	if claims := GetUserFromContext(r.Context()); claims != nil {
		username = claims.Username
	}
	details, _ := json.Marshal(map[string]json.RawMessage{
		"verb":  json.RawMessage(`"` + verb + `"`),
		"holds": json.RawMessage(services.UpdatesHoldSummary(content)),
	})
	h.auditSvc.LogEvent(r.Context(), &models.AuditLog{
		Username:     username,
		Action:       "policy.updates_hold",
		ResourceType: "policy",
		ResourceID:   policyID,
		Details:      string(details),
		IPAddress:    auditSrcIP(r),
	})
}

// auditMacCustom records that an SELinux or AppArmor policy carrying
// administrator-authored policy text (custom modules or profiles, local
// overrides, file contexts, login mappings, permissive domains) was
// created, saved, released or imported, with a SHA-256 of every text.
func (h *PolicyHandler) auditMacCustom(r *http.Request, policyID, verb, policyType, content string) {
	if h.auditSvc == nil || !services.MacContentHasCustom(policyType, content) {
		return
	}
	username := ""
	if claims := GetUserFromContext(r.Context()); claims != nil {
		username = claims.Username
	}
	details, _ := json.Marshal(map[string]json.RawMessage{
		"verb":    json.RawMessage(`"` + verb + `"`),
		"type":    json.RawMessage(`"` + policyType + `"`),
		"content": json.RawMessage(services.MacCustomSummary(policyType, content)),
	})
	h.auditSvc.LogEvent(r.Context(), &models.AuditLog{
		Username:     username,
		Action:       "policy.mac_custom",
		ResourceType: "policy",
		ResourceID:   policyID,
		Details:      string(details),
		IPAddress:    auditSrcIP(r),
	})
}

// scopePolicies filters a policy list down to what the caller may view.
func (h *PolicyHandler) scopePolicies(r *http.Request, policies []*models.Policy) ([]*models.Policy, error) {
	scope := requestScope(r, "policy", "view")
	if scope.IsGlobal() {
		return policies, nil
	}
	idx, err := loadPolicyGroupIndex(r.Context(), h.bindings)
	if err != nil {
		return nil, err
	}
	return filterVisiblePolicies(policies, idx, scope, callerID(r.Context())), nil
}

// loadPolicy fetches a policy the caller may view and, when writeAction is
// set, also change with policy:writeAction. It answers 404 (missing or not
// visible, indistinguishably) or 403 (visible but outside the write scope)
// itself.
func (h *PolicyHandler) loadPolicy(w http.ResponseWriter, r *http.Request, id, writeAction string) (*models.Policy, bool) {
	policy, err := h.policySvc.GetPolicy(r.Context(), id)
	if err != nil || policy == nil {
		http.Error(w, `{"error":"policy not found"}`, http.StatusNotFound)
		return nil, false
	}

	viewScope := requestScope(r, "policy", "view")
	writeScope := authz.GlobalScope()
	if writeAction != "" {
		writeScope = requestScope(r, "policy", writeAction)
	}
	if viewScope.IsGlobal() && writeScope.IsGlobal() {
		return policy, true
	}

	var groupIDs []string
	if h.bindings != nil {
		groupIDs, err = h.bindings.GetGroupIDsForPolicy(r.Context(), id)
		if err != nil {
			log.Printf("Failed to resolve groups of policy %s: %v", id, err) //nolint:gosec // id comes from URL path parameter
			http.Error(w, `{"error":"failed to check policy scope"}`, http.StatusInternalServerError)
			return nil, false
		}
	} else if !viewScope.IsGlobal() {
		http.Error(w, `{"error":"policy not found"}`, http.StatusNotFound)
		return nil, false
	}

	uid := callerID(r.Context())
	if !viewScope.IsGlobal() && !canViewPolicy(viewScope, policy, groupIDs, uid) {
		http.Error(w, `{"error":"policy not found"}`, http.StatusNotFound)
		return nil, false
	}
	if writeAction != "" && !canWritePolicy(writeScope, policy, groupIDs, uid) {
		denyOutOfScope(w, r, "policy", writeAction, id)
		return nil, false
	}
	return policy, true
}

// List handles GET /api/v1/policies
func (h *PolicyHandler) List(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	policies, err := h.policySvc.ListEnabledPolicies(r.Context())
	if err == nil {
		policies, err = h.scopePolicies(r, policies)
	}
	if err != nil {
		log.Printf("Failed to list policies: %v", err)
		http.Error(w, `{"error":"failed to list policies"}`, http.StatusInternalServerError)
		return
	}

	if policies == nil {
		policies = []*models.Policy{}
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(policies); err != nil {
		log.Printf("Failed to encode policies response: %v", err)
	}
}

// ListAll handles GET /api/v1/policies/all
func (h *PolicyHandler) ListAll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	policies, err := h.policySvc.ListAllPolicies(r.Context())
	if err == nil {
		policies, err = h.scopePolicies(r, policies)
	}
	if err != nil {
		log.Printf("Failed to list all policies: %v", err)
		http.Error(w, `{"error":"failed to list policies"}`, http.StatusInternalServerError)
		return
	}

	if policies == nil {
		policies = []*models.Policy{}
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(policies); err != nil {
		log.Printf("Failed to encode policies response: %v", err)
	}
}

// Create handles POST /api/v1/policies/all
func (h *PolicyHandler) Create(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	// A secret entered in the policy is created for the node groups the
	// author may create policies for.
	r = withSecretAccess(r, "create")

	var req models.CreatePolicyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	claims := GetUserFromContext(r.Context())
	createdBy := ""
	if claims != nil {
		createdBy = claims.Username
		// The creator owns the draft: a node-group-scoped author keeps access
		// to it until it is bound to one of their groups.
		req.CreatedByUserID = claims.UserID
	}
	runsCommands := systemdExecRequired(req.Type, req.Content)
	if runsCommands && !h.allowSystemdExec(w, r, "", "create") {
		return
	}
	if macAuthorRequired(req.Type, req.Content) && !h.allowMacAuthor(w, r, "", "create") {
		return
	}

	policy, err := h.policySvc.CreatePolicy(r.Context(), &req, createdBy)
	if err != nil {
		log.Printf("Failed to create policy: %v", err)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		errResp := map[string]string{"error": err.Error()}
		if encErr := json.NewEncoder(w).Encode(errResp); encErr != nil {
			log.Printf("Failed to encode error response: %v", encErr)
		}
		return
	}

	if runsCommands {
		h.auditSystemdExec(r, policy.ID, "create", req.Content)
	}
	h.auditMacCustom(r, policy.ID, "create", req.Type, req.Content)
	h.auditUpdatesHolds(r, policy.ID, "create", req.Type, req.Content)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	if err := json.NewEncoder(w).Encode(policy); err != nil {
		log.Printf("Failed to encode policy response: %v", err)
	}

	// New policies start as DRAFT — no agents need to know yet.
}

// Get handles GET /api/v1/policies/{id}
func (h *PolicyHandler) Get(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	id := extractPolicyIDFromPath(r.URL.Path)
	if id == "" {
		http.Error(w, `{"error":"policy id required"}`, http.StatusBadRequest)
		return
	}

	policy, ok := h.loadPolicy(w, r, id, "")
	if !ok {
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(policy); err != nil {
		log.Printf("Failed to encode policy response: %v", err)
	}
}

// Update handles PUT /api/v1/policies/{id}
func (h *PolicyHandler) Update(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	id := extractPolicyIDFromPath(r.URL.Path)
	if id == "" {
		http.Error(w, `{"error":"policy id required"}`, http.StatusBadRequest)
		return
	}

	existing, ok := h.loadPolicy(w, r, id, "edit")
	if !ok {
		return
	}

	r = withSecretAccess(r, "edit")

	var req models.UpdatePolicyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	// The saved content decides whether the policy runs commands.
	nextType, nextContent := existing.Type, existing.Content
	if req.Type != nil {
		nextType = *req.Type
	}
	if req.Content != nil {
		nextContent = *req.Content
	}
	runsCommands := (req.Type != nil || req.Content != nil) && systemdExecRequired(nextType, nextContent)
	if runsCommands && !h.allowSystemdExec(w, r, id, "save") {
		return
	}
	if (req.Type != nil || req.Content != nil) && macAuthorRequired(nextType, nextContent) && !h.allowMacAuthor(w, r, id, "save") {
		return
	}

	policy, err := h.policySvc.UpdatePolicy(r.Context(), id, &req)
	if err != nil {
		log.Printf("Failed to update policy: %v", err)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		errResp := map[string]string{"error": err.Error()}
		if encErr := json.NewEncoder(w).Encode(errResp); encErr != nil {
			log.Printf("Failed to encode error response: %v", encErr)
		}
		return
	}

	if runsCommands {
		h.auditSystemdExec(r, policy.ID, "save", nextContent)
	}
	if req.Type != nil || req.Content != nil {
		h.auditMacCustom(r, policy.ID, "save", nextType, nextContent)
		h.auditUpdatesHolds(r, policy.ID, "save", nextType, nextContent)
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(policy); err != nil {
		log.Printf("Failed to encode policy response: %v", err)
	}

	if h.OnPolicyChange != nil {
		h.OnPolicyChange(policy.ID)
	}
}

// ServeHTTP routes /api/v1/policies/all and /api/v1/policies/all/{id}
func (h *PolicyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id, subpath := extractPolicyIDAndSubpath(r.URL.Path)

	if id == "" {
		switch r.Method {
		case http.MethodGet:
			h.ListAll(w, r)
		case http.MethodPost:
			h.Create(w, r)
		default:
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		}
		return
	}

	// Handle sub-paths like /api/v1/policies/all/{id}/state
	if subpath == "state" {
		h.SetState(w, r, id)
		return
	}
	if subpath == "deprecate" {
		h.Deprecate(w, r, id)
		return
	}
	if subpath == "revision" || subpath == "revision/publish" {
		h.Revision(w, r, id, subpath)
		return
	}

	switch r.Method {
	case http.MethodGet:
		h.Get(w, r)
	case http.MethodPut:
		h.Update(w, r)
	case http.MethodDelete:
		h.Delete(w, r, id)
	default:
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
	}
}

// SetState handles PUT /api/v1/policies/all/{id}/state
func (h *PolicyHandler) SetState(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPut {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	existing, ok := h.loadPolicy(w, r, id, "edit")
	if !ok {
		return
	}

	var req models.SetPolicyStateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	// A draft can be released by someone other than its author, so the
	// release of a command-running policy needs systemd:exec too.
	releasingCommands := req.State == string(models.PolicyStateReleased) && systemdExecRequired(existing.Type, existing.Content)
	if releasingCommands && !h.allowSystemdExec(w, r, id, "release") {
		return
	}
	if req.State == string(models.PolicyStateReleased) && macAuthorRequired(existing.Type, existing.Content) && !h.allowMacAuthor(w, r, id, "release") {
		return
	}

	policy, err := h.policySvc.SetPolicyState(r.Context(), id, req.State)
	if err != nil {
		log.Printf("Failed to set policy state: %v", err)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		errResp := map[string]string{"error": err.Error()}
		if encErr := json.NewEncoder(w).Encode(errResp); encErr != nil {
			log.Printf("Failed to encode error response: %v", encErr)
		}
		return
	}

	if releasingCommands {
		h.auditSystemdExec(r, policy.ID, "release", existing.Content)
	}
	if req.State == string(models.PolicyStateReleased) {
		h.auditMacCustom(r, policy.ID, "release", existing.Type, existing.Content)
		h.auditUpdatesHolds(r, policy.ID, "release", existing.Type, existing.Content)
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(policy); err != nil {
		log.Printf("Failed to encode policy response: %v", err)
	}

	if h.OnPolicyChange != nil {
		h.OnPolicyChange(policy.ID)
	}
}

// Deprecate handles POST /api/v1/policies/all/{id}/deprecate
func (h *PolicyHandler) Deprecate(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	if _, ok := h.loadPolicy(w, r, id, "edit"); !ok {
		return
	}

	var req models.DeprecatePolicyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	policy, err := h.policySvc.DeprecatePolicy(r.Context(), id, &req)
	if err != nil {
		log.Printf("Failed to deprecate policy: %v", err)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		errResp := map[string]string{"error": err.Error()}
		if encErr := json.NewEncoder(w).Encode(errResp); encErr != nil {
			log.Printf("Failed to encode error response: %v", encErr)
		}
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(policy); err != nil {
		log.Printf("Failed to encode policy response: %v", err)
	}

	if h.OnPolicyChange != nil {
		h.OnPolicyChange(policy.ID)
	}
}

// Delete handles DELETE /api/v1/policies/all/{id}
func (h *PolicyHandler) Delete(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodDelete {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	if _, ok := h.loadPolicy(w, r, id, "delete"); !ok {
		return
	}

	err := h.policySvc.DeletePolicy(r.Context(), id)
	if err != nil {
		log.Printf("Failed to delete policy: %v", err)
		w.Header().Set("Content-Type", "application/json")
		status := http.StatusBadRequest
		errMsg := err.Error()
		if strings.Contains(errMsg, "not found") {
			status = http.StatusNotFound
		} else if strings.Contains(errMsg, "enabled binding") {
			status = http.StatusConflict
		}
		w.WriteHeader(status)
		errResp := map[string]string{"error": errMsg}
		if encErr := json.NewEncoder(w).Encode(errResp); encErr != nil {
			log.Printf("Failed to encode error response: %v", encErr)
		}
		return
	}

	w.WriteHeader(http.StatusNoContent)
	// Deletion is blocked when enabled bindings exist, so no active agents
	// hold this policy and no notification is needed.
}

// extractPolicyIDAndSubpath extracts a policy ID and optional sub-path from URL
func extractPolicyIDAndSubpath(path string) (id, subpath string) {
	const prefix = "/api/v1/policies/all/"
	if !strings.HasPrefix(path, prefix) {
		return "", ""
	}
	rest := strings.TrimPrefix(path, prefix)
	rest = strings.TrimSuffix(rest, "/")
	if rest == "" {
		return "", ""
	}

	parts := strings.SplitN(rest, "/", 2)
	id = parts[0]
	if len(parts) > 1 {
		subpath = parts[1]
	}
	return id, subpath
}

// extractPolicyIDFromPath extracts a policy ID from URL path like /api/v1/policies/all/{id}
func extractPolicyIDFromPath(path string) string {
	id, _ := extractPolicyIDAndSubpath(path)
	return id
}

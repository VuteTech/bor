// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package api

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"

	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/internal/services"
)

// RoleHandler handles role management endpoints
type RoleHandler struct {
	roleRepo    *database.RoleRepository
	permRepo    *database.PermissionRepository
	bindingRepo *database.UserRoleBindingRepository
}

// NewRoleHandler creates a new RoleHandler
func NewRoleHandler(roleRepo *database.RoleRepository, permRepo *database.PermissionRepository, bindingRepo *database.UserRoleBindingRepository) *RoleHandler {
	return &RoleHandler{roleRepo: roleRepo, permRepo: permRepo, bindingRepo: bindingRepo}
}

// ServeHTTP routes role requests
func (h *RoleHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Check if this is a permissions sub-resource request: /api/v1/roles/{id}/permissions
	path := r.URL.Path
	if idx := strings.Index(path, "/permissions"); idx > 0 {
		roleID := extractRoleID(path)
		if roleID == "" {
			http.Error(w, `{"error":"role id required"}`, http.StatusBadRequest)
			return
		}
		switch r.Method {
		case http.MethodGet:
			h.GetRolePermissions(w, r, roleID)
		case http.MethodPut:
			h.SetRolePermissions(w, r, roleID)
		default:
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		}
		return
	}

	id := extractIDFromPath(r.URL.Path, "/api/v1/roles/")

	if id == "" {
		switch r.Method {
		case http.MethodGet:
			h.List(w, r)
		case http.MethodPost:
			h.Create(w, r)
		default:
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		}
		return
	}

	switch r.Method {
	case http.MethodGet:
		h.Get(w, r, id)
	case http.MethodPut:
		h.Update(w, r, id)
	case http.MethodDelete:
		h.Delete(w, r, id)
	default:
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
	}
}

// extractRoleID extracts the role ID from paths like /api/v1/roles/{id}/permissions
func extractRoleID(path string) string {
	const prefix = "/api/v1/roles/"
	if !strings.HasPrefix(path, prefix) {
		return ""
	}
	rest := strings.TrimPrefix(path, prefix)
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) == 0 || parts[0] == "" {
		return ""
	}
	return parts[0]
}

// List handles GET /api/v1/roles
func (h *RoleHandler) List(w http.ResponseWriter, r *http.Request) {
	roles, err := h.roleRepo.List(r.Context())
	if err != nil {
		log.Printf("Failed to list roles: %v", err)
		http.Error(w, `{"error":"failed to list roles"}`, http.StatusInternalServerError)
		return
	}

	// Build response with permission counts
	type roleWithCount struct {
		models.Role
		PermissionCount int `json:"permission_count"`
	}

	result := make([]roleWithCount, 0, len(roles))
	for _, role := range roles {
		perms, err := h.roleRepo.GetPermissionsByRoleID(r.Context(), role.ID)
		if err != nil {
			log.Printf("Failed to get permissions for role %s: %v", role.ID, err)
			result = append(result, roleWithCount{Role: *role, PermissionCount: 0})
			continue
		}
		result = append(result, roleWithCount{Role: *role, PermissionCount: len(perms)})
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(result); err != nil {
		log.Printf("Failed to encode roles response: %v", err)
	}
}

// Get handles GET /api/v1/roles/{id}
func (h *RoleHandler) Get(w http.ResponseWriter, r *http.Request, id string) {
	role, err := h.roleRepo.GetByID(r.Context(), id)
	if err != nil || role == nil {
		http.Error(w, `{"error":"role not found"}`, http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(role); err != nil {
		log.Printf("Failed to encode role response: %v", err)
	}
}

// Create handles POST /api/v1/roles
func (h *RoleHandler) Create(w http.ResponseWriter, r *http.Request) {
	var req models.CreateRoleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	if req.Name == "" {
		http.Error(w, `{"error":"name is required"}`, http.StatusBadRequest)
		return
	}

	role := &models.Role{
		Name:        req.Name,
		Description: req.Description,
	}

	if err := h.roleRepo.Create(r.Context(), role); err != nil {
		log.Printf("Failed to create role: %v", err)
		http.Error(w, `{"error":"failed to create role"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	if err := json.NewEncoder(w).Encode(role); err != nil {
		log.Printf("Failed to encode role response: %v", err)
	}
}

// refuseManagedRole answers 409 and returns true for a role that another
// server keeps up to date.
func refuseManagedRole(w http.ResponseWriter, r *http.Request, role *models.Role) bool {
	if role.ManagedBy == "" {
		return false
	}
	writeJSONError(w, http.StatusConflict, services.ErrManaged.Error())
	auditDenial(r, "role", "change", role.ID, "the role is managed centrally")
	return true
}

// Update handles PUT /api/v1/roles/{id}
func (h *RoleHandler) Update(w http.ResponseWriter, r *http.Request, id string) {
	role, err := h.roleRepo.GetByID(r.Context(), id)
	if err != nil || role == nil {
		http.Error(w, `{"error":"role not found"}`, http.StatusNotFound)
		return
	}

	if models.IsBuiltInRole(role.Name) {
		http.Error(w, `{"error":"built-in roles cannot be modified"}`, http.StatusForbidden)
		return
	}
	if refuseManagedRole(w, r, role) {
		return
	}

	var req models.UpdateRoleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	if err := h.roleRepo.Update(r.Context(), id, &req); err != nil {
		log.Printf("Failed to update role: %v", err)
		http.Error(w, `{"error":"failed to update role"}`, http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// Delete handles DELETE /api/v1/roles/{id}
func (h *RoleHandler) Delete(w http.ResponseWriter, r *http.Request, id string) {
	role, err := h.roleRepo.GetByID(r.Context(), id)
	if err != nil || role == nil {
		http.Error(w, `{"error":"role not found"}`, http.StatusNotFound)
		return
	}
	if models.IsBuiltInRole(role.Name) {
		http.Error(w, `{"error":"built-in roles cannot be deleted"}`, http.StatusForbidden)
		return
	}
	if refuseManagedRole(w, r, role) {
		return
	}

	if err := h.roleRepo.Delete(r.Context(), id); err != nil {
		log.Printf("Failed to delete role: %v", err)
		http.Error(w, `{"error":"failed to delete role"}`, http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// GetRolePermissions handles GET /api/v1/roles/{id}/permissions
func (h *RoleHandler) GetRolePermissions(w http.ResponseWriter, r *http.Request, roleID string) {
	perms, err := h.roleRepo.GetPermissionsByRoleID(r.Context(), roleID)
	if err != nil {
		log.Printf("Failed to get role permissions: %v", err)
		http.Error(w, `{"error":"failed to get role permissions"}`, http.StatusInternalServerError)
		return
	}

	if perms == nil {
		perms = []*models.Permission{}
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(perms); err != nil {
		log.Printf("Failed to encode permissions response: %v", err)
	}
}

// SetRolePermissions handles PUT /api/v1/roles/{id}/permissions
func (h *RoleHandler) SetRolePermissions(w http.ResponseWriter, r *http.Request, roleID string) {
	role, err := h.roleRepo.GetByID(r.Context(), roleID)
	if err != nil || role == nil {
		http.Error(w, `{"error":"role not found"}`, http.StatusNotFound)
		return
	}
	if models.IsBuiltInRole(role.Name) {
		http.Error(w, `{"error":"permissions of built-in roles cannot be changed"}`, http.StatusForbidden)
		return
	}
	if refuseManagedRole(w, r, role) {
		return
	}

	var req models.SetRolePermissionsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	// Privilege-escalation guard: the caller may only grant permissions they
	// themselves hold.
	if err := h.ensureCallerHoldsPermissions(r, req.PermissionIDs); err != nil {
		http.Error(w, `{"error":"`+err.Error()+`"}`, http.StatusForbidden)
		return
	}

	if err := h.roleRepo.SetPermissions(r.Context(), roleID, req.PermissionIDs); err != nil {
		log.Printf("Failed to set role permissions: %v", err)
		http.Error(w, `{"error":"failed to set role permissions"}`, http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// ensureCallerHoldsPermissions verifies that every permission ID the caller is
// about to assign maps to a permission the caller already holds globally. A
// role can be bound at any scope, including globally, so a permission held
// only for some node groups is not enough to put it into a role. This
// prevents a role administrator from escalating by granting permissions
// beyond their own.
func (h *RoleHandler) ensureCallerHoldsPermissions(r *http.Request, permissionIDs []string) error {
	ctx := r.Context()
	if GetUserFromContext(ctx) == nil {
		return fmt.Errorf("unauthorized")
	}
	grants := requestGrants(r)
	// Map requested permission IDs to their canonical resource:action key.
	allPerms, err := h.permRepo.List(ctx)
	if err != nil {
		log.Printf("ensureCallerHoldsPermissions: list permissions: %v", err)
		return fmt.Errorf("failed to verify caller permissions")
	}
	byID := make(map[string]*models.Permission, len(allPerms))
	for _, p := range allPerms {
		byID[p.ID] = p
	}
	for _, id := range permissionIDs {
		p, ok := byID[id]
		if !ok {
			return fmt.Errorf("unknown permission")
		}
		if !grants.Scope(p.Resource, p.Action).IsGlobal() {
			return fmt.Errorf("cannot grant a permission you do not hold globally")
		}
	}
	return nil
}

// ListAllPermissions handles GET /api/v1/permissions
func (h *RoleHandler) ListAllPermissions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	perms, err := h.permRepo.List(r.Context())
	if err != nil {
		log.Printf("Failed to list permissions: %v", err)
		http.Error(w, `{"error":"failed to list permissions"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(perms); err != nil {
		log.Printf("Failed to encode permissions response: %v", err)
	}
}

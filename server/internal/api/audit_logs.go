// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package api implements the REST API handlers for the Bor server.
package api

import (
	"encoding/json"
	"log"
	"net/http"
	"strconv"

	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/internal/services"
)

// AuditLogHandler handles audit log API endpoints
type AuditLogHandler struct {
	auditSvc *services.AuditService
}

// NewAuditLogHandler creates a new AuditLogHandler
func NewAuditLogHandler(auditSvc *services.AuditService) *AuditLogHandler {
	return &AuditLogHandler{auditSvc: auditSvc}
}

// List handles GET /api/v1/audit-logs
func (h *AuditLogHandler) List(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	req := &models.AuditLogListRequest{
		Page:          1,
		PerPage:       25,
		ResourceTypes: r.URL.Query()["resource_type"],
		Actions:       r.URL.Query()["action"],
		Username:      r.URL.Query().Get("username"),
	}

	if p := r.URL.Query().Get("page"); p != "" {
		if v, err := strconv.Atoi(p); err == nil && v > 0 {
			req.Page = v
		}
	}
	if pp := r.URL.Query().Get("per_page"); pp != "" {
		if v, err := strconv.Atoi(pp); err == nil && v > 0 {
			req.PerPage = v
		}
	}
	req.SortField = r.URL.Query().Get("sort_field")
	req.SortOrder = r.URL.Query().Get("sort_order")

	resp, err := h.auditSvc.List(r.Context(), req)
	if err != nil {
		log.Printf("Failed to list audit logs: %v", err)
		http.Error(w, `{"error":"failed to list audit logs"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		log.Printf("Failed to encode audit logs response: %v", err)
	}
}

// FilterValues handles GET /api/v1/audit-logs/filter-values: the actions
// and resource types that occur in the log.
func (h *AuditLogHandler) FilterValues(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	actions, resourceTypes, err := h.auditSvc.FilterValues(r.Context())
	if err != nil {
		log.Printf("Failed to list audit log filter values: %v", err)
		http.Error(w, `{"error":"failed to list filter values"}`, http.StatusInternalServerError)
		return
	}
	if actions == nil {
		actions = []string{}
	}
	if resourceTypes == nil {
		resourceTypes = []string{}
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string][]string{"actions": actions, "resource_types": resourceTypes}); err != nil {
		log.Printf("Failed to encode audit log filter values: %v", err)
	}
}

// Export handles GET /api/v1/audit-logs/export?format=csv|json
func (h *AuditLogHandler) Export(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	format := r.URL.Query().Get("format")
	if format == "" {
		format = "csv"
	}

	req := &models.AuditLogListRequest{
		ResourceTypes: r.URL.Query()["resource_type"],
		Actions:       r.URL.Query()["action"],
		Username:      r.URL.Query().Get("username"),
		SortField:     r.URL.Query().Get("sort_field"),
		SortOrder:     r.URL.Query().Get("sort_order"),
	}

	switch format {
	case "csv":
		w.Header().Set("Content-Type", "text/csv")
		w.Header().Set("Content-Disposition", "attachment; filename=audit_logs.csv")
		if err := h.auditSvc.ExportCSV(r.Context(), req, w); err != nil {
			log.Printf("Failed to export audit logs as CSV: %v", err)
			// Headers already sent, can't change status code
		}
	case "json":
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", "attachment; filename=audit_logs.json")
		if err := h.auditSvc.ExportJSON(r.Context(), req, w); err != nil {
			log.Printf("Failed to export audit logs as JSON: %v", err)
		}
	default:
		http.Error(w, `{"error":"invalid format, use csv or json"}`, http.StatusBadRequest)
	}
}

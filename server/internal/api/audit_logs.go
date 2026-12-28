// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package api implements the REST API handlers for the Bor server.
package api

import (
	"dev.vute.tech/Bor/platform/httpapi"

	"github.com/VuteTech/Bor/server/internal/services"
)

// AuditLogHandler is the handler of the same name of the shared platform.
type AuditLogHandler = httpapi.AuditLogHandler

// NewAuditLogHandler creates the handler of the audit log.
func NewAuditLogHandler(auditSvc *services.AuditService) *AuditLogHandler {
	return httpapi.NewAuditLogHandler(auditSvc.Service)
}

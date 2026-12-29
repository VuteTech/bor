// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"context"

	platformaudit "dev.vute.tech/Bor/platform/audit"
	"dev.vute.tech/Bor/platform/auditlog"
	auditevent "github.com/VuteTech/Bor/server/internal/audit"
	"github.com/VuteTech/Bor/server/internal/database"
	auditpb "github.com/VuteTech/Bor/server/pkg/grpc/audit"
)

// AuditService is the audit log of the shared platform, which also takes
// the events of the agents and of the policy code in their own form.
type AuditService struct {
	*auditlog.Service
	sinks []platformaudit.Sink
}

// NewAuditService creates a new AuditService
func NewAuditService(repo *database.AuditLogRepository) *AuditService {
	return &AuditService{Service: auditlog.New(repo)}
}

// AddSink registers an additional Sink that receives every emitted event.
func (s *AuditService) AddSink(sink platformaudit.Sink) {
	s.sinks = append(s.sinks, sink)
	s.Service.AddSink(sink)
}

// Emit fans an AuditEvent out to all registered sinks.
func (s *AuditService) Emit(ctx context.Context, event *auditpb.AuditEvent) {
	converted := auditevent.Event(event)
	for _, sink := range s.sinks {
		sink.Emit(ctx, converted)
	}
}

// EmitEvent gives an event of the shared REST API to all registered sinks.
func (s *AuditService) EmitEvent(ctx context.Context, event *platformaudit.Event) {
	if s == nil {
		return
	}
	s.Service.EmitEvent(ctx, event)
}

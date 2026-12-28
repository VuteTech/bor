// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"time"

	platformaudit "dev.vute.tech/Bor/platform/audit"
	auditevent "github.com/VuteTech/Bor/server/internal/audit"
	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/models"
	auditpb "github.com/VuteTech/Bor/server/pkg/grpc/audit"
)

// AuditService provides audit logging functionality
type AuditService struct {
	repo  *database.AuditLogRepository
	sinks []platformaudit.Sink
}

// NewAuditService creates a new AuditService
func NewAuditService(repo *database.AuditLogRepository) *AuditService {
	return &AuditService{repo: repo}
}

// AddSink registers an additional Sink that receives every emitted event.
func (s *AuditService) AddSink(sink platformaudit.Sink) {
	s.sinks = append(s.sinks, sink)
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
	if event.OccurredAt.IsZero() {
		event.OccurredAt = time.Now()
	}
	for _, sink := range s.sinks {
		sink.Emit(ctx, event)
	}
}

// LogEvent records an audit log entry (legacy path — use Emit for new code).
func (s *AuditService) LogEvent(ctx context.Context, entry *models.AuditLog) {
	if err := s.repo.Create(ctx, entry); err != nil {
		log.Printf("Failed to write audit log: %v", err)
	}
}

// List retrieves audit logs with pagination
func (s *AuditService) List(ctx context.Context, req *models.AuditLogListRequest) (*models.AuditLogListResponse, error) {
	if req.Page < 1 {
		req.Page = 1
	}
	if req.PerPage <= 0 {
		req.PerPage = 25
	}
	if req.PerPage > 100 {
		req.PerPage = 100
	}

	items, err := s.repo.List(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to list audit logs: %w", err)
	}

	total, err := s.repo.Count(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to count audit logs: %w", err)
	}

	if items == nil {
		items = []*models.AuditLog{}
	}

	totalPages := total / req.PerPage
	if total%req.PerPage > 0 {
		totalPages++
	}

	return &models.AuditLogListResponse{
		Items:      items,
		Total:      total,
		Page:       req.Page,
		PerPage:    req.PerPage,
		TotalPages: totalPages,
	}, nil
}

// FilterValues returns the actions and resource types that occur in the
// audit log.
func (s *AuditService) FilterValues(ctx context.Context) (actions, resourceTypes []string, err error) {
	return s.repo.FilterValues(ctx)
}

// ExportCSV writes audit logs as CSV to the given writer. The rows come
// from one query and are written as they are read.
func (s *AuditService) ExportCSV(ctx context.Context, req *models.AuditLogListRequest, w io.Writer) error {
	csvWriter := csv.NewWriter(w)
	defer csvWriter.Flush()

	if err := csvWriter.Write([]string{"ID", "Timestamp", "Username", "Action", "Resource Type", "Resource ID", "Details", "IP Address"}); err != nil {
		return fmt.Errorf("failed to write CSV header: %w", err)
	}

	err := s.repo.Each(ctx, req, func(entry *models.AuditLog) error {
		// User-influenced fields (username, details, etc.) are neutralised
		// against spreadsheet formula injection before being written.
		row := []string{
			entry.ID,
			entry.CreatedAt.Format("2006-01-02T15:04:05Z"),
			entry.Username,
			entry.Action,
			entry.ResourceType,
			entry.ResourceID,
			entry.Details,
			entry.IPAddress,
		}
		for i := range row {
			row[i] = sanitizeCSVField(row[i])
		}
		if werr := csvWriter.Write(row); werr != nil {
			return fmt.Errorf("failed to write CSV row: %w", werr)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("failed to export audit logs: %w", err)
	}
	return nil
}

// ExportJSON writes audit logs as a JSON array to the given writer, one
// entry at a time: the whole log is never held in memory.
func (s *AuditService) ExportJSON(ctx context.Context, req *models.AuditLogListRequest, w io.Writer) error {
	return writeJSONArray(w, func(emit func(*models.AuditLog) error) error {
		return s.repo.Each(ctx, req, emit)
	})
}

// writeJSONArray writes what each hands to emit as an indented JSON array.
func writeJSONArray(w io.Writer, each func(emit func(*models.AuditLog) error) error) error {
	first := true
	err := each(func(entry *models.AuditLog) error {
		item, merr := json.MarshalIndent(entry, "  ", "  ")
		if merr != nil {
			return fmt.Errorf("failed to encode JSON: %w", merr)
		}
		sep := ",\n  "
		if first {
			sep, first = "[\n  ", false
		}
		if _, werr := io.WriteString(w, sep); werr != nil {
			return fmt.Errorf("failed to write JSON: %w", werr)
		}
		if _, werr := w.Write(item); werr != nil {
			return fmt.Errorf("failed to write JSON: %w", werr)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("failed to export audit logs: %w", err)
	}
	end := "\n]\n"
	if first {
		end = "[]\n"
	}
	if _, werr := io.WriteString(w, end); werr != nil {
		return fmt.Errorf("failed to write JSON: %w", werr)
	}
	return nil
}

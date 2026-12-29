// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package database

import "dev.vute.tech/Bor/platform/store"

// AuditLogRepository is the audit log table of the shared platform.
type AuditLogRepository = store.AuditLogRepository

// NewAuditLogRepository creates the repository of the audit log.
func NewAuditLogRepository(db *DB) *AuditLogRepository { return store.NewAuditLogRepository(db) }

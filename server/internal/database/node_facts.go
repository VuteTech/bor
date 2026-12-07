// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/VuteTech/Bor/server/internal/models"
)

// NodeFactsRepository stores what nodes report, one row per node and kind.
type NodeFactsRepository struct {
	db *DB
}

// NewNodeFactsRepository creates a NodeFactsRepository.
func NewNodeFactsRepository(db *DB) *NodeFactsRepository {
	return &NodeFactsRepository{db: db}
}

// PutNodeFact records a reported section. A nil data stores no body: the
// kind keeps its rows in a table of its own.
func (r *NodeFactsRepository) PutNodeFact(ctx context.Context, nodeID, kind, sha256 string, data any) error {
	var body any
	if data != nil {
		raw, err := json.Marshal(data)
		if err != nil {
			return fmt.Errorf("node facts: marshal %s: %w", kind, err)
		}
		body = string(raw)
	}
	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO node_facts (node_id, kind, sha256, data, reported_at)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (node_id, kind) DO UPDATE SET sha256 = EXCLUDED.sha256,
		  data = EXCLUDED.data, reported_at = EXCLUDED.reported_at`,
		nodeID, kind, sha256, body, time.Now()); err != nil {
		return fmt.Errorf("node facts: store %s: %w", kind, err)
	}
	return nil
}

// TouchNodeFact records that the section of kind with sha256 is still
// current. It reports false when the server holds no such section, so the
// agent has to send the body.
func (r *NodeFactsRepository) TouchNodeFact(ctx context.Context, nodeID, kind, sha256 string) (bool, error) {
	if sha256 == "" {
		return false, nil
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE node_facts SET reported_at = $4
		WHERE node_id = $1 AND kind = $2 AND sha256 = $3`,
		nodeID, kind, sha256, time.Now())
	if err != nil {
		return false, fmt.Errorf("node facts: touch %s: %w", kind, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("node facts: touch %s: %w", kind, err)
	}
	return n > 0, nil
}

// GetNodeFact decodes the body of a node's section of kind into dest. It
// returns nil when the node has not reported that kind.
func (r *NodeFactsRepository) GetNodeFact(ctx context.Context, nodeID, kind string, dest any) (*models.NodeFact, error) {
	f := &models.NodeFact{Kind: kind}
	var data []byte
	err := r.db.QueryRowContext(ctx, `
		SELECT sha256, data, reported_at FROM node_facts
		WHERE node_id = $1 AND kind = $2`, nodeID, kind).
		Scan(&f.SHA256, &data, &f.ReportedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("node facts: load %s: %w", kind, err)
	}
	if dest != nil && len(data) > 0 {
		if err := json.Unmarshal(data, dest); err != nil {
			return nil, fmt.Errorf("node facts: decode %s: %w", kind, err)
		}
	}
	return f, nil
}

// ListNodeFacts returns which kinds a node reported and when.
func (r *NodeFactsRepository) ListNodeFacts(ctx context.Context, nodeID string) ([]models.NodeFact, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT kind, sha256, reported_at FROM node_facts
		WHERE node_id = $1 ORDER BY kind`, nodeID)
	if err != nil {
		return nil, fmt.Errorf("node facts: list: %w", err)
	}
	defer func() { _ = rows.Close() }()
	facts := []models.NodeFact{}
	for rows.Next() {
		var f models.NodeFact
		if err := rows.Scan(&f.Kind, &f.SHA256, &f.ReportedAt); err != nil {
			return nil, fmt.Errorf("node facts: list: %w", err)
		}
		facts = append(facts, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("node facts: list: %w", err)
	}
	return facts, nil
}

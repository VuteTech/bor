// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package cryptoinventory

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/lib/pq"
)

// Store reads the inventory from the server's database.
type Store struct {
	db *sql.DB
}

// NewStore creates a Store.
func NewStore(db *sql.DB) *Store {
	return &Store{db: db}
}

// Node returns the inventory of one node, or nil when there is no such
// node.
func (s *Store) Node(ctx context.Context, nodeID string) (*NodeInventory, error) {
	nodes, err := s.load(ctx, "n.id = $1", nodeID)
	if err != nil || len(nodes) == 0 {
		return nil, err
	}
	return &nodes[0], nil
}

// Fleet returns the inventory of every node in scope.
func (s *Store) Fleet(ctx context.Context, scope Scope) (*Fleet, error) {
	var nodes []NodeInventory
	var err error
	switch {
	case scope.All:
		nodes, err = s.load(ctx, "TRUE")
	case len(scope.NodeGroupIDs) == 0:
		// An empty scope matches no node.
	default:
		nodes, err = s.load(ctx,
			"EXISTS (SELECT 1 FROM node_group_members sgm WHERE sgm.node_id = n.id AND sgm.node_group_id = ANY($1::uuid[]))",
			pq.Array(scope.NodeGroupIDs))
	}
	if err != nil {
		return nil, err
	}
	return NewFleet(nodes), nil
}

// load builds the inventories of the nodes matching cond, ordered by
// name.
func (s *Store) load(ctx context.Context, cond string, args ...any) ([]NodeInventory, error) {
	// cond is one of the fixed conditions of Node and Fleet; values are
	// bound as arguments.
	//nolint:gosec // G202: no caller-supplied text reaches the query string
	rows, err := s.db.QueryContext(ctx, `
		SELECT n.id, n.name, COALESCE(n.os_name, ''), COALESCE(n.os_version, ''),
		       n.tls_version, n.tls_group, n.cert_key_algorithm,
		       COALESCE(f.kind, ''), f.data, f.reported_at,
		       COALESCE((SELECT array_agg(ng.name ORDER BY ng.name) FROM node_group_members m
		                 JOIN node_groups ng ON ng.id = m.node_group_id WHERE m.node_id = n.id), '{}')
		FROM nodes n
		LEFT JOIN node_facts f ON f.node_id = n.id AND f.kind IN ('crypto', 'disk_encryption', 'hardware')
		WHERE `+cond+`
		ORDER BY n.name, n.id, f.kind`, args...)
	if err != nil {
		return nil, fmt.Errorf("crypto inventory: query: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var nodes []NodeInventory
	var cur *NodeInventory
	for rows.Next() {
		var id, name, osName, osVersion, tlsVersion, group, keyAlg, kind string
		var data []byte
		var reported sql.NullTime
		var groups []string
		if err := rows.Scan(&id, &name, &osName, &osVersion, &tlsVersion, &group, &keyAlg,
			&kind, &data, &reported, pq.Array(&groups)); err != nil {
			return nil, fmt.Errorf("crypto inventory: scan: %w", err)
		}
		if cur == nil || cur.NodeID != id {
			nodes = append(nodes, NodeInventory{
				NodeID: id, NodeName: name, OSName: osName, OSVersion: osVersion, NodeGroups: groups,
				Assets: ConnectionAssets(tlsVersion, group, keyAlg),
			})
			cur = &nodes[len(nodes)-1]
		}
		if err := cur.addFact(kind, data, reported.Time); err != nil {
			return nil, err
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("crypto inventory: rows: %w", err)
	}
	for i := range nodes {
		nodes[i].Finish()
	}
	return nodes, nil
}

// addFact merges one stored section into the inventory.
func (inv *NodeInventory) addFact(kind string, data []byte, reported time.Time) error {
	if kind == "" {
		return nil
	}
	if reported.After(inv.ReportedAt) {
		inv.ReportedAt = reported
	}
	if len(data) == 0 {
		return nil
	}
	var err error
	switch kind {
	case factCrypto:
		var c CryptoData
		if err = json.Unmarshal(data, &c); err == nil {
			inv.Assets = append(inv.Assets, c.Assets...)
		}
	case factDiskEncryption:
		var d DiskEncryptionFacts
		if err = json.Unmarshal(data, &d); err == nil {
			inv.Assets = append(inv.Assets, DiskEncryptionAssets(&d)...)
		}
	case factHardware:
		err = json.Unmarshal(data, &inv.Hardware)
	}
	if err != nil {
		return fmt.Errorf("crypto inventory: decode %s of node %s: %w", kind, inv.NodeID, err)
	}
	return nil
}

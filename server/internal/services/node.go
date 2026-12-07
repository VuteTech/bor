// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/models"
)

// NodeService handles node business logic
type NodeService struct {
	nodeRepo *database.NodeRepository
	// updatesSummaries attaches the Software updates summary to list rows
	// when set.
	updatesSummaries func(ctx context.Context, nodeIDs []string) (map[string]*models.NodeUpdatesSummary, error)
}

// WithUpdatesSummaries makes the paged list carry each node's Software
// updates summary.
func (s *NodeService) WithUpdatesSummaries(fn func(ctx context.Context, nodeIDs []string) (map[string]*models.NodeUpdatesSummary, error)) *NodeService {
	s.updatesSummaries = fn
	return s
}

// NewNodeService creates a new NodeService
func NewNodeService(nodeRepo *database.NodeRepository) *NodeService {
	return &NodeService{nodeRepo: nodeRepo}
}

// CreateNode creates a new node
func (s *NodeService) CreateNode(ctx context.Context, node *models.Node) error {
	return s.nodeRepo.Create(ctx, node)
}

// ListAllNodes returns all nodes
func (s *NodeService) ListAllNodes(ctx context.Context) ([]*models.Node, error) {
	return s.nodeRepo.ListAll(ctx)
}

// ListNodesByStatus returns nodes filtered by status
func (s *NodeService) ListNodesByStatus(ctx context.Context, status string) ([]*models.Node, error) {
	if !isValidNodeStatus(status) {
		return nil, fmt.Errorf("invalid node status: %s", status)
	}
	return s.nodeRepo.ListByStatus(ctx, status)
}

// ListNodesPaged returns a page of nodes matching the filter plus the total
// count, so the UI can render server-side pagination.
func (s *NodeService) ListNodesPaged(ctx context.Context, req *models.NodeListRequest) (*models.NodeListResponse, error) {
	if req.Status != "" && !isValidNodeStatus(req.Status) {
		return nil, fmt.Errorf("invalid node status: %s", req.Status)
	}
	page, perPage := models.ClampPagination(req.Page, req.PerPage)

	total, err := s.nodeRepo.CountFiltered(ctx, req)
	if err != nil {
		return nil, err
	}
	nodes, err := s.nodeRepo.ListPaged(ctx, req)
	if err != nil {
		return nil, err
	}
	if nodes == nil {
		nodes = []*models.Node{}
	}
	if s.updatesSummaries != nil && len(nodes) > 0 {
		ids := make([]string, 0, len(nodes))
		for _, n := range nodes {
			ids = append(ids, n.ID)
		}
		summaries, err := s.updatesSummaries(ctx, ids)
		if err != nil {
			return nil, err
		}
		for _, n := range nodes {
			n.Updates = summaries[n.ID]
		}
	}
	totalPages := 0
	if perPage > 0 {
		totalPages = (total + perPage - 1) / perPage
	}
	return &models.NodeListResponse{
		Items:      nodes,
		Total:      total,
		Page:       page,
		PerPage:    perPage,
		TotalPages: totalPages,
	}, nil
}

// GetNodeFilterOptions returns the distinct values for node filter dropdowns.
func (s *NodeService) GetNodeFilterOptions(ctx context.Context, scope *models.GroupScopeFilter) (*models.NodeFilterOptions, error) {
	return s.nodeRepo.DistinctFilterValues(ctx, scope)
}

// GetNode retrieves a node by ID
func (s *NodeService) GetNode(ctx context.Context, id string) (*models.Node, error) {
	return s.nodeRepo.GetByID(ctx, id)
}

// SearchNodes searches nodes by a term
func (s *NodeService) SearchNodes(ctx context.Context, term string) ([]*models.Node, error) {
	if term == "" {
		return s.nodeRepo.ListAll(ctx)
	}
	return s.nodeRepo.Search(ctx, term)
}

// UpdateNode updates node fields
func (s *NodeService) UpdateNode(ctx context.Context, id string, req *models.UpdateNodeRequest) (*models.Node, error) {
	if err := s.nodeRepo.UpdateFields(ctx, id, req); err != nil {
		return nil, fmt.Errorf("failed to update node: %w", err)
	}
	return s.nodeRepo.GetByID(ctx, id)
}

// GetNodeByName retrieves a node by name
func (s *NodeService) GetNodeByName(ctx context.Context, name string) (*models.Node, error) {
	return s.nodeRepo.GetByName(ctx, name)
}

// CountByStatus returns node counts per status
func (s *NodeService) CountByStatus(ctx context.Context, scope *models.GroupScopeFilter) (map[string]int, error) {
	return s.nodeRepo.CountByStatus(ctx, scope)
}

// ProcessHeartbeat records a node heartbeat, updating metadata facts.
// It does not change node status — status is managed by stream connect/disconnect.
func (s *NodeService) ProcessHeartbeat(ctx context.Context, nodeID string, info *models.NodeHeartbeatInfo) error {
	facts := map[string]string{
		"fqdn":          info.FQDN,
		"ip_address":    info.IPAddress,
		"os_name":       info.OSName,
		"os_version":    info.OSVersion,
		"desktop_env":   strings.Join(info.DesktopEnvs, ", "),
		"agent_version": info.AgentVersion,
		"machine_id":    info.MachineID,
		"lsm":           info.LSM,
		"lsm_mode":      info.LSMMode,
	}
	if c := info.Connection; c != nil {
		facts["tls_version"] = c.TLSVersion
		facts["tls_group"] = c.Group
		facts["cert_key_algorithm"] = c.CertKeyAlgorithm
	}
	// Omit empty values so we don't overwrite existing data with blanks.
	for k, v := range facts {
		if v == "" {
			delete(facts, k)
		}
	}
	if err := s.nodeRepo.UpdateHeartbeat(ctx, nodeID, facts); err != nil {
		return fmt.Errorf("failed to update heartbeat: %w", err)
	}
	return nil
}

// CryptoReadinessSummary counts nodes by the cryptography of their latest
// policy port connection.
func (s *NodeService) CryptoReadinessSummary(ctx context.Context, scope *models.GroupScopeFilter) (*models.CryptoReadinessSummary, error) {
	return s.nodeRepo.CryptoReadinessSummary(ctx, scope)
}

// UpdateNodeStatus sets the cached status of a node. Used by the gRPC
// stream handler to mark nodes online on connect and offline on disconnect.
func (s *NodeService) UpdateNodeStatus(ctx context.Context, nodeID, status string) error {
	if err := s.nodeRepo.UpdateStatus(ctx, nodeID, status, ""); err != nil {
		return fmt.Errorf("failed to update node status: %w", err)
	}
	return nil
}

// DeleteNode removes a node by ID.
func (s *NodeService) DeleteNode(ctx context.Context, id string) error {
	return s.nodeRepo.Delete(ctx, id)
}

// AddNodeToGroup adds a node to a node group.
func (s *NodeService) AddNodeToGroup(ctx context.Context, nodeID, groupID string) error {
	return s.nodeRepo.AddToGroup(ctx, nodeID, groupID)
}

// AddNodesToGroup adds several nodes to a node group atomically and returns
// how many of them were not members before.
func (s *NodeService) AddNodesToGroup(ctx context.Context, groupID string, nodeIDs []string) (int, error) {
	return s.nodeRepo.AddNodesToGroup(ctx, groupID, nodeIDs)
}

// RemoveNodeFromGroup removes a node from a specific node group.
func (s *NodeService) RemoveNodeFromGroup(ctx context.Context, nodeID, groupID string) error {
	return s.nodeRepo.RemoveFromGroup(ctx, nodeID, groupID)
}

// ListNodeGroupIDs returns all group IDs a node belongs to.
func (s *NodeService) ListNodeGroupIDs(ctx context.Context, nodeID string) ([]string, error) {
	return s.nodeRepo.ListGroupIDs(ctx, nodeID)
}

// UpdateNodeCertificate persists the serial and notAfter for a node's mTLS certificate.
func (s *NodeService) UpdateNodeCertificate(ctx context.Context, nodeID, serial string, notAfter time.Time) error {
	return s.nodeRepo.UpdateCertificate(ctx, nodeID, serial, notAfter)
}

// ListExpiringCerts returns nodes whose mTLS certificate expires within withinDays days.
func (s *NodeService) ListExpiringCerts(ctx context.Context, withinDays int) ([]*models.Node, error) {
	return s.nodeRepo.ListExpiringCerts(ctx, withinDays)
}

// isValidNodeStatus checks if the given status is a valid node status
func isValidNodeStatus(status string) bool {
	switch status {
	case models.NodeStatusOnline, models.NodeStatusOffline, models.NodeStatusUnknown:
		return true
	default:
		return false
	}
}

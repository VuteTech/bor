// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"context"
	"fmt"

	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/models"
)

// PolicyBindingService handles policy binding business logic
type PolicyBindingService struct {
	repo          *database.PolicyBindingRepository
	policyRepo    *database.PolicyRepository
	nodeGroupRepo *database.NodeGroupRepository
}

// NewPolicyBindingService creates a new PolicyBindingService
func NewPolicyBindingService(repo *database.PolicyBindingRepository, policyRepo *database.PolicyRepository, nodeGroupRepo *database.NodeGroupRepository) *PolicyBindingService {
	return &PolicyBindingService{
		repo:          repo,
		policyRepo:    policyRepo,
		nodeGroupRepo: nodeGroupRepo,
	}
}

// CreateBinding creates a new policy binding (default state: DISABLED)
func (s *PolicyBindingService) CreateBinding(ctx context.Context, req *models.CreatePolicyBindingRequest) (*models.PolicyBinding, error) {
	if req.PolicyID == "" {
		return nil, fmt.Errorf("policy_id is required")
	}
	if req.GroupID == "" {
		return nil, fmt.Errorf("group_id is required")
	}

	// Verify policy exists
	policy, err := s.policyRepo.GetByID(ctx, req.PolicyID)
	if err != nil {
		return nil, fmt.Errorf("failed to verify policy: %w", err)
	}
	if policy == nil {
		return nil, fmt.Errorf("policy not found")
	}
	if policy.ManagedBy != "" {
		return nil, fmt.Errorf("%w: the central site decides which node groups get this policy", ErrManaged)
	}

	// Verify group exists
	group, err := s.nodeGroupRepo.GetByID(ctx, req.GroupID)
	if err != nil {
		return nil, fmt.Errorf("failed to verify group: %w", err)
	}
	if group == nil {
		return nil, fmt.Errorf("node group not found")
	}

	b := &models.PolicyBinding{
		PolicyID: req.PolicyID,
		GroupID:  req.GroupID,
		State:    models.BindingStateDisabled,
		Priority: req.Priority,
	}
	if err := s.repo.Create(ctx, b); err != nil {
		return nil, fmt.Errorf("failed to create binding: %w", err)
	}
	return b, nil
}

// GetBinding retrieves a policy binding by ID
func (s *PolicyBindingService) GetBinding(ctx context.Context, id string) (*models.PolicyBinding, error) {
	return s.repo.GetByID(ctx, id)
}

// ListBindings returns all policy bindings with details
func (s *PolicyBindingService) ListBindings(ctx context.Context) ([]*models.PolicyBindingWithDetails, error) {
	return s.repo.ListAll(ctx)
}

// UpdateBinding updates a policy binding with enforcement rules
func (s *PolicyBindingService) UpdateBinding(ctx context.Context, id string, req *models.UpdatePolicyBindingRequest) (*models.PolicyBinding, error) {
	// Validate state value if provided
	if req.State != nil {
		if *req.State != models.BindingStateEnabled && *req.State != models.BindingStateDisabled {
			return nil, fmt.Errorf("invalid binding state: %s (valid states: enabled, disabled)", *req.State)
		}
	}

	if err := s.local(ctx, id); err != nil {
		return nil, err
	}

	// If trying to enable, verify the policy is RELEASED
	if req.State != nil && *req.State == models.BindingStateEnabled {
		binding, err := s.repo.GetByID(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("failed to get binding: %w", err)
		}
		if binding == nil {
			return nil, fmt.Errorf("binding not found")
		}

		policy, err := s.policyRepo.GetByID(ctx, binding.PolicyID)
		if err != nil {
			return nil, fmt.Errorf("failed to verify policy: %w", err)
		}
		if policy == nil {
			return nil, fmt.Errorf("policy not found")
		}
		if policy.State != models.PolicyStateReleased {
			return nil, fmt.Errorf("binding can only be enabled when policy is released (current policy state: %s)", policy.State)
		}
	}

	if err := s.repo.Update(ctx, id, req); err != nil {
		return nil, fmt.Errorf("failed to update binding: %w", err)
	}
	return s.repo.GetByID(ctx, id)
}

// DeleteBinding deletes a policy binding
func (s *PolicyBindingService) DeleteBinding(ctx context.Context, id string) error {
	if err := s.local(ctx, id); err != nil {
		return err
	}
	return s.repo.Delete(ctx, id)
}

// local refuses a binding that another server keeps up to date.
func (s *PolicyBindingService) local(ctx context.Context, id string) error {
	binding, err := s.repo.GetByID(ctx, id)
	if err != nil {
		return err
	}
	if binding != nil && binding.ManagedBy != "" {
		return ErrManaged
	}
	return nil
}

// GetEnabledGroupIDsForPolicy returns the group IDs that have an enabled binding
// for the given policy. Used to scope agent notifications to only affected groups.
func (s *PolicyBindingService) GetEnabledGroupIDsForPolicy(ctx context.Context, policyID string) ([]string, error) {
	return s.repo.GetEnabledGroupIDsByPolicyID(ctx, policyID)
}

// ListPolicyGroupRefs returns every (policy, group, state) binding triple.
// Delegated administration uses it to decide which policies a node-group-
// scoped administrator may see or change.
func (s *PolicyBindingService) ListPolicyGroupRefs(ctx context.Context) ([]database.PolicyGroupRef, error) {
	return s.repo.ListPolicyGroupRefs(ctx)
}

// GetGroupIDsForPolicy returns every group the policy is bound to, enabled or
// not.
func (s *PolicyBindingService) GetGroupIDsForPolicy(ctx context.Context, policyID string) ([]string, error) {
	return s.repo.GetGroupIDsByPolicyID(ctx, policyID)
}

// HasEnabledBinding returns true if the policy has at least one enabled binding
func (s *PolicyBindingService) HasEnabledBinding(ctx context.Context, policyID string) (bool, error) {
	count, err := s.repo.CountEnabledByPolicyID(ctx, policyID)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

// ConflictInputs is what a conflict check for one binding needs: the
// policy, every binding, and for each node group the number of nodes it
// shares with the binding's group.
type ConflictInputs struct {
	Policy      *models.Policy
	Bindings    []*models.PolicyBindingWithDetails
	SharedNodes map[string]int
}

// LoadConflictInputs gathers the data for a conflict check of policyID
// bound to groupID.
func (s *PolicyBindingService) LoadConflictInputs(ctx context.Context, policyID, groupID string) (*ConflictInputs, error) {
	if policyID == "" {
		return nil, fmt.Errorf("policy_id is required")
	}
	if groupID == "" {
		return nil, fmt.Errorf("group_id is required")
	}
	policy, err := s.policyRepo.GetByID(ctx, policyID)
	if err != nil {
		return nil, fmt.Errorf("failed to load policy: %w", err)
	}
	if policy == nil {
		return nil, fmt.Errorf("policy not found")
	}
	bindings, err := s.repo.ListAll(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list bindings: %w", err)
	}
	shared, err := s.repo.SharedNodeCounts(ctx, groupID)
	if err != nil {
		return nil, fmt.Errorf("failed to find overlapping groups: %w", err)
	}
	return &ConflictInputs{Policy: policy, Bindings: bindings, SharedNodes: shared}, nil
}

// SharedNodeCounts returns, for every node group that has a node in common
// with groupID, the number of nodes they share.
func (s *PolicyBindingService) SharedNodeCounts(ctx context.Context, groupID string) (map[string]int, error) {
	return s.repo.SharedNodeCounts(ctx, groupID)
}

// GetPolicy returns a policy with its content, or nil when it does not
// exist.
func (s *PolicyBindingService) GetPolicy(ctx context.Context, id string) (*models.Policy, error) {
	return s.policyRepo.GetByID(ctx, id)
}

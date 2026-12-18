// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/internal/policysecret"
)

// timeNow is a variable for testing
var timeNow = time.Now

// PolicyService handles policy business logic
type PolicyService struct {
	policyRepo  *database.PolicyRepository
	bindingRepo *database.PolicyBindingRepository
	// revisionSecondPerson: whoever saved a revision last cannot publish it.
	revisionSecondPerson bool
}

// NewPolicyService creates a new PolicyService
func NewPolicyService(policyRepo *database.PolicyRepository, bindingRepo *database.PolicyBindingRepository) *PolicyService {
	return &PolicyService{policyRepo: policyRepo, bindingRepo: bindingRepo}
}

// ListEnabledPolicies returns all released policies (for agent consumption)
func (s *PolicyService) ListEnabledPolicies(ctx context.Context) ([]*models.Policy, error) {
	return s.policyRepo.ListEnabled(ctx)
}

// ListPoliciesForNodeGroup returns released policies with enabled bindings for a node group
func (s *PolicyService) ListPoliciesForNodeGroup(ctx context.Context, groupID string) ([]*models.Policy, error) {
	if s.bindingRepo == nil {
		return nil, fmt.Errorf("binding repository not configured")
	}
	return s.bindingRepo.ListPoliciesByGroupID(ctx, groupID)
}

// ListPoliciesForNodeGroups returns the policies that apply to a node in the
// given groups: released, with an enabled binding to any of them, and not
// replaced by a central policy. Priority is the one for the agent.
func (s *PolicyService) ListPoliciesForNodeGroups(ctx context.Context, groupIDs []string) ([]*models.Policy, error) {
	apply, _, err := s.PoliciesForNode(ctx, groupIDs)
	return apply, err
}

// PoliciesForNode is ListPoliciesForNodeGroups and the policies that do not
// apply because a central one replaces them.
func (s *PolicyService) PoliciesForNode(ctx context.Context, groupIDs []string) (apply, replaced []*models.Policy, err error) {
	if len(groupIDs) == 0 {
		return nil, nil, nil
	}
	if s.bindingRepo == nil {
		return nil, nil, fmt.Errorf("binding repository not configured")
	}
	policies, err := s.bindingRepo.ListPoliciesByGroupIDs(ctx, groupIDs)
	if err != nil {
		return nil, nil, err
	}
	apply, replaced = centralFirst(policies)
	return apply, replaced, nil
}

// IsReplaced says whether a central policy keeps this one from a node in
// these groups.
func (s *PolicyService) IsReplaced(ctx context.Context, policyID string, groupIDs []string) (bool, error) {
	p, err := s.policyRepo.GetByID(ctx, policyID)
	if err != nil || p == nil || p.Type != typeLoginTimes || p.ManagedBy != "" {
		return false, err
	}
	_, replaced, err := s.PoliciesForNode(ctx, groupIDs)
	return slices.ContainsFunc(replaced, func(r *models.Policy) bool { return r.ID == policyID }), err
}

// ListAllPolicies returns all policies with their binding counts populated.
func (s *PolicyService) ListAllPolicies(ctx context.Context) ([]*models.Policy, error) {
	policies, err := s.policyRepo.ListAll(ctx)
	if err != nil {
		return nil, err
	}
	if s.bindingRepo != nil {
		counts, cerr := s.bindingRepo.CountsByPolicy(ctx)
		if cerr != nil {
			return nil, fmt.Errorf("failed to count bindings: %w", cerr)
		}
		for _, p := range policies {
			c := counts[p.ID]
			p.BindingsCount = c.Total
			p.EnabledBindingsCount = c.Enabled
		}
	}
	revisions, err := s.policyRepo.RevisionTimes(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range policies {
		if at, ok := revisions[p.ID]; ok {
			p.RevisionUpdatedAt = &at
		}
	}
	return policies, nil
}

// GetPolicy retrieves a policy by ID
func (s *PolicyService) GetPolicy(ctx context.Context, id string) (*models.Policy, error) {
	policy, err := s.policyRepo.GetByID(ctx, id)
	if err != nil || policy == nil {
		return policy, err
	}
	rev, err := s.policyRepo.GetRevision(ctx, id)
	if err != nil {
		return nil, err
	}
	if rev != nil {
		policy.RevisionUpdatedAt = &rev.UpdatedAt
	}
	return policy, nil
}

// isValidState checks if the given state is a valid policy state
func isValidState(state string) bool {
	switch state {
	case models.PolicyStateDraft, models.PolicyStateReleased, models.PolicyStateArchived:
		return true
	default:
		return false
	}
}

// CreatePolicy creates a new policy (always starts in DRAFT state)
func (s *PolicyService) CreatePolicy(ctx context.Context, req *models.CreatePolicyRequest, createdBy string) (*models.Policy, error) {
	if req.Name == "" {
		return nil, fmt.Errorf("policy name is required")
	}
	if req.Type == "" {
		return nil, fmt.Errorf("policy type is required")
	}

	content, err := policysecret.SealContent(ctx, req.Type, req.Name, req.Content)
	if err != nil {
		return nil, err
	}

	policy := &models.Policy{
		Name:        req.Name,
		Description: req.Description,
		Type:        req.Type,
		Content:     content,
		Version:     1,
		State:       models.PolicyStateDraft,
		CreatedBy:   createdBy,
	}
	if req.CreatedByUserID != "" {
		ownerID := req.CreatedByUserID
		policy.CreatedByUserID = &ownerID
	}

	if err := s.policyRepo.Create(ctx, policy); err != nil {
		return nil, fmt.Errorf("failed to create policy: %w", err)
	}

	return policy, nil
}

// UpdatePolicy updates an existing policy (only allowed if state == DRAFT)
func (s *PolicyService) UpdatePolicy(ctx context.Context, id string, req *models.UpdatePolicyRequest) (*models.Policy, error) {
	policy, err := s.policyRepo.GetByID(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("failed to get policy: %w", err)
	}
	if policy == nil {
		return nil, fmt.Errorf("policy not found")
	}
	if policy.ManagedBy != "" {
		return nil, ErrManaged
	}

	if policy.State != models.PolicyStateDraft {
		return nil, fmt.Errorf("policy can only be edited in draft state (current state: %s)", policy.State)
	}

	if req.Name != nil {
		policy.Name = *req.Name
	}
	if req.Description != nil {
		policy.Description = *req.Description
	}
	if req.Type != nil {
		policy.Type = *req.Type
	}
	if req.Content != nil {
		policy.Content = *req.Content
	}
	// Secrets never reach the database in plain text.
	sealed, err := policysecret.SealContent(ctx, policy.Type, policy.Name, policy.Content)
	if err != nil {
		return nil, err
	}
	policy.Content = sealed

	if err := s.policyRepo.Update(ctx, policy); err != nil {
		return nil, fmt.Errorf("failed to update policy: %w", err)
	}

	return policy, nil
}

// validateStateTransition enforces the policy lifecycle state machine:
// DRAFT → RELEASED → ARCHIVED, with RELEASED → DRAFT (unpublish) and
// ARCHIVED → DRAFT (restore) as the backward edges.
func validateStateTransition(current, target string) error {
	switch target {
	case models.PolicyStateDraft:
		if current != models.PolicyStateReleased && current != models.PolicyStateArchived {
			return fmt.Errorf("only released or archived policies can be reverted to draft (current state: %s)", current)
		}
	case models.PolicyStateReleased:
		if current != models.PolicyStateDraft {
			return fmt.Errorf("only draft policies can be released (current state: %s)", current)
		}
	case models.PolicyStateArchived:
		if current != models.PolicyStateReleased {
			return fmt.Errorf("only released policies can be archived (current state: %s)", current)
		}
	}
	return nil
}

// SetPolicyState changes the state of a policy with validation
func (s *PolicyService) SetPolicyState(ctx context.Context, id, newState string) (*models.Policy, error) {
	if !isValidState(newState) {
		return nil, fmt.Errorf("invalid policy state: %s (valid states: draft, released, archived)", newState)
	}

	policy, err := s.policyRepo.GetByID(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("failed to get policy: %w", err)
	}
	if policy == nil {
		return nil, fmt.Errorf("policy not found")
	}
	if policy.ManagedBy != "" {
		return nil, ErrManaged
	}

	if err := validateStateTransition(policy.State, newState); err != nil {
		return nil, err
	}

	// A pending revision belongs to the released content. Leaving the
	// released state with one would keep an edit nobody can see or publish.
	if policy.State == models.PolicyStateReleased {
		rev, rerr := s.policyRepo.GetRevision(ctx, id)
		if rerr != nil {
			return nil, rerr
		}
		if rev != nil {
			return nil, ErrPolicyRevisionExists
		}
	}

	switch newState {
	case models.PolicyStateDraft:
		// Unpublish/restore only when no enabled bindings exist.
		if s.bindingRepo != nil {
			count, err := s.bindingRepo.CountEnabledByPolicyID(ctx, id)
			if err != nil {
				return nil, fmt.Errorf("failed to check bindings: %w", err)
			}
			if count > 0 {
				return nil, fmt.Errorf("cannot unpublish policy: %d enabled binding(s) exist; disable all bindings first", count)
			}
		}

	case models.PolicyStateReleased:
		// Validate policy content for release
		if policy.Name == "" {
			return nil, fmt.Errorf("policy name is required for release")
		}
		if policy.Type == "" {
			return nil, fmt.Errorf("policy type is required for release")
		}
		if policy.Content == "" {
			return nil, fmt.Errorf("policy content is required for release")
		}
		if err := validatePolicyContent(policy.Type, policy.Content); err != nil {
			return nil, fmt.Errorf("policy content validation failed: %w", err)
		}
		// A reference to a secret passes in place of a value; nodes
		// would not get the policy if the value does not.
		if err := policysecret.CheckValues(ctx, policy.Type, policy.Content); err != nil {
			return nil, fmt.Errorf("policy content validation failed: %w", err)
		}

	case models.PolicyStateArchived:
		// Check for enabled bindings
		if s.bindingRepo != nil {
			count, err := s.bindingRepo.CountEnabledByPolicyID(ctx, id)
			if err != nil {
				return nil, fmt.Errorf("failed to check bindings: %w", err)
			}
			if count > 0 {
				return nil, fmt.Errorf("cannot archive policy: %d enabled binding(s) exist; disable all bindings first", count)
			}
		}
	}

	if err := s.policyRepo.SetState(ctx, id, newState); err != nil {
		return nil, fmt.Errorf("failed to set policy state: %w", err)
	}

	return s.policyRepo.GetByID(ctx, id)
}

// DeletePolicy deletes a policy and its associated bindings
func (s *PolicyService) DeletePolicy(ctx context.Context, id string) error {
	policy, err := s.policyRepo.GetByID(ctx, id)
	if err != nil {
		return fmt.Errorf("failed to get policy: %w", err)
	}
	if policy == nil {
		return fmt.Errorf("policy not found")
	}
	if policy.ManagedBy != "" {
		return ErrManaged
	}

	// Check for enabled bindings before allowing delete
	if s.bindingRepo != nil {
		count, err := s.bindingRepo.CountEnabledByPolicyID(ctx, id)
		if err != nil {
			return fmt.Errorf("failed to check bindings: %w", err)
		}
		if count > 0 {
			return fmt.Errorf("cannot delete policy: %d enabled binding(s) exist; disable all bindings first", count)
		}

		// Delete all bindings for this policy
		if err := s.bindingRepo.DeleteByPolicyID(ctx, id); err != nil {
			return fmt.Errorf("failed to delete policy bindings: %w", err)
		}
	}

	if err := s.policyRepo.Delete(ctx, id); err != nil {
		return fmt.Errorf("failed to delete policy: %w", err)
	}

	return nil
}

// policyValidators holds the content check of every policy type.
var policyValidators = map[string]func(content string) error{
	"Firefox":        ValidateFirefoxContent,
	"Kconfig":        ValidateKConfigPolicy,
	"Chrome":         ValidateChromeContent,
	"Dconf":          ValidateDConfPolicy,
	"Package":        ValidatePackagePolicy,
	"Thunderbird":    ValidateThunderbirdContent,
	"Edge":           ValidateEdgeContent,
	"Firewalld":      ValidateFirewalldContent,
	"SessionAccess":  ValidateSessionAccessContent,
	"Flatpak":        ValidateFlatpakContent,
	"DiskEncryption": ValidateDiskEncryptionContent,
	"Systemd":        ValidateSystemdContent,
	"CryptoPolicy":   ValidateCryptoPolicyContent,
	"SshServer":      ValidateSSHServerPolicyContent,
	"Network":        ValidateNetworkContent,
	"Selinux":        ValidateSelinuxContent,
	"Apparmor":       ValidateApparmorContent,
	"Updates":        ValidateUpdatesContent,
	"Portals":        ValidatePortalsContent,
	"Polkit":         ValidatePolkitContent,
}

// KnownPolicyType reports whether this server knows a policy type.
func KnownPolicyType(policyType string) bool { return policyValidators[policyType] != nil }

// validatePolicyContent dispatches to the type-specific validator.
// Unknown types are accepted (no validator) to remain forward-compatible.
func validatePolicyContent(policyType, content string) error {
	if validate := policyValidators[policyType]; validate != nil {
		return validate(content)
	}
	return nil
}

// DeprecatePolicy sets deprecation metadata on a policy
func (s *PolicyService) DeprecatePolicy(ctx context.Context, id string, req *models.DeprecatePolicyRequest) (*models.Policy, error) {
	policy, err := s.policyRepo.GetByID(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("failed to get policy: %w", err)
	}
	if policy == nil {
		return nil, fmt.Errorf("policy not found")
	}
	if policy.ManagedBy != "" {
		return nil, ErrManaged
	}

	now := timeNow()
	if err := s.policyRepo.SetDeprecation(ctx, id, &now, req.Message, req.ReplacementPolicyID); err != nil {
		return nil, fmt.Errorf("failed to deprecate policy: %w", err)
	}

	return s.policyRepo.GetByID(ctx, id)
}

// ValidatePolicyContentByType runs the type-specific content validator.
// Exported for the policy import boundary (internal/export via internal/api).
func ValidatePolicyContentByType(policyType, content string) error {
	return validatePolicyContent(policyType, content)
}

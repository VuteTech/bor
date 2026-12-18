// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"context"
	"errors"
	"fmt"

	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/internal/policysecret"
)

// A released policy is changed through a pending revision: an edited copy
// of its description and content that is stored next to the policy. Nodes
// keep the released content until the revision is published, which
// replaces that content in one step. The policy therefore never leaves
// the nodes while it is edited.

// Errors of the revision workflow.
var (
	ErrPolicyNotFound       = errors.New("policy not found")
	ErrPolicyNotReleased    = errors.New("only a released policy can have a revision; edit a draft directly")
	ErrNoPolicyRevision     = database.ErrNoPolicyRevision
	ErrPolicyRevisionExists = errors.New("the policy has a pending revision; publish or discard it first")
	// ErrRevisionNeedsSecondPerson refuses a publish by the person who
	// saved the revision last, when the server asks for a second person.
	ErrRevisionNeedsSecondPerson = errors.New("this revision has to be published by someone other than the person who saved it last")
	// ErrPolicyStorage marks a failure of the database, as opposed to a
	// request that has to be corrected. Its text is not for the client.
	ErrPolicyStorage = errors.New("policy storage failed")
)

// storageErr marks a repository error as ErrPolicyStorage. The sentinels of
// the workflow pass unchanged.
func storageErr(err error) error {
	if err == nil || errors.Is(err, ErrNoPolicyRevision) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrPolicyStorage, err)
}

// revisionBase returns the revision to edit: the pending one, or a copy of
// the released policy when there is none yet.
func revisionBase(policy *models.Policy, pending *models.PolicyRevision) *models.PolicyRevision {
	if pending != nil {
		return pending
	}
	return &models.PolicyRevision{
		PolicyID:    policy.ID,
		Description: policy.Description,
		Content:     policy.Content,
		BaseVersion: policy.Version,
	}
}

// revisionUnchanged reports whether publishing rev would change nothing.
func revisionUnchanged(policy *models.Policy, rev *models.PolicyRevision) bool {
	return rev.Description == policy.Description && rev.Content == policy.Content
}

func (s *PolicyService) releasedPolicy(ctx context.Context, id string) (*models.Policy, error) {
	policy, err := s.policyRepo.GetByID(ctx, id)
	if err != nil {
		return nil, storageErr(err)
	}
	if policy == nil {
		return nil, ErrPolicyNotFound
	}
	if policy.ManagedBy != "" {
		return nil, ErrManaged
	}
	if policy.State != models.PolicyStateReleased {
		return nil, ErrPolicyNotReleased
	}
	return policy, nil
}

// GetPolicyRevision returns the pending revision of a policy, or
// ErrNoPolicyRevision.
func (s *PolicyService) GetPolicyRevision(ctx context.Context, id string) (*models.PolicyRevision, error) {
	rev, err := s.policyRepo.GetRevision(ctx, id)
	if err != nil {
		return nil, storageErr(err)
	}
	if rev == nil {
		return nil, ErrNoPolicyRevision
	}
	return rev, nil
}

// SavePolicyRevision creates or updates the pending revision of a
// released policy. Like a draft, a revision may be incomplete: its content
// is validated when it is published.
func (s *PolicyService) SavePolicyRevision(ctx context.Context, id string, req *models.SavePolicyRevisionRequest, actor string) (*models.PolicyRevision, error) {
	policy, err := s.releasedPolicy(ctx, id)
	if err != nil {
		return nil, err
	}
	pending, err := s.policyRepo.GetRevision(ctx, id)
	if err != nil {
		return nil, storageErr(err)
	}
	rev := revisionBase(policy, pending)
	if req.Description != nil {
		rev.Description = *req.Description
	}
	if req.Content != nil {
		rev.Content = *req.Content
	}
	// Secrets never reach the database in plain text.
	sealed, err := policysecret.SealContent(ctx, policy.Type, policy.Name, rev.Content)
	if err != nil {
		return nil, err
	}
	rev.Content = sealed
	rev.UpdatedBy = actor
	if err := s.policyRepo.SaveRevision(ctx, rev); err != nil {
		return nil, storageErr(err)
	}
	return rev, nil
}

// DiscardPolicyRevision removes the pending revision. The released policy
// is not touched.
func (s *PolicyService) DiscardPolicyRevision(ctx context.Context, id string) error {
	found, err := s.policyRepo.DeleteRevision(ctx, id)
	if err != nil {
		return storageErr(err)
	}
	if !found {
		return ErrNoPolicyRevision
	}
	return nil
}

// secondPersonMissing reports whether actor may not publish rev because
// the server asks for a second person. An unknown author counts as the
// same person: the rule must not be passed by a revision without a name.
func secondPersonMissing(required bool, rev *models.PolicyRevision, actor string) bool {
	return required && (actor == "" || rev.UpdatedBy == "" || actor == rev.UpdatedBy)
}

// RevisionNeedsSecondPerson reports whether actor has to leave the publish
// of rev to someone else.
func (s *PolicyService) RevisionNeedsSecondPerson(rev *models.PolicyRevision, actor string) bool {
	return secondPersonMissing(s.revisionSecondPerson, rev, actor)
}

// RequireRevisionSecondPerson turns the second-person rule on or off.
func (s *PolicyService) RequireRevisionSecondPerson(on bool) *PolicyService {
	s.revisionSecondPerson = on
	return s
}

// PublishPolicyRevision validates the pending revision like a release and
// makes it the released content of the policy. actor is the user who
// publishes.
func (s *PolicyService) PublishPolicyRevision(ctx context.Context, id, actor string) (*models.Policy, error) {
	policy, err := s.releasedPolicy(ctx, id)
	if err != nil {
		return nil, err
	}
	rev, err := s.GetPolicyRevision(ctx, id)
	if err != nil {
		return nil, err
	}
	if secondPersonMissing(s.revisionSecondPerson, rev, actor) {
		return nil, ErrRevisionNeedsSecondPerson
	}
	if rev.Content == "" {
		return nil, fmt.Errorf("policy content is required")
	}
	if err = validatePolicyContent(policy.Type, rev.Content); err != nil {
		return nil, fmt.Errorf("policy content validation failed: %w", err)
	}
	// A reference to a secret passes in place of a value; nodes would not
	// get the policy if the value does not.
	if err = policysecret.CheckValues(ctx, policy.Type, rev.Content); err != nil {
		return nil, fmt.Errorf("policy content validation failed: %w", err)
	}
	if err = s.policyRepo.PublishRevision(ctx, id); err != nil {
		return nil, storageErr(err)
	}
	updated, err := s.GetPolicy(ctx, id)
	return updated, storageErr(err)
}

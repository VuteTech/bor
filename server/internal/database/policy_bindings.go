// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package database

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/VuteTech/Bor/server/internal/models"
)

// PolicyBindingRepository handles policy_bindings database operations
type PolicyBindingRepository struct {
	db *DB
}

// NewPolicyBindingRepository creates a new PolicyBindingRepository
func NewPolicyBindingRepository(db *DB) *PolicyBindingRepository {
	return &PolicyBindingRepository{db: db}
}

// Create inserts a new policy binding
func (r *PolicyBindingRepository) Create(ctx context.Context, b *models.PolicyBinding) error {
	query := `INSERT INTO policy_bindings (policy_id, group_id, state, priority, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`

	now := time.Now()
	b.CreatedAt = now
	b.UpdatedAt = now

	if b.State == "" {
		b.State = models.BindingStateDisabled
	}

	err := r.db.QueryRowContext(ctx, query, b.PolicyID, b.GroupID, b.State, b.Priority, b.CreatedAt, b.UpdatedAt).Scan(&b.ID)
	if err != nil {
		return fmt.Errorf("failed to create policy binding: %w", err)
	}
	return nil
}

// GetByID retrieves a policy binding by ID
func (r *PolicyBindingRepository) GetByID(ctx context.Context, id string) (*models.PolicyBinding, error) {
	query := `SELECT id, policy_id, group_id, state, priority, created_at, updated_at, managed_by, central
		FROM policy_bindings WHERE id = $1`
	b := &models.PolicyBinding{}
	err := r.db.QueryRowContext(ctx, query, id).Scan(&b.ID, &b.PolicyID, &b.GroupID, &b.State, &b.Priority, &b.CreatedAt, &b.UpdatedAt, &b.ManagedBy, &b.Central)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get policy binding: %w", err)
	}
	return b, nil
}

// ListAll returns all policy bindings with related policy and group details
func (r *PolicyBindingRepository) ListAll(ctx context.Context) ([]*models.PolicyBindingWithDetails, error) {
	query := `SELECT pb.id, pb.policy_id, pb.group_id, pb.state, pb.priority, pb.created_at, pb.updated_at, pb.managed_by, pb.central,
			p.name AS policy_name, p.status AS policy_state,
			ng.name AS group_name,
			(SELECT COUNT(*) FROM node_group_members ngm WHERE ngm.node_group_id = ng.id) AS node_count
		FROM policy_bindings pb
		JOIN policies p ON p.id = pb.policy_id
		JOIN node_groups ng ON ng.id = pb.group_id
		ORDER BY pb.central DESC, pb.priority DESC, p.name, pb.id`

	rows, err := r.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("failed to list policy bindings: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var bindings []*models.PolicyBindingWithDetails
	for rows.Next() {
		b := &models.PolicyBindingWithDetails{}
		if err := rows.Scan(&b.ID, &b.PolicyID, &b.GroupID, &b.State, &b.Priority,
			&b.CreatedAt, &b.UpdatedAt, &b.ManagedBy, &b.Central, &b.PolicyName, &b.PolicyState, &b.GroupName, &b.NodeCount); err != nil {
			return nil, fmt.Errorf("failed to scan policy binding: %w", err)
		}
		bindings = append(bindings, b)
	}
	return bindings, rows.Err()
}

// Update updates a policy binding
func (r *PolicyBindingRepository) Update(ctx context.Context, id string, req *models.UpdatePolicyBindingRequest) error {
	setClauses := []string{}
	args := []interface{}{}
	argIdx := 1

	if req.State != nil {
		setClauses = append(setClauses, fmt.Sprintf("state = $%d", argIdx))
		args = append(args, *req.State)
		argIdx++
	}
	if req.Priority != nil {
		setClauses = append(setClauses, fmt.Sprintf("priority = $%d", argIdx))
		args = append(args, *req.Priority)
		argIdx++
	}

	if len(setClauses) == 0 {
		return nil
	}

	setClauses = append(setClauses, fmt.Sprintf("updated_at = $%d", argIdx))
	args = append(args, time.Now())
	argIdx++

	args = append(args, id)
	query := fmt.Sprintf("UPDATE policy_bindings SET %s WHERE id = $%d",
		strings.Join(setClauses, ", "), argIdx)

	result, err := r.db.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("failed to update policy binding: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to check affected rows: %w", err)
	}
	if rows == 0 {
		return fmt.Errorf("policy binding not found")
	}
	return nil
}

// Delete removes a policy binding by ID
func (r *PolicyBindingRepository) Delete(ctx context.Context, id string) error {
	_, err := r.db.ExecContext(ctx, "DELETE FROM policy_bindings WHERE id = $1", id)
	if err != nil {
		return fmt.Errorf("failed to delete policy binding: %w", err)
	}
	return nil
}

// GetEnabledGroupIDsByPolicyID returns the group IDs that have an enabled binding for
// the given policy, regardless of the policy's current state.
func (r *PolicyBindingRepository) GetEnabledGroupIDsByPolicyID(ctx context.Context, policyID string) ([]string, error) {
	rows, err := r.db.QueryContext(ctx,
		"SELECT group_id FROM policy_bindings WHERE policy_id = $1 AND state = 'enabled'", policyID)
	if err != nil {
		return nil, fmt.Errorf("failed to get enabled group IDs: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("failed to scan group ID: %w", err)
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// PolicyGroupRef is one (policy, group, state) triple from policy_bindings.
type PolicyGroupRef struct {
	PolicyID string
	GroupID  string
	Enabled  bool
}

// ListPolicyGroupRefs returns every binding as a (policy, group, state)
// triple, regardless of binding or policy state. Delegated administration
// derives policy visibility and write access from it: a policy belongs to
// every node group it is bound to, enabled or not.
func (r *PolicyBindingRepository) ListPolicyGroupRefs(ctx context.Context) ([]PolicyGroupRef, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT policy_id, group_id, state = 'enabled' FROM policy_bindings`)
	if err != nil {
		return nil, fmt.Errorf("failed to list policy group refs: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var refs []PolicyGroupRef
	for rows.Next() {
		var ref PolicyGroupRef
		if err := rows.Scan(&ref.PolicyID, &ref.GroupID, &ref.Enabled); err != nil {
			return nil, fmt.Errorf("failed to scan policy group ref: %w", err)
		}
		refs = append(refs, ref)
	}
	return refs, rows.Err()
}

// GetGroupIDsByPolicyID returns the distinct group IDs the policy is bound to,
// enabled or not.
func (r *PolicyBindingRepository) GetGroupIDsByPolicyID(ctx context.Context, policyID string) ([]string, error) {
	rows, err := r.db.QueryContext(ctx,
		"SELECT DISTINCT group_id FROM policy_bindings WHERE policy_id = $1", policyID)
	if err != nil {
		return nil, fmt.Errorf("failed to get group IDs for policy: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("failed to scan group ID: %w", err)
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// BindingCounts holds per-policy binding tallies.
type BindingCounts struct {
	Total   int
	Enabled int
}

// CountsByPolicy returns total and enabled binding counts grouped by policy ID.
// Policies with no bindings are absent from the map.
func (r *PolicyBindingRepository) CountsByPolicy(ctx context.Context) (map[string]BindingCounts, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT policy_id, COUNT(*), COUNT(*) FILTER (WHERE state = 'enabled')
		 FROM policy_bindings GROUP BY policy_id`)
	if err != nil {
		return nil, fmt.Errorf("failed to count bindings by policy: %w", err)
	}
	defer func() { _ = rows.Close() }()

	counts := make(map[string]BindingCounts)
	for rows.Next() {
		var policyID string
		var c BindingCounts
		if err := rows.Scan(&policyID, &c.Total, &c.Enabled); err != nil {
			return nil, fmt.Errorf("failed to scan binding counts: %w", err)
		}
		counts[policyID] = c
	}
	return counts, rows.Err()
}

// CountEnabledByPolicyID returns the count of enabled bindings for a given policy
func (r *PolicyBindingRepository) CountEnabledByPolicyID(ctx context.Context, policyID string) (int, error) {
	var count int
	err := r.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM policy_bindings WHERE policy_id = $1 AND state = 'enabled'", policyID).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count enabled bindings: %w", err)
	}
	return count, nil
}

// ListPoliciesByGroupID returns released policies with enabled bindings for a given node group
func (r *PolicyBindingRepository) ListPoliciesByGroupID(ctx context.Context, groupID string) ([]*models.Policy, error) {
	query := `SELECT p.id, p.name, p.description, p.type, p.content, p.version, p.status,
			p.deprecated_at, p.deprecation_message, p.replacement_policy_id,
			p.created_by, p.created_at, p.updated_at
		FROM policies p
		JOIN policy_bindings pb ON pb.policy_id = p.id
		WHERE pb.group_id = $1
		  AND pb.state = 'enabled'
		  AND p.status = 'released'
		ORDER BY pb.central DESC, pb.priority DESC, p.name, pb.id`

	rows, err := r.db.QueryContext(ctx, query, groupID)
	if err != nil {
		return nil, fmt.Errorf("failed to list policies by group: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var policies []*models.Policy
	for rows.Next() {
		p := &models.Policy{}
		if err := rows.Scan(
			&p.ID, &p.Name, &p.Description, &p.Type, &p.Content, &p.Version, &p.State,
			&p.DeprecatedAt, &p.DeprecationMessage, &p.ReplacementPolicyID,
			&p.CreatedBy, &p.CreatedAt, &p.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("failed to scan policy: %w", err)
		}
		policies = append(policies, p)
	}
	return policies, rows.Err()
}

// ListPoliciesByGroupIDs returns released policies with enabled bindings for any of the given node groups.
// Policies are deduplicated; priority is the max across all bindings, of the
// central ones when there are any.
func (r *PolicyBindingRepository) ListPoliciesByGroupIDs(ctx context.Context, groupIDs []string) ([]*models.Policy, error) {
	if len(groupIDs) == 0 {
		return nil, nil
	}
	placeholders := make([]string, len(groupIDs))
	args := make([]interface{}, len(groupIDs))
	for i, id := range groupIDs {
		placeholders[i] = fmt.Sprintf("$%d", i+1)
		args[i] = id
	}
	query := fmt.Sprintf(`SELECT DISTINCT ON (p.id) p.id, p.name, p.description, p.type, p.content, p.version, p.status,
			pb.priority, pb.central,
			p.deprecated_at, p.deprecation_message, p.replacement_policy_id,
			p.created_by, p.created_at, p.updated_at
		FROM policies p
		JOIN policy_bindings pb ON pb.policy_id = p.id
		WHERE pb.group_id IN (%s)
		  AND pb.state = 'enabled'
		  AND p.status = 'released'
		ORDER BY p.id, pb.central DESC, pb.priority DESC, p.name`, strings.Join(placeholders, ","))
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to list policies by groups: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var policies []*models.Policy
	for rows.Next() {
		p := &models.Policy{}
		if err := rows.Scan(
			&p.ID, &p.Name, &p.Description, &p.Type, &p.Content, &p.Version, &p.State,
			&p.Priority, &p.Central,
			&p.DeprecatedAt, &p.DeprecationMessage, &p.ReplacementPolicyID,
			&p.CreatedBy, &p.CreatedAt, &p.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("failed to scan policy: %w", err)
		}
		policies = append(policies, p)
	}
	return policies, rows.Err()
}

// DeleteByPolicyID deletes all bindings for a given policy
func (r *PolicyBindingRepository) DeleteByPolicyID(ctx context.Context, policyID string) error {
	_, err := r.db.ExecContext(ctx, "DELETE FROM policy_bindings WHERE policy_id = $1", policyID)
	if err != nil {
		return fmt.Errorf("failed to delete bindings for policy: %w", err)
	}
	return nil
}

// CountByState returns the number of policy bindings grouped by state ("enabled"/"disabled").
func (r *PolicyBindingRepository) CountByState(ctx context.Context) (map[string]int, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT state, COUNT(*) FROM policy_bindings GROUP BY state`)
	if err != nil {
		return nil, fmt.Errorf("failed to count bindings by state: %w", err)
	}
	defer func() { _ = rows.Close() }()

	counts := make(map[string]int)
	for rows.Next() {
		var state string
		var count int
		if err := rows.Scan(&state, &count); err != nil {
			return nil, fmt.Errorf("failed to scan binding count: %w", err)
		}
		counts[state] = count
	}
	return counts, rows.Err()
}

// SharedNodeCounts returns, for every node group that has at least one
// node in common with groupID, the number of nodes they share. The entry
// for groupID itself is its own size.
func (r *PolicyBindingRepository) SharedNodeCounts(ctx context.Context, groupID string) (map[string]int, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT CAST(b.node_group_id AS TEXT), COUNT(*)
		FROM node_group_members a
		JOIN node_group_members b ON b.node_id = a.node_id
		WHERE CAST(a.node_group_id AS TEXT) = $1
		GROUP BY b.node_group_id`, groupID)
	if err != nil {
		return nil, fmt.Errorf("failed to count shared nodes: %w", err)
	}
	defer func() { _ = rows.Close() }()

	counts := make(map[string]int)
	for rows.Next() {
		var id string
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, fmt.Errorf("failed to scan shared node count: %w", err)
		}
		counts[id] = n
	}
	return counts, rows.Err()
}

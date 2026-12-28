// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package authz provides role-based access control for Bor.
//
// A role binding is either global or scoped to one node group (delegated
// administration). A global binding grants its role's permissions
// everywhere. A node-group binding grants only the permissions on scopable
// resources (see IsScopable), and only for objects that belong to that node
// group; permissions on every other resource (users, roles, settings, audit
// logs, disk-encryption escrow, ...) are never granted by a scoped binding,
// whatever role it carries.
//
// The rule itself is enforced by the shared platform, in one place. This
// package gives it what is Bor's: node groups as the scope, the resources
// that map to node groups, and which permissions are sensitive.
package authz

import (
	"context"

	platform "dev.vute.tech/Bor/platform/authz"

	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/models"
)

// scopableResources are the resources a node-group-scoped role binding can
// grant. Every one of them maps to node groups: nodes by membership, node
// groups by identity, policies and policy bindings through the groups the
// policy is bound to, compliance results through their node.
func scopableResources() []string {
	return []string{
		"node",
		"node_group",
		"policy",
		"binding",
		"compliance",
		// systemd:operate acts on one node at a time and systemd:exec on
		// policies; both handlers confine the action to the caller's groups.
		"systemd",
		// mac:operate asks one node for a mandatory access control proposal.
		"mac",
		// updates:operate runs a Software updates check, install or reboot on
		// one node.
		"updates",
		// A secret belongs to node groups; the store confines every
		// operation, and the delivery of the value, to them.
		"secret",
		// remote_shell:connect opens a terminal on one node; the handler
		// requires the permission for every group the node is in.
		"remote_shell",
		// remote_desktop:view asks to see the screen of one node, under the
		// same rule.
		"remote_desktop",
	}
}

// rules are the authorization rules of Bor. Extension modules add scopable
// resources to them at startup.
var rules = platform.NewRules(models.ScopeNodeGroup, scopableResources(), IsSensitive) //nolint:gochecknoglobals // the one set of rules of the server

// Rules returns the authorization rules of Bor.
func Rules() *platform.Rules { return rules }

// RegisterScopable lets node-group-scoped bindings grant permissions on a
// resource whose handlers confine every operation to the caller's groups
// (extension modules register their resources at startup).
func RegisterScopable(resource string) { rules.RegisterScopable(resource) }

// IsScopable reports whether a node-group-scoped binding can grant
// permissions on resource.
func IsScopable(resource string) bool { return rules.IsScopable(resource) }

// IsSensitive reports whether a permission opens recovery keys, secrets or
// remote sessions. The central server cannot grant those unless this one
// allows it (see models.EffectiveBinding.Restricted).
func IsSensitive(resource, action string) bool {
	switch resource {
	case "secret", "remote_shell", "remote_desktop":
		return true
	case "disk_encryption":
		return action != "view" && action != "rotate"
	default:
		return false
	}
}

// PermKey is the canonical "resource:action" form of a permission.
func PermKey(resource, action string) string { return platform.PermKey(resource, action) }

// Scope is the set of places a user holds one permission: everywhere
// (global), in some node groups, or nowhere (empty).
type Scope = platform.Scope

// Grants is a user's complete set of permissions, each with its scope.
type Grants = platform.Grants

// BindingTarget is the scope a role binding is being created at.
type BindingTarget = platform.BindingTarget

// BindingSource yields the effective (role, scope) bindings of a user.
type BindingSource = platform.BindingSource

// PermissionSource yields the permissions attached to a role.
type PermissionSource = platform.PermissionSource

// Authorizer resolves what a user may do.
type Authorizer = platform.Authorizer

// GrantOptions selects which kinds of role binding count.
type GrantOptions struct {
	// NodeGroupScopes makes node-group-scoped bindings grant their scopable
	// permissions. When false (the community default), such bindings grant
	// nothing and only global bindings count.
	NodeGroupScopes bool
}

// GlobalScope returns a scope covering everything.
func GlobalScope() Scope { return platform.GlobalScope() }

// GroupScope returns a scope covering exactly the given node groups.
func GroupScope(groupIDs ...string) Scope { return platform.GroupScope(groupIDs...) }

// Filter returns the query filter for listing objects within the scope: nil
// (no restriction) for a global scope, otherwise the scope's node groups.
func Filter(s Scope) *models.GroupScopeFilter {
	if s.IsGlobal() {
		return nil
	}
	return &models.GroupScopeFilter{GroupIDs: s.GroupIDs()}
}

// NewGrants builds Grants from "resource:action" keys. Intended for tests and
// callers that already hold computed scopes.
func NewGrants(perms map[string]Scope) Grants { return rules.NewGrants(perms) }

// Summary returns every held permission with where it is held, for clients.
func Summary(g Grants) map[string]models.PermissionScope {
	out := map[string]models.PermissionScope{}
	g.Each(func(key string, s Scope) {
		out[key] = models.PermissionScope{Global: s.IsGlobal(), NodeGroupIDs: s.GroupIDs()}
	})
	return out
}

// ComputeGrants resolves a user's effective bindings into Grants. Bindings
// with an unknown scope type, or a node-group scope without a group, grant
// nothing (fail closed); so do node-group bindings unless
// opts.NodeGroupScopes is set.
func ComputeGrants(ctx context.Context, bindings BindingSource, roles PermissionSource, userID string, opts GrantOptions) (Grants, error) {
	return rules.ComputeGrants(ctx, bindings, roles, userID, platform.GrantOptions{GroupScopes: opts.NodeGroupScopes})
}

// New creates a new Authorizer. nodeGroupScopes reports, at request time,
// whether node-group-scoped bindings count (see GrantOptions); nil means
// they never do.
func New(bindingRepo *database.UserRoleBindingRepository, roleRepo *database.RoleRepository, nodeGroupScopes func() bool) Authorizer {
	return platform.New(rules, bindingRepo, roleRepo, nodeGroupScopes)
}

// NewFromSources creates an Authorizer from the narrow source interfaces.
func NewFromSources(bindings BindingSource, roles PermissionSource, nodeGroupScopes func() bool) Authorizer {
	return platform.New(rules, bindings, roles, nodeGroupScopes)
}

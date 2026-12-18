// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package ext

import (
	"context"
	"errors"
	"net/http"
)

// Sharing lets a module share objects between independent servers: node
// groups together with the released policies that are bound to them, and
// user groups together with their roles. An object has the same ID on every server.
//
// What comes from another server cannot be changed here, and goes before
// local policies whatever their priorities. Which nodes belong to a shared
// group is decided here.
type Sharing interface {
	// NodeGroups returns the node groups of this server, by name.
	NodeGroups(ctx context.Context) ([]NodeGroup, error)
	// UserGroups returns the user groups of this server, by name.
	UserGroups(ctx context.Context) ([]UserGroup, error)
	// Export returns node groups with the policies their nodes get, user
	// groups with their roles, and the identities that are disabled here.
	// Groups that do not exist are left out, and so are policies that
	// cannot be shared, which the problems tell.
	Export(ctx context.Context, nodeGroupIDs, userGroupIDs []string) (*SharedSet, []SharedProblem, error)
	// Apply makes the objects the module applied earlier those of set,
	// and tells the nodes concerned. What is no longer in the set is
	// deleted, or becomes local when something local uses it. An object
	// that cannot be applied is a problem and does not stop the others.
	Apply(ctx context.Context, set *SharedSet) ([]SharedProblem, error)
	// Release makes everything the module applied local. What applies to
	// the nodes stays the same.
	Release(ctx context.Context) error
	// AdoptNodeGroup makes the local node group localID the shared one
	// with the same name. Its nodes stay in it. Call Apply afterwards.
	AdoptNodeGroup(ctx context.Context, localID string, shared *SharedNodeGroup) error
	// SensitiveAccess says whether shared roles and user groups can grant
	// access to recovery keys, secrets and remote sessions here. They
	// cannot by default, also after Release.
	SensitiveAccess(ctx context.Context) (bool, error)
	// SetSensitiveAccess changes that for the user of r, who has to be a
	// Super Admin by an assignment of this server; otherwise it returns
	// ErrNotLocalAdmin.
	SetSensitiveAccess(r *http.Request, allowed bool) error
}

// ErrNotLocalAdmin says that the user is not a Super Admin of this server,
// or only because of the central one.
var ErrNotLocalAdmin = errors.New("only a Super Admin that this server itself appointed can change this")

// ErrNotAdoptable says that a node group cannot become a shared one,
// because one of the two has changed.
var ErrNotAdoptable = errors.New("the node group has changed meanwhile")

// NodeGroup is a node group of this server.
type NodeGroup struct {
	ID   string
	Name string
	// Managed says that it comes from another server.
	Managed bool
}

// UserGroup is a user group of this server.
type UserGroup struct {
	ID   string
	Name string
	// Managed says that it comes from another server.
	Managed bool
}

// SharedSet is everything one server shares with another.
type SharedSet struct {
	Groups   []SharedNodeGroup
	Policies []SharedPolicy
	// UserGroups are shared without their members, and Roles are those
	// assigned to them.
	UserGroups []SharedUserGroup
	Roles      []SharedRole
	// BlockedIdentities are hashes of external identities (provider and
	// subject). Accounts with one of them are disabled.
	BlockedIdentities []string
}

// SharedUserGroup is a user group with its roles.
type SharedUserGroup struct {
	ID          string
	Name        string
	Description string
	// DirectoryGroups are groups of a directory whose members join the
	// user group at sign-in, where a connection allows that.
	DirectoryGroups []string
	Assignments     []SharedAssignment
}

// SharedAssignment is a role of a user group.
type SharedAssignment struct {
	RoleID string
	// NodeGroupID limits the role to a node group, which has to be shared
	// as well. Without one the role counts everywhere.
	NodeGroupID   string
	NodeGroupName string
}

// SharedRole is a role with its permissions ("resource:action").
type SharedRole struct {
	ID          string
	Name        string
	Description string
	// BuiltIn roles exist on every server; the one with the same name is
	// used.
	BuiltIn     bool
	Permissions []string
}

// SharedNodeGroup is a node group with the policies bound to it.
type SharedNodeGroup struct {
	ID          string
	Name        string
	Description string
	Bindings    []SharedBinding
}

// SharedBinding binds a shared policy to a shared node group.
type SharedBinding struct {
	PolicyID string
	Priority int
}

// SharedPolicy is a released policy.
type SharedPolicy struct {
	ID          string
	Name        string
	Description string
	Type        string
	Content     string
	Version     int
	// Secrets are the secrets the content refers to. Their values are not
	// shared: every server needs a secret of its own with the same ID.
	Secrets []SharedSecret
}

// SharedSecret describes a secret without its value.
type SharedSecret struct {
	ID   string
	Name string
	Kind string
}

// Kinds of shared objects.
const (
	SharedKindPolicy    = "policy"
	SharedKindNodeGroup = "node_group"
	SharedKindSecret    = "secret"
	SharedKindUserGroup = "user_group"
	SharedKindRole      = "role"
	SharedKindUser      = "user"
)

// SharedProblem is something about a shared object that an administrator
// has to deal with.
type SharedProblem struct {
	Kind    string
	ID      string
	Name    string
	Message string
	// LocalID is the local node group that can be adopted to solve the
	// problem, if there is one.
	LocalID string
}

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package ext

import (
	"context"
	"errors"
)

// Sharing lets a module share policies between independent servers: node
// groups together with the released policies that are bound to them. An
// object has the same ID on every server.
//
// What comes from another server cannot be changed here, and goes before
// local policies whatever their priorities. Which nodes belong to a shared
// group is decided here.
type Sharing interface {
	// NodeGroups returns the node groups of this server, by name.
	NodeGroups(ctx context.Context) ([]NodeGroup, error)
	// Export returns node groups with the policies their nodes get.
	// Groups that do not exist are left out, and so are policies that
	// cannot be shared, which the problems tell.
	Export(ctx context.Context, groupIDs []string) (*SharedSet, []SharedProblem, error)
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
}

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

// SharedSet is everything one server shares with another.
type SharedSet struct {
	Groups   []SharedNodeGroup
	Policies []SharedPolicy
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

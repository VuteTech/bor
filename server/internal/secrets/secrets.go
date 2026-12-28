// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package secrets is the secrets manager of the shared platform for this
// product. A secret is for all node groups or for some of them, its
// members are nodes, and what refers to secrets is the content of
// policies: "bor-secret:<id>" in place of a value. The product and its
// words are given here once.
package secrets

import (
	"context"

	"google.golang.org/protobuf/proto"

	platform "dev.vute.tech/Bor/platform/secrets"

	"github.com/VuteTech/Bor/server/internal/product"
)

// The types below are those of the shared platform.

// Store is the type of the same name of the platform package.
type Store = platform.Store

// Repo is the type of the same name of the platform package.
type Repo = platform.Repo

// Record is the type of the same name of the platform package.
type Record = platform.Record

// Referrer is the type of the same name of the platform package.
type Referrer = platform.Referrer

// Backend is the type of the same name of the platform package.
type Backend = platform.Backend

// Sealer is the type of the same name of the platform package.
type Sealer = platform.Sealer

// Access is the type of the same name of the platform package.
type Access = platform.Access

// Origin is the type of the same name of the platform package.
type Origin = platform.Origin

// Value is the type of the same name of the platform package.
type Value = platform.Value

// Lookup is the type of the same name of the platform package.
type Lookup = platform.Lookup

// Item is the type of the same name of the platform package.
type Item = platform.Item

// Use is the type of the same name of the platform package.
type Use = platform.Use

// UserRef is the type of the same name of the platform package.
type UserRef = platform.UserRef

// Event is the type of the same name of the platform package.
type Event = platform.Event

// CreateInput is the type of the same name of the platform package.
type CreateInput = platform.CreateInput

// UpdateInput is the type of the same name of the platform package.
type UpdateInput = platform.UpdateInput

// InUseError is the type of the same name of the platform package.
type InUseError = platform.InUseError

// ValidationError is the type of the same name of the platform package.
type ValidationError = platform.ValidationError

// VaultConfig is the type of the same name of the platform package.
type VaultConfig = platform.VaultConfig

// VaultClient is the type of the same name of the platform package.
type VaultClient = platform.VaultClient

// The names of the backends.
const (
	BackendBuiltin      = platform.BackendBuiltin
	BackendVaultTransit = platform.BackendVaultTransit
	BackendVaultKV      = platform.BackendVaultKV
)

// The errors of the platform package.
var (
	ErrNotFound         = platform.ErrNotFound
	ErrForbidden        = platform.ErrForbidden
	ErrNameTaken        = platform.ErrNameTaken
	ErrExternal         = platform.ErrExternal
	ErrNotForNode       = platform.ErrNotForMember
	ErrNoKey            = platform.ErrNoKey
	ErrVaultUnavailable = platform.ErrVaultUnavailable
)

// Kinds a secret can have.
var Kinds = platform.Kinds

// defaultKVPrefix is the path under which the values are kept in the KV
// mount of the external store when none is configured.
const defaultKVPrefix = "bor"

var (
	refs = platform.NewRefs(product.Brand)
	// Terms are the words of this product for what a secret is for.
	Terms = &platform.Terms{
		Group: "node group", Groups: "node groups", Member: "node",
		Referrer: "policy", Referrers: "policies",
	}
)

// RefPrefix starts a reference to a secret. Policy content and settings
// hold "bor-secret:<id>" in place of the value.
var RefPrefix = refs.Prefix()

// NewStore creates the secrets manager; new values are protected with the
// backend named def.
func NewStore(repo Repo, def string, backends ...Backend) (*Store, error) {
	return platform.NewStore(repo, product.Brand, Terms, def, backends...)
}

// NewBuiltinBackend keeps values in the database, sealed under the
// key-encryption key.
func NewBuiltinBackend(s Sealer) Backend { return platform.NewBuiltinBackend(product.Brand, s) }

// NewVaultClient creates the client of the external secret store.
func NewVaultClient(cfg *VaultConfig) (*VaultClient, error) {
	c := *cfg
	if c.KVPrefix == "" {
		c.KVPrefix = defaultKVPrefix
	}
	return platform.NewVaultClient(&c)
}

// NewVaultTransitBackend encrypts values with the transit engine of the
// external store.
func NewVaultTransitBackend(c *VaultClient) (Backend, error) {
	return platform.NewVaultTransitBackend(c)
}

// NewVaultKVBackend keeps values in a KV version 2 mount of the external
// store.
func NewVaultKVBackend(c *VaultClient) (Backend, error) { return platform.NewVaultKVBackend(c) }

// NewValue wraps a secret value.
func NewValue(s string) Value { return platform.NewValue(s) }

// NewValueBytes wraps a secret value.
func NewValueBytes(b []byte) Value { return platform.NewValueBytes(b) }

// System is the access of the server itself.
func System(user string) Access { return platform.System(user) }

// Ref returns the reference to the secret with the given id.
func Ref(id string) string { return refs.Ref(id) }

// IsRef reports whether v is a reference to a secret.
func IsRef(v string) bool { return refs.IsRef(v) }

// LooksLikeRef reports whether v starts like a reference.
func LooksLikeRef(v string) bool { return refs.LooksLikeRef(v) }

// RefID returns the id of the secret v refers to.
func RefID(v string) (string, bool) { return refs.RefID(v) }

// FindRefs returns the ids of the secrets the text refers to.
func FindRefs(text string) []string { return refs.FindRefs(text) }

// ResolveMessage replaces every string field of msg that is a reference
// by the value of the secret, in place.
func ResolveMessage(msg proto.Message, lookup Lookup) error { return refs.ResolveMessage(msg, lookup) }

// ResolveJSON replaces every JSON string of text that is a reference by
// the value of the secret.
func ResolveJSON(text string, lookup Lookup) (string, error) { return refs.ResolveJSON(text, lookup) }

// WithAccess records for which node groups the caller of a request may
// use and create secrets.
func WithAccess(ctx context.Context, acc Access) context.Context { //nolint:gocritic // hugeParam: the signature the callers know
	return platform.WithAccess(ctx, acc)
}

// AccessFrom returns the access recorded in ctx.
func AccessFrom(ctx context.Context) Access { return platform.AccessFrom(ctx) }

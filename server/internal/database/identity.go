// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package database

import "dev.vute.tech/Bor/platform/store"

// The repositories and rows below are those of the shared platform.

// UserRepository is the repository of the same name of the platform.
type UserRepository = store.UserRepository

// NewUserRepository creates the repository.
func NewUserRepository(db *DB) *UserRepository { return store.NewUserRepository(db) }

// RoleRepository is the repository of the same name of the platform.
type RoleRepository = store.RoleRepository

// NewRoleRepository creates the repository.
func NewRoleRepository(db *DB) *RoleRepository { return store.NewRoleRepository(db) }

// PermissionRepository is the repository of the same name of the platform.
type PermissionRepository = store.PermissionRepository

// NewPermissionRepository creates the repository.
func NewPermissionRepository(db *DB) *PermissionRepository { return store.NewPermissionRepository(db) }

// UserGroupRepository is the repository of the same name of the platform.
type UserGroupRepository = store.UserGroupRepository

// NewUserGroupRepository creates the repository.
func NewUserGroupRepository(db *DB) *UserGroupRepository { return store.NewUserGroupRepository(db) }

// UserGroupMemberRepository is the repository of the same name of the platform.
type UserGroupMemberRepository = store.UserGroupMemberRepository

// NewUserGroupMemberRepository creates the repository.
func NewUserGroupMemberRepository(db *DB) *UserGroupMemberRepository {
	return store.NewUserGroupMemberRepository(db)
}

// UserGroupRoleBindingRepository is the repository of the same name of the platform.
type UserGroupRoleBindingRepository = store.UserGroupRoleBindingRepository

// NewUserGroupRoleBindingRepository creates the repository.
func NewUserGroupRoleBindingRepository(db *DB) *UserGroupRoleBindingRepository {
	return store.NewUserGroupRoleBindingRepository(db)
}

// UserRoleBindingRepository is the repository of the same name of the platform.
type UserRoleBindingRepository = store.UserRoleBindingRepository

// NewUserRoleBindingRepository creates the repository.
func NewUserRoleBindingRepository(db *DB) *UserRoleBindingRepository {
	return store.NewUserRoleBindingRepository(db)
}

// MFARepository is the repository of the same name of the platform.
type MFARepository = store.MFARepository

// NewMFARepository creates the repository.
func NewMFARepository(db *DB) *MFARepository { return store.NewMFARepository(db) }

// WebAuthnRepository is the repository of the same name of the platform.
type WebAuthnRepository = store.WebAuthnRepository

// NewWebAuthnRepository creates the repository.
func NewWebAuthnRepository(db *DB) *WebAuthnRepository { return store.NewWebAuthnRepository(db) }

// ExternalIdentityRepository is the repository of the same name of the platform.
type ExternalIdentityRepository = store.ExternalIdentityRepository

// NewExternalIdentityRepository creates the repository.
func NewExternalIdentityRepository(db *DB) *ExternalIdentityRepository {
	return store.NewExternalIdentityRepository(db)
}

// LoginAttemptRepository is the repository of the same name of the platform.
type LoginAttemptRepository = store.LoginAttemptRepository

// NewLoginAttemptRepository creates the repository.
func NewLoginAttemptRepository(db *DB) *LoginAttemptRepository {
	return store.NewLoginAttemptRepository(db)
}

// UsedTokenRepository is the repository of the same name of the platform.
type UsedTokenRepository = store.UsedTokenRepository

// NewUsedTokenRepository creates the repository.
func NewUsedTokenRepository(db *DB) *UsedTokenRepository { return store.NewUsedTokenRepository(db) }

// UserSourceEnabledCount is the row of the same name of the platform.
type UserSourceEnabledCount = store.UserSourceEnabledCount

// UserMFARow is the row of the same name of the platform.
type UserMFARow = store.UserMFARow

// WebAuthnCredentialRow is the row of the same name of the platform.
type WebAuthnCredentialRow = store.WebAuthnCredentialRow

// WebAuthnSessionRow is the row of the same name of the platform.
type WebAuthnSessionRow = store.WebAuthnSessionRow

// CentralSensitiveAccessKey is the setting that lets roles and user groups
// of the central server grant access to recovery keys, secrets and remote
// sessions. It is off unless its value is "true".
const CentralSensitiveAccessKey = store.CentralSensitiveAccessKey

// identityHash is what servers compare external identities by.
const identityHash = store.IdentityHashSQL

// The errors of the repository of external identities.
var (
	ErrIdentityOfProviderExists = store.ErrIdentityOfProviderExists
	ErrIdentityDisabled         = store.ErrIdentityDisabled
)

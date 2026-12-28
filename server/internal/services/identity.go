// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package services contains the business logic for the Bor server.
package services

import (
	"context"
	"time"

	"dev.vute.tech/Bor/platform/identity"

	"github.com/VuteTech/Bor/server/internal/authz"
	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/product"
)

// Sign-in, second factors, re-authentication, the directory and user
// groups are those of the shared platform. This file gives them the
// product, its authorization rules and what only this product has: the
// purposes of a re-authentication and node groups as the scope of a role.

// AuthService is the type of the same name of the platform.
type AuthService = identity.AuthService

// ScopeGroups is the type of the same name of the platform.
type ScopeGroups = identity.ScopeGroups

// Claims is the type of the same name of the platform.
type Claims = identity.Claims

// AuthSessionClaims is the type of the same name of the platform.
type AuthSessionClaims = identity.AuthSessionClaims

// RefreshClaims is the type of the same name of the platform.
type RefreshClaims = identity.RefreshClaims

// LDAPConfig is the type of the same name of the platform.
type LDAPConfig = identity.LDAPConfig

// LDAPUser is the type of the same name of the platform.
type LDAPUser = identity.LDAPUser

// LDAPService is the type of the same name of the platform.
type LDAPService = identity.LDAPService

// LoginAttemptStore is the type of the same name of the platform.
type LoginAttemptStore = identity.LoginAttemptStore

// LoginGuard is the type of the same name of the platform.
type LoginGuard = identity.LoginGuard

// MFAService is the type of the same name of the platform.
type MFAService = identity.MFAService

// TOTPKeyring is the type of the same name of the platform.
type TOTPKeyring = identity.TOTPKeyring

// StepUpClaims is the type of the same name of the platform.
type StepUpClaims = identity.StepUpClaims

// StepUpService is the type of the same name of the platform.
type StepUpService = identity.StepUpService

// UsedTokenStore is the type of the same name of the platform.
type UsedTokenStore = identity.UsedTokenStore

// UserGroupService is the type of the same name of the platform.
type UserGroupService = identity.UserGroupService

// WebAuthnStore is the type of the same name of the platform.
type WebAuthnStore = identity.WebAuthnStore

// WebAuthnService is the type of the same name of the platform.
type WebAuthnService = identity.WebAuthnService

// The errors of the platform services.
var (
	ErrFederatedAccount          = identity.ErrFederatedAccount
	ErrMFASetupRequired          = identity.ErrMFASetupRequired
	ErrDisabledCentrally         = identity.ErrDisabledCentrally
	ErrMorePermissions           = identity.ErrMorePermissions
	ErrLastSuperAdmin            = identity.ErrLastSuperAdmin
	ErrAccountLocked             = identity.ErrAccountLocked
	ErrTOTPCodeUsed              = identity.ErrTOTPCodeUsed
	ErrTOTPAlreadyEnabled        = identity.ErrTOTPAlreadyEnabled
	ErrStepUpMFARequired         = identity.ErrStepUpMFARequired
	ErrStepUpWebAuthnUnavailable = identity.ErrStepUpWebAuthnUnavailable
	ErrStepUpInvalid             = identity.ErrStepUpInvalid
	ErrStepUpTOTPNeeded          = identity.ErrStepUpTOTPNeeded
	ErrStepUpTokenInvalid        = identity.ErrStepUpTokenInvalid
	ErrWebAuthnNoCredentials     = identity.ErrWebAuthnNoCredentials
)

// StepUpPurposeRevealRecoveryKey gates recovery-key reveals.
const StepUpPurposeRevealRecoveryKey = "reveal_recovery_key"

// StepUpPurposeApproveReveal gates the approval of another person's
// request to reveal a recovery key.
const StepUpPurposeApproveReveal = "approve_reveal_request"

// StepUpPurposeRemoteShell gates opening a terminal on a node.
const StepUpPurposeRemoteShell = "remote_shell"

// StepUpPurposeRemoteDesktop gates opening a desktop session on a node.
const StepUpPurposeRemoteDesktop = "remote_desktop"

// NewAuthService creates a new AuthService
func NewAuthService(userRepo *database.UserRepository, roleRepo *database.RoleRepository, bindingRepo *database.UserRoleBindingRepository, jwtSecret string, tokenLifetime, refreshLifetime time.Duration, ldapSvc *LDAPService) *AuthService {
	return identity.NewAuthService(product.Brand, authz.Rules(), userRepo, roleRepo, bindingRepo, jwtSecret, tokenLifetime, refreshLifetime, ldapSvc)
}

// NewAuthServiceWithMFA creates a new AuthService with MFA support.
func NewAuthServiceWithMFA(userRepo *database.UserRepository, roleRepo *database.RoleRepository, bindingRepo *database.UserRoleBindingRepository, jwtSecret string, tokenLifetime, refreshLifetime time.Duration, ldapSvc *LDAPService, mfaSvc *MFAService) *AuthService {
	return identity.NewAuthServiceWithMFA(product.Brand, authz.Rules(), userRepo, roleRepo, bindingRepo, jwtSecret, tokenLifetime, refreshLifetime, ldapSvc, mfaSvc)
}

// NewAuthServiceWithMFAAndWebAuthn creates a new AuthService with MFA and WebAuthn support.
func NewAuthServiceWithMFAAndWebAuthn(userRepo *database.UserRepository, roleRepo *database.RoleRepository, bindingRepo *database.UserRoleBindingRepository, jwtSecret string, tokenLifetime, refreshLifetime time.Duration, ldapSvc *LDAPService, mfaSvc *MFAService, webauthnSvc *WebAuthnService) *AuthService {
	return identity.NewAuthServiceWithMFAAndWebAuthn(product.Brand, authz.Rules(), userRepo, roleRepo, bindingRepo, jwtSecret, tokenLifetime, refreshLifetime, ldapSvc, mfaSvc, webauthnSvc)
}

// nodeGroupNames gives the node groups as the groups a role binding can be
// scoped to.
type nodeGroupNames struct {
	repo *database.NodeGroupRepository
}

func (n nodeGroupNames) GroupIDsByName(ctx context.Context) (map[string]string, error) {
	groups, err := n.repo.ListAll(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(groups))
	for _, g := range groups {
		out[g.Name] = g.ID
	}
	return out, nil
}

// WithNodeGroupScopes enables node-group-scoped role bindings while enabled
// reports true (checked at use time): they then count towards the user's
// permissions, and LDAP mappings of the form "Role@Node Group" are applied.
// Without it, or while enabled reports false, only global bindings count and
// scoped LDAP mappings are skipped.
func WithNodeGroupScopes(s *AuthService, repo *database.NodeGroupRepository, enabled func() bool) *AuthService {
	if repo == nil {
		return s.WithGroupScopes(nil, enabled)
	}
	return s.WithGroupScopes(nodeGroupNames{repo: repo}, enabled)
}

// ParseLDAPRoleTarget splits the value of a role mapping into the role and
// the optional node group ("Role@Node Group").
func ParseLDAPRoleTarget(value string) (roleName, nodeGroupName string) {
	return identity.ParseLDAPRoleTarget(value)
}

// NewLDAPService creates a new LDAPService.
func NewLDAPService(config *LDAPConfig) *LDAPService { return identity.NewLDAPService(config) }

// NewLoginGuard closes an account for window after limit failed sign-ins
// inside window.
func NewLoginGuard(store LoginAttemptStore, limit int, window time.Duration) *LoginGuard {
	return identity.NewLoginGuard(store, limit, window)
}

// NewMFAService creates a new MFAService.
func NewMFAService(mfaRepo *database.MFARepository, settingsRepo *database.SettingsRepository, jwtSecret string) *MFAService {
	if settingsRepo == nil {
		return identity.NewMFAService(product.Brand, mfaRepo, nil, jwtSecret)
	}
	return identity.NewMFAService(product.Brand, mfaRepo, settingsRepo.SettingsRepository, jwtSecret)
}

// RenderTextQR renders text as a PNG QR code.
func RenderTextQR(text string) ([]byte, error) { return identity.RenderTextQR(text) }

// NewStepUpService creates a StepUpService. requireMFA enforces a second
// factor during step-up: a TOTP code with the password, or a security key
// that verifies the user (BOR_ESCROW_REQUIRE_MFA, default true - NIS2: MFA
// for privileged access). The requirement is about recovery keys: a remote
// session needs a fresh sign-in, and a second factor only from users who
// have one enrolled.
func NewStepUpService(authSvc *AuthService, mfaSvc *MFAService, jwtSecret string, requireMFA bool) *StepUpService {
	return identity.NewStepUpService(product.Brand, authSvc, mfaSvc, jwtSecret, requireMFA).
		WithFreshSignInOnly(StepUpPurposeRemoteShell, StepUpPurposeRemoteDesktop)
}

// NewUserGroupService creates a new UserGroupService
func NewUserGroupService(repo *database.UserGroupRepository) *UserGroupService {
	return identity.NewUserGroupService(repo)
}

// NewWebAuthnService creates a WebAuthnService. Returns an error if RPID is empty.
func NewWebAuthnService(repo WebAuthnStore, rpid, displayName string, origins []string) (*WebAuthnService, error) {
	return identity.NewWebAuthnService(repo, rpid, displayName, origins)
}

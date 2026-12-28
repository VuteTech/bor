// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package api

import (
	"context"
	"io/fs"
	"net/http"
	"net/netip"
	"strings"
	"time"

	platformauthz "dev.vute.tech/Bor/platform/authz"
	"dev.vute.tech/Bor/platform/httpapi"

	"github.com/VuteTech/Bor/server/internal/authz"
	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/internal/product"
	"github.com/VuteTech/Bor/server/internal/services"
	"github.com/VuteTech/Bor/server/pkg/edition"
)

// Sign-in, users, user groups, roles and the middleware of every route are
// those of the shared platform. This file gives them what is Bor's: the
// names of its cookies, node groups as the scope of a role binding, its
// built-in roles and what its audit log must never record.

// cookies are the cookies of the web UI.
var cookies = httpapi.NewCookies(product.Brand) //nolint:gochecknoglobals // one set for the server

// The names of the cookies of the web UI.
var (
	SessionCookieName       = cookies.SessionCookieName()
	RefreshCookieName       = cookies.RefreshCookieName()
	CSRFCookieName          = cookies.CSRFCookieName()
	PendingLoginCookieName  = cookies.PendingLoginCookieName()
	PendingStepUpCookieName = cookies.PendingStepUpCookieName()
)

// groupNoun is what the scope of a role binding is called in messages.
const groupNoun = "node group"

// AuthHandler is the type of the same name of the platform.
type AuthHandler = httpapi.AuthHandler

// StepUpHandler is the type of the same name of the platform.
type StepUpHandler = httpapi.StepUpHandler

// UserHandler is the type of the same name of the platform.
type UserHandler = httpapi.UserHandler

// RoleHandler is the type of the same name of the platform.
type RoleHandler = httpapi.RoleHandler

// UserRoleBindingHandler is the type of the same name of the platform.
type UserRoleBindingHandler = httpapi.UserRoleBindingHandler

// UserGroupHandler is the type of the same name of the platform.
type UserGroupHandler = httpapi.UserGroupHandler

// SSOLinkApprovalHandler is the type of the same name of the platform.
type SSOLinkApprovalHandler = httpapi.SSOLinkApprovalHandler

// PermissionGate is the type of the same name of the platform.
type PermissionGate = httpapi.PermissionGate

// MethodPermission is the type of the same name of the platform.
type MethodPermission = httpapi.MethodPermission

// statusRecorder is the type of the same name of the platform.
type statusRecorder = httpapi.StatusRecorder

// auditor gives the audit service to the platform; nil stays nil, so that
// "no audit" is still seen as such.
func auditor(svc *services.AuditService) httpapi.Auditor {
	if svc == nil {
		return nil
	}
	return svc
}

// sensitiveKeys are the fields of Bor whose values the audit log never
// records, beyond those the platform knows.
func sensitiveKeys() []string {
	return []string{
		"recovery_key", // LUKS recovery keys (belt and braces; the reveal route bypasses the middleware anyway)
		"psk",          // Wi-Fi passphrases in Network policy content
		"presharedkey", // WireGuard preshared keys
		"cak",          // MACsec keys
		"tlsauthkey",   // OpenVPN static keys
		"tlscryptkey",
	}
}

// policyRevisionAction names the audit action of a request on the pending
// revision of a policy; the HTTP method alone would record its discard as
// the deletion of the policy. Empty for every other request.
func policyRevisionAction(method, path string) string {
	if !strings.HasPrefix(path, "/api/v1/policies/all/") {
		return ""
	}
	switch {
	case strings.HasSuffix(path, "/revision/publish") && method == http.MethodPost:
		return "revision_publish"
	case strings.HasSuffix(path, "/revision") && method == http.MethodPut:
		return "revision_save"
	case strings.HasSuffix(path, "/revision") && method == http.MethodDelete:
		return "revision_discard"
	}
	return ""
}

// AuditMiddleware logs state-changing HTTP requests (POST, PUT, PATCH,
// DELETE) as audit events.
func AuditMiddleware(auditSvc *services.AuditService, anonymizeIPs bool) func(http.Handler) http.Handler {
	return httpapi.AuditMiddleware(auditor(auditSvc), anonymizeIPs, &httpapi.AuditOptions{
		SensitiveKeys: sensitiveKeys(),
		Action:        policyRevisionAction,
	})
}

// AuthMiddleware validates the session on protected routes.
func AuthMiddleware(authSvc *services.AuthService) func(http.Handler) http.Handler {
	return httpapi.AuthMiddleware(cookies, authSvc)
}

// CSRFMiddleware validates the double-submit CSRF token on state-changing
// requests.
func CSRFMiddleware(next http.Handler) http.Handler { return cookies.CSRFMiddleware(next) }

// SecurityHeadersMiddleware sets the security headers of every response.
func SecurityHeadersMiddleware(next http.Handler) http.Handler {
	return httpapi.SecurityHeadersMiddleware(next)
}

// NewRateLimitMiddleware limits the requests of one client address.
func NewRateLimitMiddleware(rate int, window time.Duration) func(http.Handler) http.Handler {
	return httpapi.NewRateLimitMiddleware(rate, window)
}

// ExemptFromCSRF exempts requests under prefix from the CSRF check. Only for
// routes that do not authenticate with the session cookie.
func ExemptFromCSRF(prefix string) { httpapi.ExemptFromCSRF(prefix) }

// ConfigureClientIP sets the proxies whose forwarded address is believed
// and whether recorded addresses are anonymized.
func ConfigureClientIP(trustedProxies []netip.Prefix, anonymize bool) {
	httpapi.ConfigureClientIP(trustedProxies, anonymize)
}

// AuditClientIP returns the client IP for an audit record, anonymized when
// anonymize is set (GDPR). Used by server extensions.
func AuditClientIP(r *http.Request, anonymize bool) string {
	return httpapi.AuditClientIP(r, anonymize)
}

// ClientAddress returns the address of the client of a request.
func ClientAddress(r *http.Request) string { return httpapi.ClientAddress(r) }

// SetSessionCookie sets the httpOnly session cookie on the response.
func SetSessionCookie(w http.ResponseWriter, token string, maxAge int) {
	cookies.SetSessionCookie(w, token, maxAge)
}

// SetRefreshCookie sets the httpOnly refresh cookie on the response.
func SetRefreshCookie(w http.ResponseWriter, token string, maxAge int) {
	cookies.SetRefreshCookie(w, token, maxAge)
}

// SetCSRFCookie sets a new CSRF token as a cookie the web UI can read.
func SetCSRFCookie(w http.ResponseWriter) { cookies.SetCSRFCookie(w) }

// SetPendingLoginCookie holds a federated sign-in for /api/v1/auth/resume.
func SetPendingLoginCookie(w http.ResponseWriter, sessionToken string) {
	cookies.SetPendingLoginCookie(w, sessionToken)
}

// SetPendingStepUpCookie holds a federated re-authentication for
// /api/v1/auth/step-up/collect.
func SetPendingStepUpCookie(w http.ResponseWriter, pending string) {
	cookies.SetPendingStepUpCookie(w, pending)
}

// ConsumeLogoutTicket returns the user who has just logged out in this
// browser and clears the ticket.
func ConsumeLogoutTicket(w http.ResponseWriter, r *http.Request, authSvc *services.AuthService) (string, bool) {
	return cookies.ConsumeLogoutTicket(w, r, authSvc)
}

// NewAuthHandler creates the handler of sign-in and of the own account.
func NewAuthHandler(authSvc *services.AuthService, mfaSvc *services.MFAService, webauthnSvc *services.WebAuthnService) *AuthHandler {
	return httpapi.NewAuthHandler(product.Brand, authSvc, mfaSvc, webauthnSvc).
		WithFeatures(edition.AllFeatures).
		WithScopeSummary(func(g platformauthz.Grants) any { return authz.Summary(g) })
}

// NewStepUpHandler creates the handler of re-authentication.
func NewStepUpHandler(svc *services.StepUpService) *StepUpHandler {
	return httpapi.NewStepUpHandler(cookies, svc)
}

// NewUserHandler creates the handler of user accounts.
func NewUserHandler(authSvc *services.AuthService) *UserHandler {
	return httpapi.NewUserHandler(authSvc)
}

// NewRoleHandler creates the handler of roles.
func NewRoleHandler(roleRepo *database.RoleRepository, permRepo *database.PermissionRepository, bindingRepo *database.UserRoleBindingRepository) *RoleHandler {
	return httpapi.NewRoleHandler(roleRepo, permRepo, bindingRepo).WithBuiltInRoles(models.IsBuiltInRole)
}

// NewUserRoleBindingHandler creates the handler of the roles of users.
func NewUserRoleBindingHandler(bindingRepo *database.UserRoleBindingRepository, roleRepo *database.RoleRepository) *UserRoleBindingHandler {
	return httpapi.NewUserRoleBindingHandler(bindingRepo, roleRepo)
}

// NewUserGroupHandler creates the handler of user groups.
func NewUserGroupHandler(userGroupSvc *services.UserGroupService, memberRepo *database.UserGroupMemberRepository, bindingRepo *database.UserGroupRoleBindingRepository) *UserGroupHandler {
	return httpapi.NewUserGroupHandler(userGroupSvc, memberRepo, bindingRepo)
}

// NewSSOLinkApprovalHandler creates the handler.
func NewSSOLinkApprovalHandler(authSvc *services.AuthService, users *database.UserRepository) *SSOLinkApprovalHandler {
	return httpapi.NewSSOLinkApprovalHandler(authSvc, users)
}

// nodeGroupGetter looks up a node group by ID (nil, nil when absent).
type nodeGroupGetter interface {
	GetByID(ctx context.Context, id string) (*models.NodeGroup, error)
}

// NodeGroupScopes gives node groups as what a role binding can be scoped
// to. A nil lookup leaves such bindings refused.
func NodeGroupScopes(groups nodeGroupGetter) *httpapi.ScopeGroups {
	scope := &httpapi.ScopeGroups{Type: models.ScopeNodeGroup, Noun: groupNoun}
	if groups != nil {
		scope.Exists = func(ctx context.Context, id string) (bool, error) {
			group, err := groups.GetByID(ctx, id)
			return group != nil, err
		}
	}
	return scope
}

// NewPermissionGate creates a PermissionGate. auditSvc may be nil (no denial
// auditing).
func NewPermissionGate(az authz.Authorizer, auditSvc *services.AuditService, anonymizeIPs bool) *PermissionGate {
	return httpapi.NewPermissionGate(az, auditor(auditSvc), anonymizeIPs).WithGroupNoun(groupNoun)
}

// RequirePermission checks that the authenticated user holds a permission
// globally. Use PermissionGate.Require to also audit refused requests.
func RequirePermission(az authz.Authorizer, resource, action string) func(http.Handler) http.Handler {
	return NewPermissionGate(az, nil, false).Require(resource, action)
}

// Authorize returns where the caller of a request that passed a permission
// gate holds resource:action. When the permission is not held, or held only
// for node groups and scoped is false, it answers 403, audits the denial
// and returns false.
func Authorize(w http.ResponseWriter, r *http.Request, resource, action string, scoped bool) (authz.Scope, bool) {
	return httpapi.Authorize(w, r, resource, action, scoped)
}

// HoldsGlobally reports whether the caller of a request that passed a
// permission gate holds resource:action for everything.
func HoldsGlobally(r *http.Request, resource, action string) bool {
	return httpapi.HoldsGlobally(r, resource, action)
}

// DenyOutOfScope answers 403 for an object outside the caller's node-group
// scope and audits it.
func DenyOutOfScope(w http.ResponseWriter, r *http.Request, resource, action, objectID string) {
	httpapi.DenyOutOfScope(w, r, resource, action, objectID)
}

// GetUserFromContext retrieves user claims from context
func GetUserFromContext(ctx context.Context) *services.Claims { return httpapi.GetUserFromContext(ctx) }

// FrontendHandler serves the web UI.
func FrontendHandler(staticFS fs.FS) http.Handler { return httpapi.FrontendHandler(staticFS) }

// NewVersionHandler returns an http.HandlerFunc that serves the server version.
func NewVersionHandler(version string) http.HandlerFunc { return httpapi.NewVersionHandler(version) }

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	httpapi.WriteJSONError(w, status, msg)
}

func requestScope(r *http.Request, resource, action string) authz.Scope {
	return httpapi.RequestScope(r, resource, action)
}

func requestGrants(r *http.Request) authz.Grants { return httpapi.RequestGrants(r) }

func denyRequest(w http.ResponseWriter, r *http.Request, resource, action, objectID, reason string) {
	httpapi.DenyRequest(w, r, resource, action, objectID, reason)
}

func denyOutOfScope(w http.ResponseWriter, r *http.Request, resource, action, objectID string) {
	httpapi.DenyOutOfScope(w, r, resource, action, objectID)
}

func auditDenial(r *http.Request, resource, action, objectID, reason string) {
	httpapi.AuditDenial(r, resource, action, objectID, reason)
}

func auditSrcIP(r *http.Request) string { return httpapi.AuditSourceIP(r) }

func extractAuditIP(r *http.Request, anonymize bool) string {
	return httpapi.AuditClientIP(r, anonymize)
}

func extractIP(r *http.Request) string { return httpapi.ClientAddress(r) }

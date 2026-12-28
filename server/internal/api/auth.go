// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package api

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/internal/services"
	"github.com/VuteTech/Bor/server/pkg/edition"
	auditpb "github.com/VuteTech/Bor/server/pkg/grpc/audit"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// AuthHandler handles authentication endpoints
type AuthHandler struct {
	authSvc          *services.AuthService
	mfaSvc           *services.MFAService
	webauthnSvc      *services.WebAuthnService
	auditSvc         *services.AuditService
	privacyPolicyURL string
	edition          edition.Edition
	loginMethods     func() []models.LoginMethodInfo
	// externalLogoutURL resolves single logout of federated accounts.
	externalLogoutURL func(federationProvider string) (string, bool)
	// lockRetryAfter is the Retry-After of a closed account, in seconds.
	lockRetryAfter int
}

// WithLoginMethods lists external login methods (from server extensions) in
// GET /api/v1/config, so the login page can offer them.
func (h *AuthHandler) WithLoginMethods(methods func() []models.LoginMethodInfo) *AuthHandler {
	h.loginMethods = methods
	return h
}

// WithEdition reports the running edition and its enabled features in
// /api/v1/auth/me, so the UI can offer edition-dependent options. Without it
// the community edition is reported.
func (h *AuthHandler) WithEdition(e edition.Edition) *AuthHandler {
	h.edition = e
	return h
}

// NewAuthHandler creates a new AuthHandler
func NewAuthHandler(authSvc *services.AuthService, mfaSvc *services.MFAService, webauthnSvc *services.WebAuthnService) *AuthHandler {
	return &AuthHandler{authSvc: authSvc, mfaSvc: mfaSvc, webauthnSvc: webauthnSvc}
}

// WithPrivacyPolicyURL sets the privacy policy URL returned by PublicConfig.
func (h *AuthHandler) WithPrivacyPolicyURL(url string) *AuthHandler {
	h.privacyPolicyURL = url
	return h
}

// WithAuditService attaches an AuditService so authentication, MFA, and
// credential-lifecycle events are written to the tamper-evident audit log
// (NIS2 / eIDAS requirement). Both successful and failed events are recorded.
func (h *AuthHandler) WithAuditService(auditSvc *services.AuditService) *AuthHandler {
	h.auditSvc = auditSvc
	return h
}

// emitAuthAudit records an authentication-related audit event. action is e.g.
// "auth.login"; username is the subject; success drives the outcome.
func (h *AuthHandler) emitAuthAudit(r *http.Request, action, username string, success bool, detail string) {
	if h.auditSvc == nil {
		return
	}
	outcome := auditpb.Outcome_OUTCOME_SUCCESS
	if !success {
		outcome = auditpb.Outcome_OUTCOME_FAILURE
	}
	event := &auditpb.AuditEvent{
		OccurredAt: timestamppb.Now(),
		Actor:      &auditpb.Actor{Username: username},
		Action:     action,
		Resource:   &auditpb.Resource{Type: "auth", Id: username},
		Outcome:    outcome,
		SrcIp:      defaultAuditIP(r),
		Payload: &auditpb.AuditEvent_HttpChange{
			HttpChange: &auditpb.HttpPayload{
				Method: r.Method,
				Path:   r.URL.Path,
				// detail must never contain credentials.
				BodyJson: detail,
			},
		},
	}
	h.auditSvc.Emit(r.Context(), event)
}

// accountLocked answers a sign-in to an account that is closed after too
// many wrong passwords or codes. The answer is the same for a name that has
// no account.
func (h *AuthHandler) accountLocked(w http.ResponseWriter, r *http.Request, username string) {
	h.emitAuthAudit(r, "auth.login", username, false, "account_locked")
	w.Header().Set("Retry-After", strconv.Itoa(h.lockRetryAfter))
	writeJSONError(w, http.StatusTooManyRequests, "Too many failed sign-in attempts. Try again later.")
}

// WithLockRetryAfter sets the seconds that a closed account is told to
// wait.
func (h *AuthHandler) WithLockRetryAfter(seconds int) *AuthHandler {
	h.lockRetryAfter = seconds
	return h
}

// Login handles POST /api/v1/auth/login
func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	var req models.LoginRequest
	if err := json.NewDecoder(authBody(w, r)).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	resp, err := h.authSvc.Login(r.Context(), &req)
	if errors.Is(err, services.ErrAccountLocked) {
		h.accountLocked(w, r, req.Username)
		return
	}
	if err != nil {
		log.Printf("Login failed for user %q: %v", req.Username, err)
		h.emitAuthAudit(r, "auth.login", req.Username, false, "")
		http.Error(w, `{"error":"invalid username or password"}`, http.StatusUnauthorized)
		return
	}

	h.emitAuthAudit(r, "auth.login", resp.User.Username, true, "")
	SetSessionCookie(w, resp.Token, h.authSvc.TokenLifetime())
	SetCSRFCookie(w)
	if refreshToken, err := h.authSvc.GenerateRefreshToken(&resp.User); err == nil {
		SetRefreshCookie(w, refreshToken, h.authSvc.RefreshLifetimeSeconds())
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		log.Printf("Failed to encode login response: %v", err)
	}
}

// Begin handles POST /api/v1/auth/begin — starts the multi-step auth flow.
func (h *AuthHandler) Begin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	var req models.AuthBeginRequest
	if err := json.NewDecoder(authBody(w, r)).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	resp, err := h.authSvc.AuthBegin(r.Context(), &req)
	if errors.Is(err, services.ErrAccountLocked) {
		h.accountLocked(w, r, req.Username)
		return
	}
	if err != nil {
		log.Printf("AuthBegin failed for user %q: %v", req.Username, err)
		http.Error(w, `{"error":"invalid username or password"}`, http.StatusUnauthorized)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil { //nolint:gosec // intentionally marshaling auth tokens in auth endpoint response
		log.Printf("Failed to encode auth begin response: %v", err)
	}
}

// Step handles POST /api/v1/auth/step — advances the multi-step auth flow.
func (h *AuthHandler) Step(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	var req models.AuthStepRequest
	if err := json.NewDecoder(authBody(w, r)).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	resp, err := h.authSvc.AuthStep(r.Context(), &req)
	// Whose sign-in failed, when the session of the first step says so.
	stepUser := ""
	if err != nil {
		if session, sessionErr := h.authSvc.ValidateSessionToken(req.SessionToken); sessionErr == nil {
			stepUser = session.Username
		}
	}
	if errors.Is(err, services.ErrAccountLocked) {
		h.accountLocked(w, r, stepUser)
		return
	}
	if errors.Is(err, services.ErrMFASetupRequired) {
		h.emitAuthAudit(r, "auth.step."+stepName(req.Type), stepUser, false, "step="+stepName(req.Type)+" mfa_setup_required")
		writeJSONError(w, http.StatusForbidden, "Two-factor authentication is required, but your account has none. Contact your administrator to set it up.")
		return
	}
	if err != nil {
		log.Printf("AuthStep failed: %v", err)
		h.emitAuthAudit(r, "auth.step."+stepName(req.Type), stepUser, false, "step="+stepName(req.Type))
		http.Error(w, `{"error":"authentication failed"}`, http.StatusUnauthorized)
		return
	}

	// When the final JWT is issued, set it as an httpOnly cookie.
	if resp.Token != "" && resp.User != nil {
		detail := resp.AuditDetail
		if detail == "" {
			detail = "via=step"
		}
		h.emitAuthAudit(r, "auth.login", resp.User.Username, true, detail)
		SetSessionCookie(w, resp.Token, h.authSvc.TokenLifetime())
		SetCSRFCookie(w)
		if refreshToken, rtErr := h.authSvc.GenerateRefreshToken(resp.User); rtErr == nil {
			SetRefreshCookie(w, refreshToken, h.authSvc.RefreshLifetimeSeconds())
		}
	} else if resp.Token != "" {
		SetSessionCookie(w, resp.Token, h.authSvc.TokenLifetime())
		SetCSRFCookie(w)
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil { //nolint:gosec // intentionally marshaling auth tokens in auth endpoint response
		log.Printf("Failed to encode auth step response: %v", err)
	}
}

// Resume handles POST /api/v1/auth/resume: it continues a federated sign-in
// that an identity provider login started and that still needs a Bor
// second factor. The sign-in is held in an httpOnly cookie, which this
// consumes; the response continues the step flow like Begin's.
func (h *AuthHandler) Resume(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	c, err := r.Cookie(PendingLoginCookieName)
	clearPendingLoginCookie(w)
	if err != nil || c.Value == "" {
		http.Error(w, `{"error":"no sign-in to continue"}`, http.StatusUnauthorized)
		return
	}
	resp, err := h.authSvc.ResumeFederated(r.Context(), c.Value)
	if err != nil {
		log.Printf("Resume of federated sign-in failed: %v", err)
		http.Error(w, `{"error":"no sign-in to continue"}`, http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(resp); err != nil { //nolint:gosec // intentionally marshaling auth tokens in auth endpoint response
		log.Printf("Failed to encode auth resume response: %v", err)
	}
}

// Me handles GET /api/v1/auth/me - returns current user info with permissions
func (h *AuthHandler) Me(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	claims := GetUserFromContext(r.Context())
	if claims == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}

	user, err := h.authSvc.GetUser(r.Context(), claims.UserID)
	if err != nil || user == nil {
		http.Error(w, `{"error":"user not found"}`, http.StatusNotFound)
		return
	}

	grants, err := h.authSvc.GetUserGrants(r.Context(), claims.UserID)
	if err != nil {
		log.Printf("Failed to get permissions for user %s: %v", claims.UserID, err)
		http.Error(w, `{"error":"failed to load permissions"}`, http.StatusInternalServerError)
		return
	}

	resp := models.MeResponse{
		ID:               user.ID,
		Username:         user.Username,
		Email:            user.Email,
		FullName:         user.FullName,
		Permissions:      grants.Keys(),
		PermissionScopes: grants.Summary(),
	}
	ed := h.edition
	if ed == nil {
		ed = edition.Community{}
	}
	resp.Edition = ed.Name()
	resp.Features = []string{}
	for _, f := range edition.EnabledFeatures(ed) {
		resp.Features = append(resp.Features, string(f))
	}
	if n, ok := ed.(edition.Notifier); ok && grants.Scope("settings", "manage").IsGlobal() {
		resp.EditionNotice = n.Notice()
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		log.Printf("Failed to encode me response: %v", err)
	}
}

// MFAStatus handles GET /api/v1/users/me/mfa — returns current user's MFA status.
func (h *AuthHandler) MFAStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	claims := GetUserFromContext(r.Context())
	if claims == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}

	if h.mfaSvc == nil {
		http.Error(w, `{"error":"MFA not configured"}`, http.StatusServiceUnavailable)
		return
	}

	status, err := h.mfaSvc.GetStatus(r.Context(), claims.UserID)
	if err != nil {
		log.Printf("Failed to get MFA status for user %s: %v", claims.UserID, err)
		http.Error(w, `{"error":"failed to get MFA status"}`, http.StatusInternalServerError)
		return
	}
	// A federated account's second factor is performed by its identity
	// provider (checked when its session starts), so the local enrollment
	// requirement does not apply to it.
	if user, uErr := h.authSvc.GetUser(r.Context(), claims.UserID); uErr == nil && user != nil && user.Source == models.SourceFederated {
		status.MFARequired = false
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(status); err != nil {
		log.Printf("Failed to encode MFA status: %v", err)
	}
}

// MFASetupBegin handles POST /api/v1/users/me/mfa/setup/begin
func (h *AuthHandler) MFASetupBegin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	claims := GetUserFromContext(r.Context())
	if claims == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}

	if h.mfaSvc == nil {
		http.Error(w, `{"error":"MFA not configured"}`, http.StatusServiceUnavailable)
		return
	}

	user, err := h.authSvc.GetUser(r.Context(), claims.UserID)
	if err != nil || user == nil {
		http.Error(w, `{"error":"user not found"}`, http.StatusNotFound)
		return
	}

	resp, err := h.mfaSvc.BeginSetup(r.Context(), claims.UserID, user.Username)
	if errors.Is(err, services.ErrTOTPAlreadyEnabled) {
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		log.Printf("MFA setup begin failed for user %s: %v", claims.UserID, err)
		http.Error(w, `{"error":"failed to begin MFA setup"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil { //nolint:gosec // intentionally marshaling auth tokens in auth endpoint response
		log.Printf("Failed to encode MFA setup begin response: %v", err)
	}
}

// MFASetupQR handles GET /api/v1/users/me/mfa/setup/qr
// Returns the QR code as a PNG image, generated server-side so the TOTP
// secret is never sent to an external service.
func (h *AuthHandler) MFASetupQR(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	claims := GetUserFromContext(r.Context())
	if claims == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}

	if h.mfaSvc == nil {
		http.Error(w, `{"error":"MFA not configured"}`, http.StatusServiceUnavailable)
		return
	}

	user, err := h.authSvc.GetUser(r.Context(), claims.UserID)
	if err != nil || user == nil {
		http.Error(w, `{"error":"user not found"}`, http.StatusNotFound)
		return
	}

	png, err := h.mfaSvc.GenerateSetupQR(r.Context(), claims.UserID, user.Username)
	if err != nil {
		log.Printf("MFA QR generation failed for user %s: %v", claims.UserID, err)
		http.Error(w, `{"error":"failed to generate QR code"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(png)
}

// MFASetupFinish handles POST /api/v1/users/me/mfa/setup/finish
func (h *AuthHandler) MFASetupFinish(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	claims := GetUserFromContext(r.Context())
	if claims == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}

	if h.mfaSvc == nil {
		http.Error(w, `{"error":"MFA not configured"}`, http.StatusServiceUnavailable)
		return
	}

	var req models.MFASetupFinishRequest
	if err := json.NewDecoder(authBody(w, r)).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	resp, err := h.mfaSvc.FinishSetup(r.Context(), claims.UserID, req.Code)
	if err != nil {
		log.Printf("MFA setup finish failed for user %s: %v", claims.UserID, err)
		h.emitAuthAudit(r, "auth.mfa.enroll", claims.Username, false, `{"factor":"totp","via":"account","result":"failed"}`)
		http.Error(w, `{"error":"invalid TOTP code"}`, http.StatusBadRequest)
		return
	}
	h.emitAuthAudit(r, "auth.mfa.enroll", claims.Username, true, `{"factor":"totp","via":"account"}`)

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		log.Printf("Failed to encode MFA setup finish response: %v", err)
	}
}

// webAuthnNotImplemented returns 501 when WebAuthn is not configured.
func (h *AuthHandler) webAuthnNotImplemented(w http.ResponseWriter) {
	http.Error(w, `{"error":"WebAuthn not configured"}`, http.StatusNotImplemented)
}

// WebAuthnRegisterBegin handles POST /api/v1/users/me/webauthn/register/begin
func (h *AuthHandler) WebAuthnRegisterBegin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	if h.webauthnSvc == nil {
		h.webAuthnNotImplemented(w)
		return
	}
	claims := GetUserFromContext(r.Context())
	if claims == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	user, err := h.authSvc.GetUser(r.Context(), claims.UserID)
	if err != nil || user == nil {
		http.Error(w, `{"error":"user not found"}`, http.StatusNotFound)
		return
	}
	optionsJSON, err := h.webauthnSvc.BeginRegistration(r.Context(), claims.UserID, user.Username)
	if err != nil {
		log.Printf("WebAuthn register begin failed for user %s: %v", claims.UserID, err)
		http.Error(w, `{"error":"failed to begin WebAuthn registration"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(optionsJSON)
}

// WebAuthnRegisterFinish handles POST /api/v1/users/me/webauthn/register/finish
func (h *AuthHandler) WebAuthnRegisterFinish(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	if h.webauthnSvc == nil {
		h.webAuthnNotImplemented(w)
		return
	}
	claims := GetUserFromContext(r.Context())
	if claims == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	user, err := h.authSvc.GetUser(r.Context(), claims.UserID)
	if err != nil || user == nil {
		http.Error(w, `{"error":"user not found"}`, http.StatusNotFound)
		return
	}
	var body struct {
		Name       string          `json:"name"`
		Credential json.RawMessage `json:"credential"`
	}
	err = json.NewDecoder(authBody(w, r)).Decode(&body)
	if err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}
	cred, err := h.webauthnSvc.FinishRegistration(r.Context(), claims.UserID, user.Username, body.Name, body.Credential)
	if err != nil {
		log.Printf("WebAuthn register finish failed for user %s: %v", claims.UserID, err)
		h.emitAuthAudit(r, "auth.mfa.enroll", claims.Username, false, `{"factor":"webauthn","via":"account","result":"failed"}`)
		http.Error(w, `{"error":"WebAuthn registration failed"}`, http.StatusBadRequest)
		return
	}
	h.emitAuthAudit(r, "auth.mfa.enroll", claims.Username, true, `{"factor":"webauthn","via":"account","credential":"`+auditToken(cred.ID)+`"}`)
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(cred); err != nil {
		log.Printf("Failed to encode WebAuthn credential: %v", err)
	}
}

// WebAuthnListCredentials handles GET /api/v1/users/me/webauthn/credentials
func (h *AuthHandler) WebAuthnListCredentials(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	if h.webauthnSvc == nil {
		h.webAuthnNotImplemented(w)
		return
	}
	claims := GetUserFromContext(r.Context())
	if claims == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	creds, err := h.webauthnSvc.ListCredentials(r.Context(), claims.UserID)
	if err != nil {
		log.Printf("WebAuthn list credentials failed for user %s: %v", claims.UserID, err)
		http.Error(w, `{"error":"failed to list credentials"}`, http.StatusInternalServerError)
		return
	}
	if creds == nil {
		creds = []*models.WebAuthnCredential{}
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(creds); err != nil {
		log.Printf("Failed to encode credentials: %v", err)
	}
}

// WebAuthnRenameCredential handles PUT /api/v1/users/me/webauthn/credentials/{id}
func (h *AuthHandler) WebAuthnRenameCredential(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	if h.webauthnSvc == nil {
		h.webAuthnNotImplemented(w)
		return
	}
	claims := GetUserFromContext(r.Context())
	if claims == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	// Extract credential ID from URL path: /api/v1/users/me/webauthn/credentials/{id}
	parts := strings.Split(strings.TrimSuffix(r.URL.Path, "/"), "/")
	credID := parts[len(parts)-1]
	if credID == "" {
		http.Error(w, `{"error":"missing credential id"}`, http.StatusBadRequest)
		return
	}
	var req models.RenameWebAuthnCredentialRequest
	if err := json.NewDecoder(authBody(w, r)).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}
	if err := h.webauthnSvc.RenameCredential(r.Context(), credID, claims.UserID, req.Name); err != nil {
		log.Printf("WebAuthn rename credential failed for user %s: %v", claims.UserID, err)
		h.emitAuthAudit(r, "auth.mfa.rename", claims.Username, false, `{"factor":"webauthn","credential":"`+auditToken(credID)+`","result":"failed"}`)
		http.Error(w, `{"error":"failed to rename credential"}`, http.StatusInternalServerError)
		return
	}
	h.emitAuthAudit(r, "auth.mfa.rename", claims.Username, true, `{"factor":"webauthn","credential":"`+auditToken(credID)+`"}`)
	w.WriteHeader(http.StatusNoContent)
}

// WebAuthnDeleteCredential handles DELETE /api/v1/users/me/webauthn/credentials/{id}
func (h *AuthHandler) WebAuthnDeleteCredential(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	if h.webauthnSvc == nil {
		h.webAuthnNotImplemented(w)
		return
	}
	claims := GetUserFromContext(r.Context())
	if claims == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	parts := strings.Split(strings.TrimSuffix(r.URL.Path, "/"), "/")
	credID := parts[len(parts)-1]
	if credID == "" {
		http.Error(w, `{"error":"missing credential id"}`, http.StatusBadRequest)
		return
	}
	if err := h.webauthnSvc.DeleteCredential(r.Context(), credID, claims.UserID); err != nil {
		log.Printf("WebAuthn delete credential failed for user %s: %v", claims.UserID, err)
		h.emitAuthAudit(r, "auth.mfa.remove", claims.Username, false, `{"factor":"webauthn","credential":"`+auditToken(credID)+`","result":"failed"}`)
		http.Error(w, `{"error":"failed to delete credential"}`, http.StatusInternalServerError)
		return
	}
	h.emitAuthAudit(r, "auth.mfa.remove", claims.Username, true, `{"factor":"webauthn","credential":"`+auditToken(credID)+`"}`)
	w.WriteHeader(http.StatusNoContent)
}

// WebAuthnCredentialHandler routes GET/PUT/DELETE for /api/v1/users/me/webauthn/credentials and /.../{id}
func (h *AuthHandler) WebAuthnCredentialHandler(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		h.WebAuthnListCredentials(w, r)
	case http.MethodPut:
		h.WebAuthnRenameCredential(w, r)
	case http.MethodDelete:
		h.WebAuthnDeleteCredential(w, r)
	default:
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
	}
}

// WebAuthnAuthBegin handles POST /api/v1/auth/webauthn/begin (public)
// Body: {"session_token": "..."}
func (h *AuthHandler) WebAuthnAuthBegin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	if h.webauthnSvc == nil {
		h.webAuthnNotImplemented(w)
		return
	}
	var body struct {
		SessionToken string `json:"session_token"`
	}
	if err := json.NewDecoder(authBody(w, r)).Decode(&body); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}
	sessionClaims, err := h.authSvc.ValidateSessionToken(body.SessionToken)
	if err != nil {
		http.Error(w, `{"error":"invalid session token"}`, http.StatusUnauthorized)
		return
	}
	optionsJSON, err := h.webauthnSvc.BeginAuthentication(r.Context(), sessionClaims.UserID)
	if err != nil {
		log.Printf("WebAuthn auth begin failed for user %s: %v", sessionClaims.UserID, err)
		http.Error(w, `{"error":"failed to begin WebAuthn authentication"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if _, err := w.Write(optionsJSON); err != nil {
		log.Printf("Failed to write WebAuthn auth begin response: %v", err)
	}
}

// WebAuthnAuthFinish handles POST /api/v1/auth/webauthn/finish (public)
// Body: {"session_token": "...", "credential": <WebAuthn JSON>}
func (h *AuthHandler) WebAuthnAuthFinish(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	if h.webauthnSvc == nil {
		h.webAuthnNotImplemented(w)
		return
	}
	var body struct {
		SessionToken string          `json:"session_token"`
		Credential   json.RawMessage `json:"credential"`
	}
	if err := json.NewDecoder(authBody(w, r)).Decode(&body); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}
	sessionClaims, err := h.authSvc.ValidateSessionToken(body.SessionToken)
	if err != nil {
		http.Error(w, `{"error":"invalid session token"}`, http.StatusUnauthorized)
		return
	}
	userVerified, err := h.webauthnSvc.FinishSignIn(r.Context(), sessionClaims.UserID, body.Credential)
	if err != nil {
		log.Printf("WebAuthn auth finish failed for user %s: %v", sessionClaims.UserID, err)
		h.emitAuthAudit(r, "auth.login", sessionClaims.Username, false, "via=webauthn")
		http.Error(w, `{"error":"WebAuthn authentication failed"}`, http.StatusUnauthorized)
		return
	}
	// A key that verified its user (PIN or biometrics) is two factors and
	// ends the sign-in. Without, it is one: the password follows. A
	// directory account always goes on with the password, which is where
	// the directory says whether the account still exists. A federated
	// user signed in at the identity provider before.
	if sessionClaims.Source != models.SourceFederated && (!userVerified || sessionClaims.Source == models.SourceLDAP) {
		next, tokenErr := h.authSvc.PasswordStepAfterSecondFactor(sessionClaims)
		if tokenErr != nil {
			log.Printf("Failed to continue the sign-in after WebAuthn for user %s: %v", sessionClaims.UserID, tokenErr)
			http.Error(w, `{"error":"failed to issue token"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if encErr := json.NewEncoder(w).Encode(models.AuthStepResponse{SessionToken: next, Next: "password"}); encErr != nil { //nolint:gosec // the session token of the next step belongs in this answer
			log.Printf("Failed to encode WebAuthn auth finish response: %v", encErr)
		}
		return
	}
	loginResp, err := h.authSvc.IssueTokenByUserID(r.Context(), sessionClaims.UserID)
	if err != nil {
		log.Printf("Failed to issue token after WebAuthn for user %s: %v", sessionClaims.UserID, err)
		http.Error(w, `{"error":"failed to issue token"}`, http.StatusInternalServerError)
		return
	}
	resp := models.AuthStepResponse{
		Token: loginResp.Token,
		User:  &loginResp.User,
	}
	detail := services.LoginAuditDetail(sessionClaims, "webauthn")
	if detail == "via=step" {
		detail = "via=webauthn"
	}
	h.emitAuthAudit(r, "auth.login", loginResp.User.Username, true, detail)
	SetSessionCookie(w, loginResp.Token, h.authSvc.TokenLifetime())
	SetCSRFCookie(w)
	if refreshToken, rtErr := h.authSvc.GenerateRefreshToken(&loginResp.User); rtErr == nil {
		SetRefreshCookie(w, refreshToken, h.authSvc.RefreshLifetimeSeconds())
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil { //nolint:gosec // intentionally marshaling auth tokens in auth endpoint response
		log.Printf("Failed to encode WebAuthn auth finish response: %v", err)
	}
}

// Logout handles POST /api/v1/auth/logout — clears the session cookie and
// revokes the user's outstanding tokens server-side so a captured token cannot
// be reused after logout.
func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	// Best-effort server-side revocation: derive the user from the presented
	// token (cookie or bearer) and advance their token cut-off.
	redirect := ""
	if token := tokenFromRequest(r); token != "" {
		if claims, err := h.authSvc.ValidateToken(r.Context(), token); err == nil && claims != nil {
			if err := h.authSvc.InvalidateUserTokens(r.Context(), claims.UserID); err != nil {
				log.Printf("Logout: failed to invalidate tokens for user %s: %v", claims.UserID, err) //nolint:gosec // user id derived from a verified JWT, not raw input
			}
			h.emitAuthAudit(r, "auth.logout", claims.Username, true, "")
			redirect = h.externalLogout(w, r, claims.UserID)
		}
	}
	ClearSessionCookie(w)
	clearCSRFCookie(w)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "redirect_url": redirect})
}

// WithExternalLogout lets server extensions end the identity provider
// session of the federated accounts they own (single logout).
func (h *AuthHandler) WithExternalLogout(resolve func(federationProvider string) (string, bool)) *AuthHandler {
	h.externalLogoutURL = resolve
	return h
}

// externalLogout returns where a federated user's browser goes to end the
// identity provider session, and hands it a logout ticket.
func (h *AuthHandler) externalLogout(w http.ResponseWriter, r *http.Request, userID string) string {
	if h.externalLogoutURL == nil {
		return ""
	}
	user, err := h.authSvc.GetUser(r.Context(), userID)
	if err != nil || user == nil || user.Source != models.SourceFederated || user.FederationProvider == nil {
		return ""
	}
	url, ok := h.externalLogoutURL(*user.FederationProvider)
	if !ok {
		return ""
	}
	ticket, err := h.authSvc.LogoutTicket(user.ID)
	if err != nil {
		return ""
	}
	setLogoutTicketCookie(w, ticket)
	return url
}

// Refresh handles POST /api/v1/auth/refresh — issues a new access token
// using the bor_refresh httpOnly cookie. No auth middleware is needed since
// the refresh cookie itself is the credential.
func (h *AuthHandler) Refresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	cookie, err := r.Cookie(RefreshCookieName)
	if err != nil || cookie.Value == "" {
		http.Error(w, `{"error":"missing refresh token"}`, http.StatusUnauthorized)
		return
	}

	claims, err := h.authSvc.ValidateRefreshToken(r.Context(), cookie.Value)
	if err != nil {
		log.Printf("Refresh token validation failed: %v", err)
		http.Error(w, `{"error":"invalid or expired refresh token"}`, http.StatusUnauthorized)
		return
	}

	user, err := h.authSvc.GetUser(r.Context(), claims.UserID)
	if err != nil || user == nil {
		http.Error(w, `{"error":"user not found"}`, http.StatusUnauthorized)
		return
	}
	if !user.Enabled {
		http.Error(w, `{"error":"user account is disabled"}`, http.StatusUnauthorized)
		return
	}

	loginResp, err := h.authSvc.IssueTokenByUserID(r.Context(), claims.UserID)
	if err != nil {
		log.Printf("Failed to issue token during refresh for user %q: %v", claims.UserID, err) //nolint:gosec // G706: %q escapes all control characters including newlines, preventing log injection
		http.Error(w, `{"error":"failed to issue token"}`, http.StatusInternalServerError)
		return
	}

	SetSessionCookie(w, loginResp.Token, h.authSvc.TokenLifetime())
	// Re-issue the CSRF cookie after a token refresh.
	// • If the bor_csrf cookie is already present (the common case after a short
	//   JWT expiry), re-issue with the SAME value so that any in-flight
	//   apiRequest retry (which still carries the old X-CSRF-Token header) keeps
	//   matching.  This also resets the MaxAge so long-lived sessions don't lose
	//   the CSRF cookie before the refresh token itself expires.
	// • If the bor_csrf cookie is absent (e.g. it expired after 24 h while the
	//   refresh token was still valid), issue a fresh token so that the next POST
	//   request can succeed.
	if csrfCookie, csrfErr := r.Cookie(CSRFCookieName); csrfErr == nil && csrfCookie.Value != "" {
		http.SetCookie(w, &http.Cookie{ //nolint:gosec // HttpOnly:false is required for double-submit CSRF; Secure+SameSite=Strict are set
			Name:     CSRFCookieName,
			Value:    csrfCookie.Value,
			Path:     "/",
			MaxAge:   86400,
			HttpOnly: false,
			Secure:   true,
			SameSite: http.SameSiteStrictMode,
		})
	} else {
		SetCSRFCookie(w)
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}`))
}

// ChangePassword handles PUT /api/v1/users/me/password — self-service password change.
// Requires the current password; not available for LDAP accounts.
func (h *AuthHandler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	claims := GetUserFromContext(r.Context())
	if claims == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}

	var req models.ChangePasswordRequest
	if err := json.NewDecoder(authBody(w, r)).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}
	if req.CurrentPassword == "" || req.NewPassword == "" {
		http.Error(w, `{"error":"current_password and new_password are required"}`, http.StatusBadRequest)
		return
	}

	if err := h.authSvc.ChangePassword(r.Context(), claims.UserID, req.CurrentPassword, req.NewPassword); err != nil {
		log.Printf("ChangePassword failed for user %s: %v", claims.UserID, err)
		h.emitAuthAudit(r, "auth.password.change", claims.Username, false, "")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	h.emitAuthAudit(r, "auth.password.change", claims.Username, true, "")

	w.WriteHeader(http.StatusNoContent)
}

// DataExport handles GET /api/v1/users/me/export — GDPR data subject access request.
// Returns a JSON document with all personal data stored for the requesting user.
func (h *AuthHandler) DataExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	claims := GetUserFromContext(r.Context())
	if claims == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}

	user, err := h.authSvc.GetUser(r.Context(), claims.UserID)
	if err != nil || user == nil {
		http.Error(w, `{"error":"user not found"}`, http.StatusNotFound)
		return
	}

	export := map[string]any{
		"user":        user,
		"exported_at": time.Now().UTC().Format(time.RFC3339),
	}

	// MFA status (enabled/disabled, NOT the secret)
	if h.mfaSvc != nil {
		status, mfaErr := h.mfaSvc.GetStatus(r.Context(), claims.UserID)
		if mfaErr == nil && status != nil {
			export["mfa"] = map[string]any{
				"enabled":   status.Enabled,
				"algorithm": status.Algorithm,
			}
		}
	}

	// WebAuthn credential metadata (NOT keys)
	if h.webauthnSvc != nil {
		creds, credErr := h.webauthnSvc.ListCredentials(r.Context(), claims.UserID)
		if credErr == nil && len(creds) > 0 {
			export["webauthn_credentials"] = creds
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="bor-data-export.json"`)
	if err := json.NewEncoder(w).Encode(export); err != nil {
		log.Printf("Failed to encode data export for user %s: %v", claims.UserID, err)
	}
}

// MFADisable handles DELETE /api/v1/users/me/mfa (also accepts POST from the route /users/me/mfa/disable)
func (h *AuthHandler) MFADisable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	claims := GetUserFromContext(r.Context())
	if claims == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}

	if h.mfaSvc == nil {
		http.Error(w, `{"error":"MFA not configured"}`, http.StatusServiceUnavailable)
		return
	}

	var req models.MFADisableRequest
	if err := json.NewDecoder(authBody(w, r)).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	// Require the current password for local users.
	user, err := h.authSvc.GetUser(r.Context(), claims.UserID)
	if err != nil || user == nil {
		http.Error(w, `{"error":"user not found"}`, http.StatusNotFound)
		return
	}

	if user.Source == models.SourceLocal {
		if req.Password == "" {
			http.Error(w, `{"error":"password is required to disable MFA"}`, http.StatusBadRequest)
			return
		}
		// Verify the password without issuing a session and without the MFA
		// gate (the user is, by definition, disabling their second factor here).
		if _, err := h.authSvc.VerifyPassword(r.Context(), user.Username, req.Password); err != nil {
			http.Error(w, `{"error":"invalid password"}`, http.StatusUnauthorized)
			return
		}
	}

	if err := h.mfaSvc.Disable(r.Context(), claims.UserID); err != nil {
		log.Printf("MFA disable failed for user %s: %v", claims.UserID, err)
		h.emitAuthAudit(r, "auth.mfa.disable", claims.Username, false, "")
		http.Error(w, `{"error":"failed to disable MFA"}`, http.StatusInternalServerError)
		return
	}

	h.emitAuthAudit(r, "auth.mfa.disable", claims.Username, true, "")
	w.WriteHeader(http.StatusNoContent)
}

// PublicConfig handles GET /api/v1/config — returns non-sensitive server
// configuration needed by the frontend before the user is authenticated.
func (h *AuthHandler) PublicConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	methods := []models.LoginMethodInfo{}
	if h.loginMethods != nil {
		methods = h.loginMethods()
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]any{
		"privacy_policy_url": h.privacyPolicyURL,
		"login_methods":      methods,
	}); err != nil {
		log.Printf("PublicConfig: encode error: %v", err)
	}
}

// authBodyLimit bounds the body of a sign-in or credential request. The
// largest ones, a WebAuthn registration, stay far below it.
const authBodyLimit = 64 << 10

// authBodyTime is how long such a body may take to arrive.
const authBodyTime = 15 * time.Second

// authBody is the body of a sign-in or credential request, bounded in size
// and in time: most of these routes answer before anybody has signed in.
func authBody(w http.ResponseWriter, r *http.Request) io.Reader {
	// Not every connection has a deadline to set; the size limit holds anyway.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(authBodyTime))
	return http.MaxBytesReader(w, r.Body, authBodyLimit)
}

// stepName is the kind of a sign-in step for the audit log. The value comes
// from a request nobody has signed yet, so only known kinds are named.
func stepName(kind string) string {
	switch kind {
	case "totp", "password":
		return kind
	default:
		return "unknown"
	}
}

// auditToken is an identifier from a request path for the audit log: only
// what an identifier is made of, and not without end.
func auditToken(id string) string {
	clean := strings.Map(func(c rune) rune {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
			return c
		}
		return -1
	}, id)
	if len(clean) > 64 {
		clean = clean[:64]
	}
	return clean
}

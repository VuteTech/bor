// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// Step-up re-authentication:
// a short-lived, single-use token proving the user re-entered their
// credentials for one specific privileged action, e.g. revealing a LUKS
// recovery key. Generic by design so future privileged actions can reuse it.

// StepUpPurposeRevealRecoveryKey gates recovery-key reveals.
const StepUpPurposeRevealRecoveryKey = "reveal_recovery_key"

// StepUpPurposeApproveReveal gates the approval of another person's
// request to reveal a recovery key.
const StepUpPurposeApproveReveal = "approve_reveal_request"

// StepUpPurposeRemoteShell gates opening a terminal on a node.
const StepUpPurposeRemoteShell = "remote_shell"

// StepUpPurposeRemoteDesktop gates opening a desktop session on a node.
const StepUpPurposeRemoteDesktop = "remote_desktop"

// stepUpAudience marks step-up tokens so they can never pass as session JWTs.
const stepUpAudience = "bor-step-up"

// stepUpLifetime is the validity window of a step-up token.
const stepUpLifetime = 5 * time.Minute

// Errors surfaced by StepUpService.
var (
	// ErrStepUpMFARequired is returned when the deployment requires a
	// second factor for the purpose but the user has none enrolled.
	ErrStepUpMFARequired = errors.New("enroll MFA (TOTP or a security key) to perform this action")
	// ErrStepUpWebAuthnUnavailable is returned when a security key cannot
	// be used: WebAuthn is not configured or the user has no credential.
	ErrStepUpWebAuthnUnavailable = errors.New("no security key is available for re-authentication")
	// ErrStepUpInvalid is returned for failed re-authentication.
	ErrStepUpInvalid = errors.New("re-authentication failed")
	// ErrStepUpTOTPNeeded is returned when the user's TOTP code is needed
	// to complete the re-authentication.
	ErrStepUpTOTPNeeded = fmt.Errorf("%w: a TOTP code is required", ErrStepUpInvalid)
	// ErrStepUpTokenInvalid is returned for missing, expired, replayed or
	// wrong-purpose step-up tokens.
	ErrStepUpTokenInvalid = errors.New("a valid step-up token is required for this action")
)

// StepUpClaims are the JWT claims of a step-up token.
type StepUpClaims struct {
	Purpose string `json:"purpose"`
	jwt.RegisteredClaims
}

// StepUpService issues and validates single-use step-up tokens.
type StepUpService struct {
	authSvc    *AuthService
	mfaSvc     *MFAService
	webauthn   *WebAuthnService
	jwtSecret  string
	requireMFA bool

	// used implements single use.
	used UsedTokenStore
}

// UsedTokenStore remembers the single-use tokens that were used until they
// expire (*database.UsedTokenRepository).
type UsedTokenStore interface {
	// MarkUsed returns false when the token was used before.
	MarkUsed(ctx context.Context, id string, expiresAt time.Time) (bool, error)
	IsUsed(ctx context.Context, id string) (bool, error)
}

// memoryUsedTokens is the UsedTokenStore of a service without a database.
type memoryUsedTokens struct {
	mu   sync.Mutex
	used map[string]time.Time
}

func (m *memoryUsedTokens) MarkUsed(_ context.Context, id string, expiresAt time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for other, exp := range m.used {
		if now.After(exp) {
			delete(m.used, other)
		}
	}
	if _, used := m.used[id]; used {
		return false, nil
	}
	m.used[id] = expiresAt
	return true, nil
}

func (m *memoryUsedTokens) IsUsed(_ context.Context, id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, used := m.used[id]
	return used, nil
}

// NewStepUpService creates a StepUpService. requireMFA enforces a second
// factor during step-up: a TOTP code with the password, or a security key
// that verifies the user (BOR_ESCROW_REQUIRE_MFA, default true - NIS2: MFA
// for privileged access). RequiresMFA tells which purposes it covers.
func NewStepUpService(authSvc *AuthService, mfaSvc *MFAService, jwtSecret string, requireMFA bool) *StepUpService {
	return &StepUpService{
		authSvc:    authSvc,
		mfaSvc:     mfaSvc,
		jwtSecret:  jwtSecret,
		requireMFA: requireMFA,
		used:       &memoryUsedTokens{used: map[string]time.Time{}},
	}
}

// WithUsedTokens keeps the used tokens in store instead of in memory, so a
// token works once across servers and restarts.
func (s *StepUpService) WithUsedTokens(store UsedTokenStore) *StepUpService {
	s.used = store
	return s
}

// WithWebAuthn lets users re-authenticate with a registered security key
// or passkey instead of their password.
func (s *StepUpService) WithWebAuthn(svc *WebAuthnService) *StepUpService {
	s.webauthn = svc
	return s
}

// HasWebAuthn reports whether the user can re-authenticate with a security
// key: WebAuthn is configured and the user has a credential.
func (s *StepUpService) HasWebAuthn(ctx context.Context, userID string) bool {
	if s.webauthn == nil {
		return false
	}
	has, err := s.webauthn.HasCredentials(ctx, userID)
	return err == nil && has
}

// HasTOTP reports whether the user has an authenticator app enrolled; a
// code is then asked for at every re-authentication with the password.
func (s *StepUpService) HasTOTP(ctx context.Context, userID string) bool {
	if s.mfaSvc == nil {
		return false
	}
	enrolled, err := s.mfaSvc.IsMFAEnabled(ctx, userID)
	return err == nil && enrolled
}

// RequiresMFA reports whether re-authentication for purpose demands a
// second factor. The requirement is about recovery keys. A remote session
// needs a fresh sign-in, and a second factor only from users who have one
// enrolled: an identity provider that reports none could never satisfy it.
func (s *StepUpService) RequiresMFA(purpose string) bool {
	switch purpose {
	case StepUpPurposeRemoteShell, StepUpPurposeRemoteDesktop:
		return false
	default:
		return s.requireMFA
	}
}

// BeginWebAuthn starts a security key re-authentication for purpose and
// returns the request options for the browser. When the deployment
// requires a second factor, the key has to verify the user (PIN or
// biometrics): possession of the key alone is one factor.
func (s *StepUpService) BeginWebAuthn(ctx context.Context, userID, purpose string) ([]byte, error) {
	if purpose == "" {
		return nil, fmt.Errorf("%w: a purpose is required", ErrStepUpInvalid)
	}
	if s.webauthn == nil {
		return nil, ErrStepUpWebAuthnUnavailable
	}
	options, err := s.webauthn.BeginStepUp(ctx, userID, purpose, s.RequiresMFA(purpose))
	if errors.Is(err, ErrWebAuthnNoCredentials) {
		return nil, ErrStepUpWebAuthnUnavailable
	}
	if err != nil {
		return nil, fmt.Errorf("begin security key re-authentication: %w", err)
	}
	return options, nil
}

// IssueWebAuthn completes the security key re-authentication BeginWebAuthn
// started for the same purpose and returns a single-use step-up token. The
// challenge is bound to the user and the purpose and is consumed here.
func (s *StepUpService) IssueWebAuthn(ctx context.Context, userID, purpose string, assertion []byte) (string, error) {
	if purpose == "" {
		return "", fmt.Errorf("%w: a purpose is required", ErrStepUpInvalid)
	}
	if s.webauthn == nil {
		return "", ErrStepUpWebAuthnUnavailable
	}
	if err := s.webauthn.FinishStepUp(ctx, userID, purpose, assertion); err != nil {
		return "", fmt.Errorf("%w: %s", ErrStepUpInvalid, "the security key was not accepted")
	}
	return s.issueToken(userID, purpose)
}

// Issue re-authenticates the user (password, plus TOTP when required or
// enrolled) and returns a single-use step-up token for the purpose.
func (s *StepUpService) Issue(ctx context.Context, userID, username, purpose, password, totpCode string) (string, error) {
	if purpose == "" {
		return "", fmt.Errorf("%w: a purpose is required", ErrStepUpInvalid)
	}
	// Local users verify against their hash; LDAP users against a bind.
	user, err := s.authSvc.VerifyPassword(ctx, username, password)
	if err != nil || user == nil || user.ID != userID {
		return "", ErrStepUpInvalid
	}

	if err := s.checkMFA(ctx, userID, purpose, totpCode, false); err != nil {
		return "", err
	}
	return s.issueToken(userID, purpose)
}

// checkMFA applies the step-up second-factor rules. factorDone reports that
// the re-authentication already included a second factor (asserted by an
// identity provider).
func (s *StepUpService) checkMFA(ctx context.Context, userID, purpose, totpCode string, factorDone bool) error {
	if factorDone {
		return nil
	}
	mfaEnrolled := false
	if s.mfaSvc != nil {
		enrolled, mfaErr := s.mfaSvc.IsMFAEnabled(ctx, userID)
		if mfaErr != nil {
			return fmt.Errorf("check MFA enrollment: %w", mfaErr)
		}
		mfaEnrolled = enrolled
	}
	switch {
	case mfaEnrolled:
		// An enrolled second factor is always verified, even when the
		// deployment does not require one.
		if totpCode == "" {
			return ErrStepUpTOTPNeeded
		}
		if verifyErr := s.mfaSvc.VerifyCode(ctx, userID, totpCode); verifyErr != nil {
			return ErrStepUpInvalid
		}
	case s.RequiresMFA(purpose):
		return ErrStepUpMFARequired
	}
	return nil
}

func (s *StepUpService) issueToken(userID, purpose string) (string, error) {
	now := time.Now()
	claims := &StepUpClaims{
		Purpose: purpose,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   userID,
			Audience:  jwt.ClaimStrings{stepUpAudience},
			ID:        uuid.NewString(),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(stepUpLifetime)),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS384, claims)
	signed, err := token.SignedString([]byte(s.jwtSecret))
	if err != nil {
		return "", fmt.Errorf("sign step-up token: %w", err)
	}
	return signed, nil
}

// stepUpPendingAudience marks a federated re-authentication that the web UI
// has not collected yet.
const stepUpPendingAudience = "bor-step-up-pending"

// pendingStepUpClaims are the claims of a held federated re-authentication.
type pendingStepUpClaims struct {
	Purpose    string `json:"purpose"`
	FactorDone bool   `json:"factor_done"`
	jwt.RegisteredClaims
}

// HoldFederated records that a federated user has just re-authenticated at
// their identity provider for purpose. factorDone reports that the identity
// provider's login counts as the second factor. The result is kept in an
// httpOnly cookie until CollectFederated.
func (s *StepUpService) HoldFederated(userID, purpose string, factorDone bool) (string, error) {
	if userID == "" || purpose == "" {
		return "", fmt.Errorf("%w: user and purpose are required", ErrStepUpInvalid)
	}
	now := time.Now()
	claims := &pendingStepUpClaims{
		Purpose:    purpose,
		FactorDone: factorDone,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   userID,
			Audience:  jwt.ClaimStrings{stepUpPendingAudience},
			ID:        uuid.NewString(),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(stepUpLifetime)),
		},
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS384, claims).SignedString([]byte(s.jwtSecret))
}

// CollectFederated turns a held federated re-authentication into a step-up
// token for the signed-in user, after the second factor when one is still
// needed (ErrStepUpTOTPNeeded asks for it; the held step-up stays valid).
// It returns the purpose with the token. A held step-up is collected once.
func (s *StepUpService) CollectFederated(ctx context.Context, pending, userID, totpCode string) (token, purpose string, err error) {
	parsed, err := jwt.ParseWithClaims(pending, &pendingStepUpClaims{}, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return []byte(s.jwtSecret), nil
	}, jwt.WithAudience(stepUpPendingAudience), jwt.WithExpirationRequired())
	if err != nil {
		return "", "", ErrStepUpTokenInvalid
	}
	claims, ok := parsed.Claims.(*pendingStepUpClaims)
	if !ok || !parsed.Valid || claims.Subject != userID || claims.ID == "" || claims.Purpose == "" {
		return "", "", ErrStepUpTokenInvalid
	}
	if s.isUsed(ctx, claims.ID) {
		return "", "", ErrStepUpTokenInvalid
	}
	if mfaErr := s.checkMFA(ctx, userID, claims.Purpose, totpCode, claims.FactorDone); mfaErr != nil {
		return "", "", mfaErr
	}
	if !s.markUsed(ctx, claims.ID, claims.ExpiresAt) {
		return "", "", ErrStepUpTokenInvalid
	}
	token, err = s.issueToken(userID, claims.Purpose)
	return token, claims.Purpose, err
}

// isUsed reports whether jti was used. When that cannot be found out, the
// token is treated as used.
func (s *StepUpService) isUsed(ctx context.Context, jti string) bool {
	used, err := s.used.IsUsed(ctx, jti)
	if err != nil {
		log.Printf("step-up: %v", err)
		return true
	}
	return used
}

// markUsed records jti as used; it returns false when it already was, or
// when it cannot be recorded.
func (s *StepUpService) markUsed(ctx context.Context, jti string, expiresAt *jwt.NumericDate) bool {
	exp := time.Now().Add(stepUpLifetime)
	if expiresAt != nil {
		exp = expiresAt.Time
	}
	first, err := s.used.MarkUsed(ctx, jti, exp)
	if err != nil {
		log.Printf("step-up: %v", err)
		return false
	}
	return first
}

// Lifetime returns the token lifetime in seconds.
func (s *StepUpService) Lifetime() int {
	return int(stepUpLifetime.Seconds())
}

// Consume validates a step-up token for the given user and purpose and marks
// it used. A second Consume of the same token fails (single use).
func (s *StepUpService) Consume(ctx context.Context, tokenString, userID, purpose string) error {
	if tokenString == "" {
		return ErrStepUpTokenInvalid
	}
	token, err := jwt.ParseWithClaims(tokenString, &StepUpClaims{}, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return []byte(s.jwtSecret), nil
	}, jwt.WithAudience(stepUpAudience), jwt.WithExpirationRequired())
	if err != nil {
		return ErrStepUpTokenInvalid
	}
	claims, ok := token.Claims.(*StepUpClaims)
	if !ok || !token.Valid {
		return ErrStepUpTokenInvalid
	}
	if claims.Subject != userID || claims.Purpose != purpose || claims.ID == "" {
		return ErrStepUpTokenInvalid
	}

	if !s.markUsed(ctx, claims.ID, claims.ExpiresAt) {
		return ErrStepUpTokenInvalid
	}
	return nil
}

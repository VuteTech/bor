// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

func newTestStepUp() *StepUpService {
	return NewStepUpService(nil, nil, "step-up-test-secret", true)
}

// craftStepUpToken mirrors Issue's claim layout so Consume semantics can be
// tested without the re-authentication path.
func craftStepUpToken(t *testing.T, secret, userID, purpose, audience string, expiresIn time.Duration) string {
	t.Helper()
	now := time.Now()
	claims := &StepUpClaims{
		Purpose: purpose,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   userID,
			Audience:  jwt.ClaimStrings{audience},
			ID:        uuid.NewString(),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(expiresIn)),
		},
	}
	signed, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(secret))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return signed
}

func TestStepUpConsumeSingleUse(t *testing.T) {
	s := newTestStepUp()
	token := craftStepUpToken(t, s.jwtSecret, "user-1", StepUpPurposeRevealRecoveryKey, stepUpAudience, stepUpLifetime)

	if err := s.Consume(context.Background(), token, "user-1", StepUpPurposeRevealRecoveryKey); err != nil {
		t.Fatalf("first Consume: %v", err)
	}
	if err := s.Consume(context.Background(), token, "user-1", StepUpPurposeRevealRecoveryKey); !errors.Is(err, ErrStepUpTokenInvalid) {
		t.Fatalf("second Consume = %v, want ErrStepUpTokenInvalid (single use)", err)
	}
}

func TestStepUpConsumeRejects(t *testing.T) {
	s := newTestStepUp()
	cases := []struct {
		name  string
		token string
		user  string
	}{
		{"empty token", "", "user-1"},
		{"wrong purpose", craftStepUpToken(t, s.jwtSecret, "user-1", "other_purpose", stepUpAudience, stepUpLifetime), "user-1"},
		{"wrong user", craftStepUpToken(t, s.jwtSecret, "user-2", StepUpPurposeRevealRecoveryKey, stepUpAudience, stepUpLifetime), "user-1"},
		{"expired", craftStepUpToken(t, s.jwtSecret, "user-1", StepUpPurposeRevealRecoveryKey, stepUpAudience, -time.Minute), "user-1"},
		{"wrong audience (session JWT)", craftStepUpToken(t, s.jwtSecret, "user-1", StepUpPurposeRevealRecoveryKey, "bor-session", stepUpLifetime), "user-1"},
		{"wrong secret", craftStepUpToken(t, "another-secret", "user-1", StepUpPurposeRevealRecoveryKey, stepUpAudience, stepUpLifetime), "user-1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := s.Consume(context.Background(), tc.token, tc.user, StepUpPurposeRevealRecoveryKey); !errors.Is(err, ErrStepUpTokenInvalid) {
				t.Fatalf("Consume = %v, want ErrStepUpTokenInvalid", err)
			}
		})
	}
}

func TestStepUpSessionTokenIsNotStepUp(t *testing.T) {
	// A regular session JWT signed with the same secret must never pass as
	// a step-up token (no audience, no purpose).
	s := newTestStepUp()
	authSvc := &AuthService{jwtSecret: s.jwtSecret, tokenLifetime: time.Hour}
	sessionToken, err := authSvc.generateToken(&models.User{ID: "user-1", Username: "alice"})
	if err != nil {
		t.Fatalf("generateToken: %v", err)
	}
	if err := s.Consume(context.Background(), sessionToken, "user-1", StepUpPurposeRevealRecoveryKey); !errors.Is(err, ErrStepUpTokenInvalid) {
		t.Fatalf("Consume(session JWT) = %v, want ErrStepUpTokenInvalid", err)
	}
}

func TestStepUp_FederatedHoldAndCollect(t *testing.T) {
	ctx := context.Background()
	svc := NewStepUpService(nil, nil, "test-secret", true)

	pending, err := svc.HoldFederated("u1", StepUpPurposeRevealRecoveryKey, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, otherErr := svc.CollectFederated(ctx, pending, "someone-else", ""); !errors.Is(otherErr, ErrStepUpTokenInvalid) {
		t.Errorf("another user collected the step-up: %v", otherErr)
	}
	token, purpose, err := svc.CollectFederated(ctx, pending, "u1", "")
	if err != nil || purpose != StepUpPurposeRevealRecoveryKey {
		t.Fatalf("collect = %q, %v", purpose, err)
	}
	if err := svc.Consume(context.Background(), token, "u1", StepUpPurposeRevealRecoveryKey); err != nil {
		t.Errorf("collected token rejected: %v", err)
	}
	if _, _, err := svc.CollectFederated(ctx, pending, "u1", ""); !errors.Is(err, ErrStepUpTokenInvalid) {
		t.Errorf("held step-up collected twice: %v", err)
	}
	if err := svc.Consume(context.Background(), pending, "u1", StepUpPurposeRevealRecoveryKey); err == nil {
		t.Error("a held step-up passed as a step-up token")
	}

	// Without the identity provider's MFA, the deployment's MFA rule applies.
	noMFA, _ := svc.HoldFederated("u1", StepUpPurposeRevealRecoveryKey, false)
	if _, _, err := svc.CollectFederated(ctx, noMFA, "u1", ""); !errors.Is(err, ErrStepUpMFARequired) {
		t.Errorf("collect without MFA = %v, want ErrStepUpMFARequired", err)
	}
	relaxed := NewStepUpService(nil, nil, "test-secret", false)
	if _, _, err := relaxed.CollectFederated(ctx, noMFA, "u1", ""); err != nil {
		t.Errorf("collect without MFA, not required: %v", err)
	}

	other := NewStepUpService(nil, nil, "another-secret", true)
	forged, _ := other.HoldFederated("u1", StepUpPurposeRevealRecoveryKey, true)
	if _, _, err := svc.CollectFederated(ctx, forged, "u1", ""); !errors.Is(err, ErrStepUpTokenInvalid) {
		t.Errorf("held step-up signed with another key accepted: %v", err)
	}
}

// newWebAuthnStepUp returns a step-up service whose user has one registered
// security key.
func newWebAuthnStepUp(t *testing.T, userID string, requireMFA bool) (*StepUpService, *softKey) {
	t.Helper()
	ctx := context.Background()
	const origin = "https://localhost:8443"
	wa, err := NewWebAuthnService(newMemWebAuthnStore(), "localhost", "Bor", []string{origin})
	if err != nil {
		t.Fatalf("NewWebAuthnService: %v", err)
	}
	key := newSoftKey(t, origin)
	options, err := wa.BeginRegistration(ctx, userID, "alice")
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	if _, err = wa.FinishRegistration(ctx, userID, "alice", "Desk key", key.register(t, options)); err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}
	return NewStepUpService(nil, nil, "test-secret", requireMFA).WithWebAuthn(wa), key
}

func TestStepUp_WebAuthn(t *testing.T) {
	ctx := context.Background()
	const userID = "u1"
	const purpose = StepUpPurposeRevealRecoveryKey
	svc, key := newWebAuthnStepUp(t, userID, true)

	if !svc.HasWebAuthn(ctx, userID) {
		t.Error("HasWebAuthn = false for a user with a key")
	}
	if svc.HasWebAuthn(ctx, "nobody") {
		t.Error("HasWebAuthn = true for a user without a key")
	}

	options, err := svc.BeginWebAuthn(ctx, userID, purpose)
	if err != nil {
		t.Fatalf("BeginWebAuthn: %v", err)
	}
	assertion := key.assert(t, options, userID)
	token, err := svc.IssueWebAuthn(ctx, userID, purpose, assertion)
	if err != nil {
		t.Fatalf("IssueWebAuthn: %v", err)
	}
	if err = svc.Consume(context.Background(), token, userID, purpose); err != nil {
		t.Errorf("token rejected: %v", err)
	}
	if err = svc.Consume(context.Background(), token, userID, purpose); !errors.Is(err, ErrStepUpTokenInvalid) {
		t.Errorf("token consumed twice: %v", err)
	}

	// The challenge is spent: the same assertion does not verify again.
	if _, err = svc.IssueWebAuthn(ctx, userID, purpose, assertion); !errors.Is(err, ErrStepUpInvalid) {
		t.Errorf("replayed assertion = %v, want ErrStepUpInvalid", err)
	}

	// A failed attempt spends the challenge too.
	options, err = svc.BeginWebAuthn(ctx, userID, purpose)
	if err != nil {
		t.Fatalf("BeginWebAuthn: %v", err)
	}
	good := key.assert(t, options, userID)
	if _, err = svc.IssueWebAuthn(ctx, userID, purpose, corruptSignature(t, good)); !errors.Is(err, ErrStepUpInvalid) {
		t.Errorf("corrupted assertion = %v, want ErrStepUpInvalid", err)
	}
	if _, err = svc.IssueWebAuthn(ctx, userID, purpose, good); !errors.Is(err, ErrStepUpInvalid) {
		t.Errorf("assertion after a failed attempt = %v, want ErrStepUpInvalid", err)
	}

	// A challenge for one purpose does not complete another.
	options, err = svc.BeginWebAuthn(ctx, userID, "another_purpose")
	if err != nil {
		t.Fatalf("BeginWebAuthn: %v", err)
	}
	if _, err = svc.IssueWebAuthn(ctx, userID, purpose, key.assert(t, options, userID)); !errors.Is(err, ErrStepUpInvalid) {
		t.Errorf("assertion for another purpose = %v, want ErrStepUpInvalid", err)
	}

	// A login challenge does not complete a step-up.
	options, err = svc.webauthn.BeginAuthentication(ctx, userID)
	if err != nil {
		t.Fatalf("BeginAuthentication: %v", err)
	}
	if _, err = svc.IssueWebAuthn(ctx, userID, purpose, key.assert(t, options, userID)); !errors.Is(err, ErrStepUpInvalid) {
		t.Errorf("login assertion = %v, want ErrStepUpInvalid", err)
	}

	if _, err = svc.BeginWebAuthn(ctx, "nobody", purpose); !errors.Is(err, ErrStepUpWebAuthnUnavailable) {
		t.Errorf("begin without a key = %v, want ErrStepUpWebAuthnUnavailable", err)
	}
	if _, err = svc.BeginWebAuthn(ctx, userID, ""); !errors.Is(err, ErrStepUpInvalid) {
		t.Errorf("begin without a purpose = %v, want ErrStepUpInvalid", err)
	}
	plain := NewStepUpService(nil, nil, "test-secret", true)
	if _, err = plain.BeginWebAuthn(ctx, userID, purpose); !errors.Is(err, ErrStepUpWebAuthnUnavailable) {
		t.Errorf("begin without WebAuthn = %v, want ErrStepUpWebAuthnUnavailable", err)
	}
	if plain.HasWebAuthn(ctx, userID) {
		t.Error("HasWebAuthn = true without WebAuthn configured")
	}
}

// A key that only proves presence is one factor: it satisfies a step-up
// only when the deployment does not require a second one.
func TestStepUp_WebAuthnUserVerification(t *testing.T) {
	ctx := context.Background()
	const userID = "u1"
	const purpose = StepUpPurposeRevealRecoveryKey
	tests := []struct {
		name       string
		requireMFA bool
		wantErr    bool
	}{
		{"second factor required", true, true},
		{"second factor not required", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, key := newWebAuthnStepUp(t, userID, tt.requireMFA)
			key.presenceOnly = true
			options, err := svc.BeginWebAuthn(ctx, userID, purpose)
			if err != nil {
				t.Fatalf("BeginWebAuthn: %v", err)
			}
			_, err = svc.IssueWebAuthn(ctx, userID, purpose, key.assert(t, options, userID))
			if tt.wantErr != errors.Is(err, ErrStepUpInvalid) || (!tt.wantErr && err != nil) {
				t.Errorf("IssueWebAuthn = %v, want error %v", err, tt.wantErr)
			}
		})
	}
}

// The second factor recovery keys demand does not extend to remote
// sessions: a user whose identity provider reports none could never open one.
func TestStepUp_SecondFactorByPurpose(t *testing.T) {
	tests := []struct {
		purpose    string
		requireMFA bool
		wantErr    error
	}{
		{StepUpPurposeRemoteShell, true, nil},
		{StepUpPurposeRemoteDesktop, true, nil},
		{StepUpPurposeRevealRecoveryKey, true, ErrStepUpMFARequired},
		{StepUpPurposeApproveReveal, true, ErrStepUpMFARequired},
		{"another_purpose", true, ErrStepUpMFARequired},
		{StepUpPurposeRevealRecoveryKey, false, nil},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%s/%v", tt.purpose, tt.requireMFA), func(t *testing.T) {
			ctx := context.Background()
			s := NewStepUpService(nil, nil, "step-up-test-secret", tt.requireMFA)
			if got := s.RequiresMFA(tt.purpose); got != (tt.wantErr != nil) {
				t.Errorf("RequiresMFA = %v", got)
			}
			pending, err := s.HoldFederated("user-1", tt.purpose, false)
			if err != nil {
				t.Fatalf("HoldFederated: %v", err)
			}
			token, _, err := s.CollectFederated(ctx, pending, "user-1", "")
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("CollectFederated = %v, want %v", err, tt.wantErr)
			}
			if err != nil {
				return
			}
			if err := s.Consume(ctx, token, "user-1", tt.purpose); err != nil {
				t.Errorf("Consume: %v", err)
			}
		})
	}
}
